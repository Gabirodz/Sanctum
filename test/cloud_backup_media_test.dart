import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/domain/services/cloud_backup_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:native_tavern/presentation/providers/cloud_backup_providers.dart';
import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const testPassphrase = 'Strong-Cloud-Passphrase!2026';
  late Directory documents;

  setUp(() async {
    documents = await Directory.systemTemp.createTemp('native_tavern_cloud_');
    SharedPreferences.setMockInitialValues({
      'quick_reply_config': jsonEncode({
        'items': ['hello'],
        'apiKey': 'nested-secret',
      }),
      'provider_api_key': 'top-level-secret',
      'locale': 'zh',
    });
  });

  tearDown(() async {
    if (await documents.exists()) await documents.delete(recursive: true);
  });

  test('R11 & R25: default backup requires encryption, removes LLM secrets, and preserves character/RPG fields',
      () async {
    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );

    // Default call without passphrase fails closed (R11).
    await expectLater(
      service.createCloudBackupArtifacts(
        data: const <String, dynamic>{},
        provider: CloudProvider.googleDrive,
      ),
      throwsA(isA<ArgumentError>()),
    );

    // Plaintext opt-out is also rejected (R11).
    await expectLater(
      service.createCloudBackupArtifacts(
        data: const <String, dynamic>{},
        provider: CloudProvider.googleDrive,
        requireEncryption: false,
      ),
      throwsA(isA<ArgumentError>()),
    );

    final artifacts = await service.createCloudBackupArtifacts(
      data: {
        'llmConfigs': {
          'config': {
            'id': 'config',
            'apiKey': 'database-secret',
            'authorization': 'Bearer leaked',
            'name': 'Local config',
          },
        },
        'characters': {
          'c1': {
            'id': 'c1',
            'name': 'Baker',
            // R25: legitimate character/RPG JSON keys containing "cookie",
            // "secret", or "password" must NOT be destroyed by substring scrubbing.
            'secret': 'Keeps a dragon egg in the cellar',
            'cookie_recipe': 'chocolate chip',
            'password_puzzle': 'speak friend and enter',
          },
        },
      },
      provider: CloudProvider.googleDrive,
      encryptionPassphrase: testPassphrase,
    );

    expect(artifacts.mediaFile, isNull);
    final raw = await artifacts.dataFile.readAsString();
    expect(EncryptedBackupCrypto.isEncryptedBackupEnvelope(raw), isTrue);
    expect(raw, isNot(contains('database-secret')));
    expect(raw, isNot(contains('Baker')));

    final package = await EncryptedBackupCrypto.decryptJsonPayload(
      raw,
      testPassphrase,
    );
    expect(package['version'], 2);
    expect(package.containsKey('media'), isFalse);
    expect(jsonEncode(package), isNot(contains('database-secret')));
    expect(jsonEncode(package), isNot(contains('Bearer leaked')));
    expect(jsonEncode(package), isNot(contains('nested-secret')));
    expect(jsonEncode(package), isNot(contains('top-level-secret')));
    expect((package['preferences'] as Map)['locale'], 'zh');

    // R25: character fields preserved intact.
    final char1 = ((package['data'] as Map)['characters'] as Map)['c1'] as Map;
    expect(char1['secret'], 'Keeps a dragon egg in the cellar');
    expect(char1['cookie_recipe'], 'chocolate chip');
    expect(char1['password_puzzle'], 'speak friend and enter');
  });

  test('R4: media sidecar (.ntm) is encrypted on disk and bound by SHA-256 inside authenticated .ntb',
      () async {
    final nativeData = Directory(p.join(documents.path, 'NativeTavern'));
    final avatar = File(p.join(nativeData.path, 'avatars', 'card.png'));
    final worldImage = File(p.join(nativeData.path, 'worlds', 'map.png'));
    await avatar.parent.create(recursive: true);
    await worldImage.parent.create(recursive: true);
    await avatar.writeAsBytes([1, 2, 3, 4, 5]);
    await worldImage.writeAsBytes([4, 5, 6]);

    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );
    final artifacts = await service.createCloudBackupArtifacts(
      data: {
        'worldInfoEntries': {
          'entry': {
            'extensionsJson': jsonEncode({'image': worldImage.path})
          },
        },
      },
      provider: CloudProvider.iCloud,
      options: const CloudBackupOptions(
        mediaCategories: {CloudMediaCategory.characterImages},
      ),
      encryptionPassphrase: testPassphrase,
    );

    final mediaBytesOnDisk = await artifacts.mediaFile!.readAsBytes();
    // Sidecar on disk must be an encrypted envelope, NOT a plaintext ZIP.
    expect(
      EncryptedBackupCrypto.isEncryptedMediaEnvelope(mediaBytesOnDisk),
      isTrue,
    );
    expect(
      mediaBytesOnDisk[0] == 0x50 && mediaBytesOnDisk[1] == 0x4b,
      isFalse,
    );

    // Authenticated .ntb metadata must pin the SHA-256 of the encrypted .ntm.
    final package = await EncryptedBackupCrypto.decryptJsonPayload(
      await artifacts.dataFile.readAsString(),
      testPassphrase,
    );
    final mediaMeta = package['media'] as Map<String, dynamic>;
    expect(mediaMeta['encrypted'], isTrue);
    expect(mediaMeta['sha256'], sha256.convert(mediaBytesOnDisk).toString());

    // Decrypting the sidecar yields only the selected category.
    final decryptedZip = await EncryptedBackupCrypto.decryptBytesPayload(
      mediaBytesOnDisk,
      testPassphrase,
    );
    final names = _archiveNames(decryptedZip);
    expect(names, contains('files/nativeData/avatars/card.png'));
    expect(names, isNot(contains('files/nativeData/worlds/map.png')));
  });

  test('backup artifact progress reports scan, compression count, and write',
      () async {
    final avatar = File(
      p.join(documents.path, 'NativeTavern', 'avatars', 'card.png'),
    );
    await avatar.parent.create(recursive: true);
    await avatar.writeAsBytes([1, 2, 3]);
    final updates = <CloudBackupArtifactProgress>[];
    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );

    await service.createCloudBackupArtifacts(
      data: const <String, dynamic>{},
      provider: CloudProvider.googleDrive,
      options: const CloudBackupOptions(
        mediaCategories: {CloudMediaCategory.characterImages},
      ),
      encryptionPassphrase: testPassphrase,
      onProgress: updates.add,
    );

    expect(updates.first.stage, CloudBackupArtifactStage.scanningMedia);
    final compression = updates
        .where((update) =>
            update.stage == CloudBackupArtifactStage.compressingMedia)
        .toList();
    expect(compression.last.processedFiles, 1);
    expect(compression.last.totalFiles, 1);
    expect(updates.last.stage, CloudBackupArtifactStage.writingData);
  });

  test('world book switch includes all referenced local world book images',
      () async {
    final image = File(
      p.join(documents.path, 'NativeTavern', 'worlds', 'location.webp'),
    );
    await image.parent.create(recursive: true);
    await image.writeAsBytes([7, 8, 9]);
    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );
    final artifacts = await service.createCloudBackupArtifacts(
      data: {
        'worldInfos': {
          'world': {
            'extensionsJson': jsonEncode({'imagePath': image.path})
          },
        },
      },
      provider: CloudProvider.googleDrive,
      options: const CloudBackupOptions(
        mediaCategories: {CloudMediaCategory.worldInfoImages},
      ),
      encryptionPassphrase: testPassphrase,
    );

    final decryptedZip = await EncryptedBackupCrypto.decryptBytesPayload(
      await artifacts.mediaFile!.readAsBytes(),
      testPassphrase,
    );
    expect(
      _archiveNames(decryptedZip),
      contains('files/nativeData/worlds/location.webp'),
    );
  });

  test('R4: encrypted media restore recreates paths in a new app sandbox and rejects tampered sidecars',
      () async {
    final oldAvatar = File(
      p.join(documents.path, 'NativeTavern', 'avatars', 'card.png'),
    );
    await oldAvatar.parent.create(recursive: true);
    await oldAvatar.writeAsBytes([10, 11, 12]);
    final sourceService = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );
    final artifacts = await sourceService.createCloudBackupArtifacts(
      data: {
        'characters': {
          'card': {'id': 'card', 'avatarPath': oldAvatar.path},
        },
      },
      provider: CloudProvider.iCloud,
      options: const CloudBackupOptions(
        mediaCategories: {CloudMediaCategory.characterImages},
      ),
      encryptionPassphrase: testPassphrase,
    );
    final package = await EncryptedBackupCrypto.decryptJsonPayload(
      await artifacts.dataFile.readAsString(),
      testPassphrase,
    );

    final targetDocuments = await Directory.systemTemp.createTemp(
      'native_tavern_cloud_target_',
    );
    addTearDown(() async {
      if (await targetDocuments.exists()) {
        await targetDocuments.delete(recursive: true);
      }
    });
    final targetService = CloudBackupService.forTesting(
      documentsDirectory: targetDocuments,
    );

    // Tampered .ntm fails SHA-256 binding check before decryption.
    final tamperedBytes = Uint8List.fromList(
      await artifacts.mediaFile!.readAsBytes(),
    );
    tamperedBytes[tamperedBytes.length - 1] ^= 0x01;
    await expectLater(
      targetService.restoreMediaBytes(
        backupPackage: package,
        bytes: tamperedBytes,
        decryptionPassphrase: testPassphrase,
      ),
      throwsA(isA<FormatException>()),
    );

    // Untampered sidecar with correct passphrase succeeds.
    final progress = <(int, int)>[];
    final outcome = await targetService.restoreMediaFile(
      backupPackage: package,
      mediaFile: artifacts.mediaFile!,
      decryptionPassphrase: testPassphrase,
      onProgress: (processed, total) => progress.add((processed, total)),
    );

    final restored = File(
      p.join(targetDocuments.path, 'NativeTavern', 'avatars', 'card.png'),
    );
    expect(await restored.readAsBytes(), [10, 11, 12]);
    final character = ((outcome.backupPackage['data'] as Map)['characters']
        as Map)['card'] as Map;
    expect(character['avatarPath'], restored.path);
    expect(outcome.skippedFiles, 0);
    expect(progress, [(0, 1), (1, 1)]);
  });

  test('R4: restore allowlist blocks vault.sqlite, vault_meta.json, mcp/settings.json, prefs, and traversal',
      () async {
    final sensitiveTargets = <(String, String)>[
      ('nativeData', 'vault.sqlite'),
      ('nativeData', 'vault_meta.json'),
      ('nativeData', 'mcp/settings.json'),
      ('nativeData', 'database.sqlite'),
      ('nativeData', 'avatars/evil.sqlite'),
      ('nativeData', 'avatars/evil.json'),
      ('nativeData', '../escaped.png'),
      ('documents', 'vault.sqlite'),
      ('documents', 'shared_prefs/app.xml'),
      ('documents', 'chat_images/payload.db'),
    ];

    for (final (root, relPath) in sensitiveTargets) {
      expect(
        CloudBackupService.isAllowedMediaRestoreTarget(
          storageRoot: root,
          relativePath: relPath,
        ),
        isFalse,
        reason: 'Target ($root, $relPath) MUST be blocked by media restore allowlist',
      );
    }

    // Legitimate media paths are allowed.
    expect(
      CloudBackupService.isAllowedMediaRestoreTarget(
        storageRoot: 'nativeData',
        relativePath: 'avatars/card.png',
      ),
      isTrue,
    );
    expect(
      CloudBackupService.isAllowedMediaRestoreTarget(
        storageRoot: 'documents',
        relativePath: 'chat_images/img_1.webp',
      ),
      isTrue,
    );
    expect(
      CloudBackupService.isAllowedMediaRestoreTarget(
        storageRoot: 'nativeData',
        relativePath: 'live2d_models/m1/model.model3.json',
      ),
      isTrue,
    );

    // End-to-end adversarial test: craft an encrypted sidecar whose manifest
    // tries to overwrite vault.sqlite, vault_meta.json, and mcp/settings.json,
    // plus one valid avatar.png.
    final evilBytes = utf8.encode('pwned');
    final goodBytes = <int>[0x89, 0x50, 0x4e, 0x47];
    final manifest = utf8.encode(jsonEncode({
      'version': 1,
      'app': 'NativeTavern',
      'sourceRoots': <String, String>{},
      'files': [
        {
          'archivePath': 'files/nativeData/vault.sqlite',
          'storageRoot': 'nativeData',
          'relativePath': 'vault.sqlite',
          'category': 'characterImages',
          'size': evilBytes.length,
          'sha256': sha256.convert(evilBytes).toString(),
        },
        {
          'archivePath': 'files/nativeData/vault_meta.json',
          'storageRoot': 'nativeData',
          'relativePath': 'vault_meta.json',
          'category': 'characterImages',
          'size': evilBytes.length,
          'sha256': sha256.convert(evilBytes).toString(),
        },
        {
          'archivePath': 'files/nativeData/mcp/settings.json',
          'storageRoot': 'nativeData',
          'relativePath': 'mcp/settings.json',
          'category': 'characterImages',
          'size': evilBytes.length,
          'sha256': sha256.convert(evilBytes).toString(),
        },
        {
          'archivePath': 'files/nativeData/../escaped.png',
          'storageRoot': 'nativeData',
          'relativePath': '../escaped.png',
          'category': 'characterImages',
          'size': evilBytes.length,
          'sha256': sha256.convert(evilBytes).toString(),
        },
        {
          'archivePath': 'files/nativeData/avatars/legit.png',
          'storageRoot': 'nativeData',
          'relativePath': 'avatars/legit.png',
          'category': 'characterImages',
          'size': goodBytes.length,
          'sha256': sha256.convert(goodBytes).toString(),
        },
      ],
    }));

    final archive = Archive()
      ..addFile(ArchiveFile('manifest.json', manifest.length, manifest))
      ..addFile(ArchiveFile('files/nativeData/vault.sqlite', evilBytes.length, evilBytes))
      ..addFile(ArchiveFile('files/nativeData/vault_meta.json', evilBytes.length, evilBytes))
      ..addFile(ArchiveFile('files/nativeData/mcp/settings.json', evilBytes.length, evilBytes))
      ..addFile(ArchiveFile('files/nativeData/../escaped.png', evilBytes.length, evilBytes))
      ..addFile(ArchiveFile('files/nativeData/avatars/legit.png', goodBytes.length, goodBytes));
    final zipBytes = Uint8List.fromList(ZipEncoder().encode(archive));
    final encryptedSidecar = await EncryptedBackupCrypto.encryptBytesPayload(
      zipBytes,
      testPassphrase,
      iterations: EncryptedBackupCrypto.minIterations,
    );

    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );
    final outcome = await service.restoreMediaBytes(
      backupPackage: {
        'app': 'NativeTavern',
        'data': {'characters': <String, dynamic>{}},
        'media': {
          'fileName': 'evil.ntm',
          'encrypted': true,
          'sha256': sha256.convert(encryptedSidecar).toString(),
        },
      },
      bytes: encryptedSidecar,
      decryptionPassphrase: testPassphrase,
    );

    expect(outcome.skippedFiles, 4);
    expect(outcome.restoredFiles, 1);
    expect(File(p.join(documents.path, 'NativeTavern', 'vault.sqlite')).existsSync(), isFalse);
    expect(File(p.join(documents.path, 'NativeTavern', 'vault_meta.json')).existsSync(), isFalse);
    expect(File(p.join(documents.path, 'NativeTavern', 'mcp', 'settings.json')).existsSync(), isFalse);
    expect(File(p.join(documents.path, 'escaped.png')).existsSync(), isFalse);
    expect(File(p.join(documents.path, 'NativeTavern', 'avatars', 'legit.png')).existsSync(), isTrue);
  });

  test('R4: plaintext unencrypted media sidecar is rejected on restore', () async {
    final archive = Archive()
      ..addFile(ArchiveFile('manifest.json', 2, utf8.encode('{}')));
    final rawZip = Uint8List.fromList(ZipEncoder().encode(archive));

    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );
    await expectLater(
      service.restoreMediaBytes(
        backupPackage: {
          'app': 'NativeTavern',
          'data': {'characters': <String, dynamic>{}},
          'media': {
            'fileName': 'plain.ntm',
            'encrypted': true,
            'sha256': sha256.convert(rawZip).toString(),
          },
        },
        bytes: rawZip,
        decryptionPassphrase: testPassphrase,
      ),
      throwsA(isA<FormatException>()),
    );
  });

  test('corrupt media sidecar reports a warning in safe wrapper and preserves database data',
      () async {
    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );
    final package = {
      'app': 'NativeTavern',
      'data': {
        'characters': {
          'card': {'id': 'card'},
        },
      },
      'media': {
        'fileName': 'corrupt.ntm',
        'encrypted': true,
        'sha256': '0' * 64,
      },
    };

    final outcome = await service.restoreMediaBytesSafely(
      backupPackage: package,
      bytes: const [0, 1, 2, 3],
      decryptionPassphrase: testPassphrase,
    );

    expect(outcome.warning, isNotNull);
    expect(
      ((outcome.backupPackage['data'] as Map)['characters'] as Map),
      contains('card'),
    );
  });

  test('R11: plaintext (non-envelope) JSON backup is rejected on restore', () async {
    final legacy = File(p.join(documents.path, 'legacy.ntb'));
    await legacy.writeAsString(jsonEncode({
      'version': 2,
      'app': 'NativeTavern',
      'data': {
        'characters': {
          'legacy': {'id': 'legacy'}
        },
      },
    }));
    final service = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );

    await expectLater(
      service.importFromFile(legacy, decryptionPassphrase: testPassphrase),
      throwsA(isA<FormatException>()),
    );
    await expectLater(
      service.decryptBackupPackageIfNeeded(
        jsonDecode(await legacy.readAsString()) as Map<String, dynamic>,
        passphrase: testPassphrase,
      ),
      throwsA(isA<FormatException>()),
    );
  });

  test('file import restores encrypted backup and matching encrypted media sidecar from another directory',
      () async {
    final avatar = File(
      p.join(documents.path, 'NativeTavern', 'avatars', 'card.png'),
    );
    await avatar.parent.create(recursive: true);
    await avatar.writeAsBytes([21, 22, 23]);
    final sourceService = CloudBackupService.forTesting(
      documentsDirectory: documents,
    );
    final artifacts = await sourceService.createCloudBackupArtifacts(
      data: {
        'characters': {
          'card': {'id': 'card', 'avatarPath': avatar.path},
        },
      },
      provider: CloudProvider.googleDrive,
      options: const CloudBackupOptions(
        mediaCategories: {CloudMediaCategory.characterImages},
      ),
      encryptionPassphrase: testPassphrase,
    );

    final pickerCache = await Directory.systemTemp.createTemp(
      'native_tavern_picker_cache_',
    );
    final targetDocuments = await Directory.systemTemp.createTemp(
      'native_tavern_import_target_',
    );
    addTearDown(() async {
      if (await pickerCache.exists()) await pickerCache.delete(recursive: true);
      if (await targetDocuments.exists()) {
        await targetDocuments.delete(recursive: true);
      }
    });
    final selectedData = await artifacts.dataFile.copy(
      p.join(pickerCache.path, p.basename(artifacts.dataFile.path)),
    );
    final selectedMedia = await artifacts.mediaFile!.copy(
      p.join(documents.path, 'file-picker-cache-entry'),
    );
    final targetService = CloudBackupService.forTesting(
      documentsDirectory: targetDocuments,
    );

    final imported = await targetService.importFromFile(
      selectedData,
      mediaFile: selectedMedia,
      decryptionPassphrase: testPassphrase,
    );

    final restoredAvatar = File(
      p.join(targetDocuments.path, 'NativeTavern', 'avatars', 'card.png'),
    );
    expect(await restoredAvatar.readAsBytes(), [21, 22, 23]);
    expect(imported['_mediaRestoredFiles'], 1);
    expect(imported['_mediaSkippedFiles'], 0);
    expect(imported['_mediaRestoreWarning'], isNull);
  });

  test('media settings are opt-in and persist in JSON', () {
    final defaults = CloudBackupSettings.fromJson(const {});
    expect(defaults.backupOptions.mediaCategories, isEmpty);

    final restored = CloudBackupSettings.fromJson({
      'includeCharacterImages': true,
      'includeWorldInfoImages': true,
    });
    expect(
      restored.backupOptions.mediaCategories,
      containsAll({
        CloudMediaCategory.characterImages,
        CloudMediaCategory.worldInfoImages,
      }),
    );
  });

  test('operation progress updates preserve stage text and item counts', () {
    const initial = CloudBackupOperationState(
      isLoading: true,
      currentOperation: 'Uploading media',
      progress: 0.2,
      stage: CloudBackupOperationStage.compressingMedia,
      processedItems: 2,
      totalItems: 5,
    );

    final updated = initial.copyWith(progress: 0.4);

    expect(updated.currentOperation, 'Uploading media');
    expect(updated.stage, CloudBackupOperationStage.compressingMedia);
    expect(updated.processedItems, 2);
    expect(updated.totalItems, 5);
    expect(updated.progress, 0.4);

    final cleared = updated.copyWith(
      currentOperation: null,
      stage: null,
      processedItems: null,
      totalItems: null,
    );
    expect(cleared.currentOperation, isNull);
    expect(cleared.stage, isNull);
    expect(cleared.processedItems, isNull);
    expect(cleared.totalItems, isNull);
  });
}

Set<String> _archiveNames(List<int> bytes) {
  return ZipDecoder()
      .decodeBytes(bytes)
      .files
      .where((entry) => entry.isFile)
      .map((entry) => entry.name)
      .toSet();
}
