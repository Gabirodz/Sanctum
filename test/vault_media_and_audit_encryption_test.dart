import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:drift/drift.dart' hide isNull, isNotNull;
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_file_image_provider.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/models/built_in_tool.dart';
import 'package:native_tavern/domain/models/mcp.dart';
import 'package:native_tavern/domain/repositories/mcp_repository.dart';
import 'package:native_tavern/domain/services/cloud_backup_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/tool_calling/tool_execution_audit_service.dart';
import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';

// Valid 1x1 red PNG
final Uint8List _samplePngBytes = Uint8List.fromList(
  base64Decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  ),
);

void main() {
  setUp(() {
    SharedPreferences.setMockInitialValues(<String, Object>{});
  });

  tearDown(() {
    VaultMediaCipher.instance.resetForTesting();
  });

  group('Final sweep 2026-12-07: fail-closed media writes', () {
    test('writes after the vault key is cleared throw instead of writing plaintext',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final tempDir = await Directory.systemTemp.createTemp('vault_locked_');
      addTearDown(() => tempDir.delete(recursive: true));

      await VaultMediaCipher.instance.initializeFromDatabase(db);
      VaultMediaCipher.instance.clearKey(); // vault locked mid-session

      final target = File(p.join(tempDir.path, 'avatars', 'a.png'));
      await expectLater(
        VaultMediaCipher.instance.writeFile(target, _samplePngBytes),
        throwsA(isA<VaultMediaLockedException>()),
      );
      expect(target.existsSync(), isFalse);
      expect(
        () => VaultMediaCipher.instance.encryptAuditLine('{"x":1}'),
        throwsA(isA<VaultMediaLockedException>()),
      );

      // Audit repository drops the line rather than writing plaintext.
      final auditRepo = FileExternalCallAuditRepository(dataPath: tempDir.path);
      await auditRepo.record(
        ExternalCallAuditRecord(
          timestamp: DateTime.utc(2026, 12, 7),
          targetDomain: 'api.venice.ai',
          capabilityId: 'llm',
          dataTypes: const <ExternalDataType>{ExternalDataType.prompt},
          outcome: ExternalCallOutcome.succeeded,
          costAttribution: ExternalCostAttribution.userServiceAccount,
          statusCode: 200,
        ),
      );
      final auditFile =
          File(p.join(tempDir.path, 'audit', 'external_calls.jsonl'));
      expect(
        auditFile.existsSync() &&
            (await auditFile.readAsString()).contains('api.venice.ai'),
        isFalse,
      );
    });

    test('a malformed stored media key is never silently replaced', () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      await db.into(db.globalStates).insertOnConflictUpdate(
            GlobalStatesCompanion.insert(
              key: VaultMediaCipher.mediaKeyStateKey,
              value: 'not-a-valid-key',
              updatedAt: DateTime.now().toUtc(),
            ),
          );

      await expectLater(
        VaultMediaCipher.instance.initializeFromDatabase(db),
        throwsStateError,
      );
      final stored = await (db.select(db.globalStates)
            ..where((t) => t.key.equals(VaultMediaCipher.mediaKeyStateKey)))
          .getSingle();
      expect(stored.value, 'not-a-valid-key');
    });

    test(
      'FileToolExecutionAuditRepository encrypts at rest, rotates, and drops writes when locked',
      () async {
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);
        final tempDir = await Directory.systemTemp.createTemp('tool_audit_');
        addTearDown(() => tempDir.delete(recursive: true));

        await VaultMediaCipher.instance.initializeFromDatabase(db);
        final repo = FileToolExecutionAuditRepository(
          dataPath: tempDir.path,
          maxFileBytes: 1024,
          maxEntries: 8,
        );

        await repo.record(
          ToolExecutionAuditRecord(
            timestamp: DateTime.utc(2026, 12, 7),
            callIdFingerprint: 'fp-1',
            toolName: 'search_memory',
            accessLevel: ToolAccessLevel.readOnly,
            parameterSummary: const <String, dynamic>{'query': 'secret-topic'},
            target: 'chat:alpha',
            authorizationSource: ToolAuthorizationSource.userSettings,
            result: ToolExecutionOutcome.succeeded,
            durationMilliseconds: 12,
          ),
        );

        final auditFile = File(
          p.join(tempDir.path, 'audit', 'tool_executions.jsonl'),
        );
        final rawOnDisk = await auditFile.readAsString();
        expect(rawOnDisk, startsWith('NTAL1:'));
        expect(rawOnDisk, isNot(contains('secret-topic')));
        expect(rawOnDisk, isNot(contains('search_memory')));

        final recent = await repo.readRecent();
        expect(recent, hasLength(1));
        expect(recent.single.toolName, 'search_memory');
        expect(recent.single.parameterSummary['query'], 'secret-topic');

        // Locked vault drops new writes instead of writing plaintext.
        VaultMediaCipher.instance.clearKey();
        await repo.record(
          ToolExecutionAuditRecord(
            timestamp: DateTime.utc(2026, 12, 7, 0, 1),
            callIdFingerprint: 'fp-2',
            toolName: 'locked_tool_write',
            accessLevel: ToolAccessLevel.readOnly,
            parameterSummary: const <String, dynamic>{},
            target: 'chat:beta',
            authorizationSource: ToolAuthorizationSource.oneTimeApproval,
            result: ToolExecutionOutcome.succeeded,
            durationMilliseconds: 5,
          ),
        );
        expect(await auditFile.readAsString(), equals(rawOnDisk));
      },
    );

    test(
      'CloudBackupService.isAllowedMediaRestoreTarget rejects leading/trailing whitespace',
      () {
        expect(
          CloudBackupService.isAllowedMediaRestoreTarget(
            storageRoot: 'documents',
            relativePath: 'chat_images/ok.png',
          ),
          isTrue,
        );
        expect(
          CloudBackupService.isAllowedMediaRestoreTarget(
            storageRoot: 'documents',
            relativePath: ' chat_images/ok.png',
          ),
          isFalse,
        );
        expect(
          CloudBackupService.isAllowedMediaRestoreTarget(
            storageRoot: 'nativeData',
            relativePath: ' sprites/char1/pack.json',
          ),
          isFalse,
        );
        expect(
          CloudBackupService.isAllowedMediaRestoreTarget(
            storageRoot: 'documents',
            relativePath: 'chat_images/ok.png ',
          ),
          isFalse,
        );
      },
    );
  });

  group('H8/R18: VaultMediaCipher key management & media encryption', () {
    test('persists media key inside SQLCipher global_states and excludes it from backups',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      await VaultMediaCipher.instance.initializeFromDatabase(db);
      expect(VaultMediaCipher.instance.hasActiveKey, isTrue);

      final encrypted = VaultMediaCipher.instance.encryptBytes(_samplePngBytes);
      expect(VaultMediaCipher.isEncryptedBytes(encrypted), isTrue);
      expect(
        encrypted.sublist(0, 4),
        equals(<int>[0x4E, 0x54, 0x4D, 0x45]), // NTME
      );

      // Re-initializing from the same DB reloads the identical key.
      VaultMediaCipher.instance.clearKey();
      expect(VaultMediaCipher.instance.hasActiveKey, isFalse);
      expect(
        () => VaultMediaCipher.instance.decryptBytes(encrypted),
        throwsStateError,
      );

      await VaultMediaCipher.instance.initializeFromDatabase(db);
      expect(
        VaultMediaCipher.instance.decryptBytes(encrypted),
        equals(_samplePngBytes),
      );

      // Exported backup must NEVER contain vault_media_key_v1.
      final backupService = DatabaseBackupService(db);
      final exported = await backupService.exportAllData();
      expect(
        (exported['globalStates'] as Map)
            .containsKey(VaultMediaCipher.mediaKeyStateKey),
        isFalse,
      );
    });

    test('encrypts files on write, detects tampering, and migrates legacy plaintext images while leaving sprite JSON untouched',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('vault_media_');
      addTearDown(() => tempDir.delete(recursive: true));

      final key = VaultKeyDerivation.generateSalt(32);
      VaultMediaCipher.instance.setKeyForTesting(key);

      final avatarsDir = Directory(p.join(tempDir.path, 'avatars'));
      final spritesDir = Directory(p.join(tempDir.path, 'sprites', 'c1'));
      await avatarsDir.create(recursive: true);
      await spritesDir.create(recursive: true);

      // Direct encrypted write
      final newAvatar = File(p.join(avatarsDir.path, 'new.png'));
      await VaultMediaCipher.instance.writeFile(newAvatar, _samplePngBytes);
      final rawOnDisk = await newAvatar.readAsBytes();
      expect(VaultMediaCipher.isEncryptedBytes(rawOnDisk), isTrue);
      expect(rawOnDisk.sublist(0, 4), isNot(equals(_samplePngBytes.sublist(0, 4))));
      expect(
        await VaultMediaCipher.instance.readFile(newAvatar),
        equals(_samplePngBytes),
      );
      expect(
        VaultMediaCipher.instance.readFileSync(newAvatar),
        equals(_samplePngBytes),
      );

      // Tampering with ciphertext is detected by AES-GCM tag
      final tampered = Uint8List.fromList(rawOnDisk);
      tampered[tampered.length - 1] ^= 0xFF;
      expect(
        () => VaultMediaCipher.instance.decryptBytes(tampered),
        throwsA(anything),
      );

      // Legacy plaintext image + sprite manifest JSON
      final legacyAvatar = File(p.join(avatarsDir.path, 'legacy.png'));
      await legacyAvatar.writeAsBytes(_samplePngBytes);
      final legacySprite = File(p.join(spritesDir.path, 'happy.png'));
      await legacySprite.writeAsBytes(_samplePngBytes);
      final spriteManifest = File(p.join(spritesDir.path, 'pack.json'));
      await spriteManifest.writeAsString('{"characterId":"c1","sprites":{}}');

      final migrated =
          await VaultMediaCipher.instance.migratePlaintextMediaDirectories(
        <Directory>[avatarsDir, spritesDir],
      );
      expect(migrated, 2);
      expect(
        VaultMediaCipher.isEncryptedBytes(await legacyAvatar.readAsBytes()),
        isTrue,
      );
      expect(
        VaultMediaCipher.isEncryptedBytes(await legacySprite.readAsBytes()),
        isTrue,
      );
      // Non-image JSON manifest stays readable JSON.
      expect(
        await spriteManifest.readAsString(),
        '{"characterId":"c1","sprites":{}}',
      );
      expect(
        await VaultMediaCipher.instance.readFile(legacyAvatar),
        equals(_samplePngBytes),
      );
    });

    test('encrypts external-call and MCP audit logs at rest and migrates legacy plaintext lines',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('vault_audit_');
      addTearDown(() => tempDir.delete(recursive: true));

      final key = VaultKeyDerivation.generateSalt(32);
      VaultMediaCipher.instance.setKeyForTesting(key);

      final auditRepo = FileExternalCallAuditRepository(dataPath: tempDir.path);
      await auditRepo.record(
        ExternalCallAuditRecord(
          timestamp: DateTime.utc(2026, 12, 6, 12, 0),
          targetDomain: 'api.venice.ai',
          capabilityId: 'llm',
          dataTypes: const <ExternalDataType>{ExternalDataType.prompt},
          outcome: ExternalCallOutcome.succeeded,
          costAttribution: ExternalCostAttribution.userServiceAccount,
          statusCode: 200,
        ),
      );

      final auditFile = File(p.join(tempDir.path, 'audit', 'external_calls.jsonl'));
      final rawAuditText = await auditFile.readAsString();
      expect(rawAuditText, contains('NTAL1:'));
      expect(rawAuditText, isNot(contains('api.venice.ai')));

      final recent = await auditRepo.readRecent(limit: 10);
      expect(recent, hasLength(1));
      expect(recent.single.targetDomain, 'api.venice.ai');

      // When vault is locked, encrypted audit lines cannot be read.
      VaultMediaCipher.instance.clearKey();
      expect(await auditRepo.readRecent(limit: 10), isEmpty);

      // Re-unlock and verify MCP activity log encryption + legacy migration.
      VaultMediaCipher.instance.setKeyForTesting(key);
      final mcpRepo = FileMcpActivityRepository(dataPath: tempDir.path);
      await mcpRepo.record(
        McpActivityRecord(
          timestamp: DateTime.utc(2026, 12, 6, 12, 1),
          serverId: 'srv-1',
          kind: McpActivityKind.connected,
          message: 'Connected to Private Docs',
          toolName: 'search_notes',
        ),
      );
      final mcpFile = File(p.join(tempDir.path, 'audit', 'mcp_activity.jsonl'));
      final rawMcpText = await mcpFile.readAsString();
      expect(rawMcpText, contains('NTAL1:'));
      expect(rawMcpText, isNot(contains('Private Docs')));
      final mcpRecent = await mcpRepo.readRecent(limit: 10);
      expect(mcpRecent.single.message, 'Connected to Private Docs');

      // Legacy plaintext JSONL line is migrated in place.
      await auditFile.writeAsString(
        '{"timestamp":"2026-12-06T00:00:00.000Z","targetDomain":"legacy.host.invalid","capabilityId":"llm","dataTypes":["metadata"],"outcome":"succeeded","costAttribution":"userServiceAccount"}\n',
      );
      final migratedLines =
          await VaultMediaCipher.instance.migratePlaintextAuditLog(auditFile);
      expect(migratedLines, 1);
      final migratedRaw = await auditFile.readAsString();
      expect(migratedRaw, isNot(contains('legacy.host.invalid')));
      final afterMigrate = await auditRepo.readRecent(limit: 10);
      expect(afterMigrate.single.targetDomain, 'legacy.host.invalid');
    });

    test('CloudBackupService decrypts encrypted media for portable .ntm export and re-encrypts on restore to a different vault',
        () async {
      final deviceA = await Directory.systemTemp.createTemp('vault_dev_a_');
      final deviceB = await Directory.systemTemp.createTemp('vault_dev_b_');
      addTearDown(() => deviceA.delete(recursive: true));
      addTearDown(() => deviceB.delete(recursive: true));

      const backupPass = 'CloudMediaPortability!2026';

      // Device A: encrypt avatar under Key A and export backup + media sidecar.
      final keyA = VaultKeyDerivation.generateSalt(32);
      VaultMediaCipher.instance.setKeyForTesting(keyA);

      final avatarA = File(
        p.join(deviceA.path, 'NativeTavern', 'avatars', 'hero.png'),
      );
      await VaultMediaCipher.instance.writeFile(avatarA, _samplePngBytes);
      expect(
        VaultMediaCipher.isEncryptedBytes(await avatarA.readAsBytes()),
        isTrue,
      );

      final cloudA = CloudBackupService.forTesting(documentsDirectory: deviceA);
      final artifacts = await cloudA.createCloudBackupArtifacts(
        data: <String, dynamic>{
          'characters': <String, dynamic>{
            'c1': <String, dynamic>{
              'id': 'c1',
              'avatarPath': avatarA.path,
            },
          },
        },
        provider: CloudProvider.googleDrive,
        encryptionPassphrase: backupPass,
        options: const CloudBackupOptions(
          mediaCategories: <CloudMediaCategory>{
            CloudMediaCategory.characterImages,
          },
        ),
      );
      expect(artifacts.mediaFile, isNotNull);
      final mediaBytes = await artifacts.mediaFile!.readAsBytes();

      // Device B: fresh vault with a DIFFERENT Key B restores the media sidecar.
      final keyB = VaultKeyDerivation.generateSalt(32);
      VaultMediaCipher.instance.setKeyForTesting(keyB);

      final cloudB = CloudBackupService.forTesting(documentsDirectory: deviceB);
      final backupPackage = await cloudB.importFromFile(
        artifacts.dataFile,
        decryptionPassphrase: backupPass,
      );
      final restored = await cloudB.restoreMediaBytes(
        backupPackage: backupPackage,
        bytes: mediaBytes,
        decryptionPassphrase: backupPass,
      );
      expect(restored.restoredFiles, 1);

      final avatarB = File(
        p.join(deviceB.path, 'NativeTavern', 'avatars', 'hero.png'),
      );
      expect(avatarB.existsSync(), isTrue);
      // Restored file on Device B is encrypted at rest under Key B!
      final rawOnDeviceB = await avatarB.readAsBytes();
      expect(VaultMediaCipher.isEncryptedBytes(rawOnDeviceB), isTrue);
      expect(
        await VaultMediaCipher.instance.readFile(avatarB),
        equals(_samplePngBytes),
      );
    });

    testWidgets('VaultFileImage decodes and renders an encrypted PNG file',
        (tester) async {
      final tempDir = Directory.systemTemp.createTempSync('vault_img_ui_');
      addTearDown(() {
        PaintingBinding.instance.imageCache.clear();
        PaintingBinding.instance.imageCache.clearLiveImages();
        tempDir.deleteSync(recursive: true);
      });

      final key = VaultKeyDerivation.generateSalt(32);
      VaultMediaCipher.instance.setKeyForTesting(key);

      final encryptedPng = File(p.join(tempDir.path, 'avatar.png'));
      await tester.runAsync(
        () => VaultMediaCipher.instance.writeFile(encryptedPng, _samplePngBytes),
      );

      // Verify VaultFileImage decodes the encrypted PNG into a real 1x1 Image.
      final provider = VaultFileImage(encryptedPng);
      final decodedSize = await tester.runAsync(() async {
        final completer = provider.loadImage(
          provider,
          PaintingBinding.instance.instantiateImageCodecWithSize,
        );
        ImageInfo? info;
        Object? err;
        final done = ValueNotifier<bool>(false);
        final listener = ImageStreamListener(
          (imageInfo, _) {
            info = imageInfo;
            done.value = true;
          },
          onError: (e, _) {
            err = e;
            done.value = true;
          },
        );
        completer.addListener(listener);
        while (!done.value) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        completer.removeListener(listener);
        if (err != null) throw err!;
        final size = Size(
          info!.image.width.toDouble(),
          info!.image.height.toDouble(),
        );
        info!.dispose();
        return size;
      });
      expect(decodedSize, const Size(1, 1));

      // Verify the widget renders cleanly without invoking errorBuilder.
      var sawError = false;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: vaultEncryptedImageFile(
              encryptedPng,
              width: 32,
              height: 32,
              errorBuilder: (_, __, ___) {
                sawError = true;
                return const SizedBox.shrink();
              },
            ),
          ),
        ),
      );
      await tester.pump();
      expect(sawError, isFalse);
      expect(find.byType(Image), findsOneWidget);

      // Let the widget's async read finish and unmount before deleting tempDir on Windows.
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
      await tester.pumpWidget(const SizedBox.shrink());
      PaintingBinding.instance.imageCache.clear();
      PaintingBinding.instance.imageCache.clearLiveImages();
    });
  });
}
