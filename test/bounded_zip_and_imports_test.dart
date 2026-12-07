import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/data/models/character.dart';
import 'package:native_tavern/domain/services/cloud_backup_service.dart';
import 'package:native_tavern/domain/services/data_bank_ingestion_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:native_tavern/domain/services/import_service.dart';
import 'package:native_tavern/domain/services/live2d_import_service.dart';
import 'package:native_tavern/domain/services/live2d_service.dart';
import 'package:path/path.dart' as p;

/// Patches EVERY Local File Header (0x04034b50) and Central Directory File
/// Header (0x02014b50) inside [zipBytes] so their declared `uncompressedSize`
/// equals [fakeUncompressedSize], simulating a lying-header ZIP bomb where an
/// archive's metadata claims a tiny (or huge) size that disagrees with the real
/// deflate stream.
Uint8List _forgeZipUncompressedSizeHeaders(
  Uint8List zipBytes, {
  required int fakeUncompressedSize,
}) {
  final patched = Uint8List.fromList(zipBytes);
  final view = ByteData.sublistView(patched);

  for (var i = 0; i <= patched.length - 30; i++) {
    final sig = view.getUint32(i, Endian.little);
    if (sig == 0x04034b50) {
      // Local File Header: uncompressed size at offset +22
      view.setUint32(i + 22, fakeUncompressedSize, Endian.little);
    } else if (sig == 0x02014b50 && i <= patched.length - 46) {
      // Central Directory File Header: uncompressed size at offset +24
      view.setUint32(i + 24, fakeUncompressedSize, Endian.little);
    }
  }
  return patched;
}

/// Builds a compressed ZIP containing a single deflate entry of [realBytes]
/// bytes whose Local + Central headers lie and claim [fakeHeaderSize].
Uint8List _buildLyingHeaderZip({
  required String entryName,
  required int realBytes,
  required int fakeHeaderSize,
}) {
  final payload = Uint8List(realBytes); // all zeros -> high deflate ratio
  final archive = Archive()
    ..addFile(ArchiveFile(entryName, payload.length, payload));
  final encoded = Uint8List.fromList(ZipEncoder().encode(archive));
  return _forgeZipUncompressedSizeHeaders(
    encoded,
    fakeUncompressedSize: fakeHeaderSize,
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('R12: BoundedZipReader with lying ZIP headers', () {
    test('aborts mid-inflate when header claims 10 bytes but deflate stream expands to 256 KiB', () {
      final lyingBomb = _buildLyingHeaderZip(
        entryName: 'bomb.txt',
        realBytes: 256 * 1024,
        fakeHeaderSize: 10,
      );

      // Compressed payload is tiny (< 2 KiB), header lies about 10 bytes,
      // yet BoundedZipReader MUST abort at 8 KiB actual inflated bytes.
      expect(lyingBomb.length, lessThan(4096));
      expect(
        () => BoundedZipReader.decodeZipBytesBounded(
          lyingBomb,
          limits: const BoundedZipLimits(
            maxCompressedBytes: 64 * 1024,
            maxEntries: 10,
            maxEntryUncompressedBytes: 8 * 1024,
            maxTotalUncompressedBytes: 16 * 1024,
          ),
        ),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test('does not OOM when header lies and claims 2 GiB for a tiny 32-byte payload, and rejects mismatch', () {
      final hugeHeaderZip = _buildLyingHeaderZip(
        entryName: 'tiny.txt',
        realBytes: 32,
        fakeHeaderSize: 0x7fffffff, // ~2 GiB header lie
      );

      expect(
        () => BoundedZipReader.decodeZipBytesBounded(
          hugeHeaderZip,
          limits: const BoundedZipLimits(
            maxCompressedBytes: 64 * 1024,
            maxEntries: 10,
            maxEntryUncompressedBytes: 4096,
            maxTotalUncompressedBytes: 4096,
          ),
          verifyCrc: true,
        ),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test('enforces total decompressed budget across multiple lying-header entries', () {
      final payload = Uint8List(5 * 1024);
      final archive = Archive()
        ..addFile(ArchiveFile('a.txt', payload.length, payload))
        ..addFile(ArchiveFile('b.txt', payload.length, payload))
        ..addFile(ArchiveFile('c.txt', payload.length, payload));
      final forged = _forgeZipUncompressedSizeHeaders(
        Uint8List.fromList(ZipEncoder().encode(archive)),
        fakeUncompressedSize: 4,
      );

      expect(
        () => BoundedZipReader.decodeZipBytesBounded(
          forged,
          limits: const BoundedZipLimits(
            maxCompressedBytes: 64 * 1024,
            maxEntries: 10,
            maxEntryUncompressedBytes: 8 * 1024,
            maxTotalUncompressedBytes: 10 * 1024, // 3 * 5 KiB > 10 KiB
          ),
        ),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test('readFileWithCap rejects oversized files BEFORE loading them into memory', () async {
      final tempDir = await Directory.systemTemp.createTemp('bounded_file_');
      addTearDown(() => tempDir.delete(recursive: true));
      final bigFile = File(p.join(tempDir.path, 'big.bin'));
      await bigFile.writeAsBytes(Uint8List(4096));

      await expectLater(
        BoundedZipReader.readFileWithCap(bigFile, maxBytes: 1024),
        throwsA(isA<BoundedZipException>()),
      );
      final ok = await BoundedZipReader.readFileWithCap(bigFile, maxBytes: 4096);
      expect(ok.length, 4096);
    });
  });

  group('R12: Importers reject lying-header ZIP bombs and oversized text/HTML/PNG files', () {
    test('DataBankIngestionService rejects lying-header EPUB bomb and oversized plainText/markdown/HTML', () async {
      final tempDir = await Directory.systemTemp.createTemp('databank_r12_');
      addTearDown(() => tempDir.delete(recursive: true));

      // 1. Lying-header EPUB: header claims 10 bytes, real stream is 128 KiB.
      final lyingEpub = File(p.join(tempDir.path, 'lying.epub'));
      await lyingEpub.writeAsBytes(
        _buildLyingHeaderZip(
          entryName: 'META-INF/container.xml',
          realBytes: 128 * 1024,
          fakeHeaderSize: 10,
        ),
      );
      final epubService = DataBankIngestionService(
        maxEpubCompressedBytes: 64 * 1024,
        maxEpubEntryCount: 50,
        maxEpubUncompressedBytes: 8 * 1024,
      );
      await expectLater(
        epubService.ingest(
          DataBankIngestionRequest(
            sourceFile: lyingEpub,
            documentVersionId: 'epub-lying',
          ),
        ),
        throwsA(
          isA<DataBankIngestionException>().having(
            (e) => e.code,
            'code',
            DataBankIngestionFailureCode.corruptDocument,
          ),
        ),
      );

      // 2. Oversized plainText, markdown, and HTML files rejected before readAsBytes.
      final textService = DataBankIngestionService(maxTextDocumentBytes: 512);
      for (final ext in const <String>['.txt', '.md', '.html']) {
        final file = File(p.join(tempDir.path, 'oversized$ext'));
        await file.writeAsString('A' * 1024);
        await expectLater(
          textService.ingest(
            DataBankIngestionRequest(
              sourceFile: file,
              documentVersionId: 'doc-$ext',
            ),
          ),
          throwsA(
            isA<DataBankIngestionException>().having(
              (e) => e.code,
              'code',
              DataBankIngestionFailureCode.corruptDocument,
            ),
          ),
          reason: 'Oversized $ext file must be rejected',
        );
      }
    });

    test('ImportService rejects oversized PNG and lying-header CharX bomb', () async {
      final tempDir = await Directory.systemTemp.createTemp('import_r12_');
      addTearDown(() => tempDir.delete(recursive: true));
      final service = ImportService(tempDir.path);

      // Oversized PNG rejected before readAsBytes.
      final oversizedPng = File(p.join(tempDir.path, 'huge.png'));
      await oversizedPng.writeAsBytes(Uint8List(4096));
      await expectLater(
        service.importFromPng(oversizedPng.path, maxBytes: 1024),
        throwsA(isA<BoundedZipException>()),
      );

      // Lying-header CharX bomb: card.json claims 10 bytes, actually 128 KiB.
      final lyingCharX = File(p.join(tempDir.path, 'bomb.charx'));
      await lyingCharX.writeAsBytes(
        _buildLyingHeaderZip(
          entryName: 'card.json',
          realBytes: 128 * 1024,
          fakeHeaderSize: 10,
        ),
      );
      await expectLater(
        service.importFromCharX(
          lyingCharX.path,
          limits: const BoundedZipLimits(
            maxCompressedBytes: 64 * 1024,
            maxEntries: 50,
            maxEntryUncompressedBytes: 8 * 1024,
            maxTotalUncompressedBytes: 16 * 1024,
          ),
        ),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test('Live2DImportService rejects lying-header ZIP bomb', () async {
      final tempDir = await Directory.systemTemp.createTemp('live2d_r12_');
      addTearDown(() => tempDir.delete(recursive: true));
      final service = Live2DImportService(
        dataPath: tempDir.path,
        modelService: Live2DService(),
        archiveByteLimit: 64 * 1024,
        singleFileByteLimit: 8 * 1024,
        extractedByteLimit: 16 * 1024,
        entryLimit: 50,
      );

      final lyingZip = File(p.join(tempDir.path, 'bomb.zip'));
      await lyingZip.writeAsBytes(
        _buildLyingHeaderZip(
          entryName: 'model/demo.model3.json',
          realBytes: 128 * 1024,
          fakeHeaderSize: 10,
        ),
      );
      await expectLater(
        service.importZip(lyingZip),
        throwsA(isA<Live2DImportException>()),
      );
    });

    test('R4 & R12: CloudBackupService rejects lying-header ZIP bomb inside encrypted .ntm sidecar', () async {
      final tempDir = await Directory.systemTemp.createTemp('cloud_r12_');
      addTearDown(() => tempDir.delete(recursive: true));
      const pass = 'Strong-Cloud-Pass!2026';

      // Build an encrypted sidecar containing a lying-header bomb entry.
      final lyingZip = _buildLyingHeaderZip(
        entryName: 'files/nativeData/avatars/bomb.png',
        realBytes: 128 * 1024,
        fakeHeaderSize: 10,
      );
      final encryptedSidecar = await EncryptedBackupCrypto.encryptBytesPayload(
        lyingZip,
        pass,
        iterations: EncryptedBackupCrypto.minIterations,
      );

      final service = CloudBackupService.forTesting(
        documentsDirectory: tempDir,
        mediaZipLimits: const BoundedZipLimits(
          maxCompressedBytes: 64 * 1024,
          maxEntries: 20,
          maxEntryUncompressedBytes: 8 * 1024,
          maxTotalUncompressedBytes: 16 * 1024,
        ),
      );

      await expectLater(
        service.restoreMediaBytes(
          backupPackage: {
            'app': 'NativeTavern',
            'data': <String, dynamic>{},
            'media': {
              'fileName': 'bomb.ntm',
              'encrypted': true,
              'sha256': sha256.convert(encryptedSidecar).toString(),
            },
          },
          bytes: encryptedSidecar,
          decryptionPassphrase: pass,
        ),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test('B-Missed-4: ImportService export paths confine avatarPath to avatars directory', () async {
      final rootDir = await Directory.systemTemp.createTemp('import_avatar_');
      addTearDown(() => rootDir.delete(recursive: true));
      final dataDir = Directory(p.join(rootDir.path, 'data'));
      final avatarsDir = Directory(p.join(dataDir.path, 'avatars'));
      await avatarsDir.create(recursive: true);

      // Secret file outside avatars directory.
      final secretFile = File(p.join(dataDir.path, 'vault.sqlite'));
      final secretBytes = Uint8List.fromList('TOP-SECRET-VAULT-DATA'.codeUnits);
      await secretFile.writeAsBytes(secretBytes);

      // Valid avatar inside avatars directory.
      final validAvatar = File(p.join(avatarsDir.path, 'hero.png'));
      final validBytes = Uint8List.fromList(<int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
        0xDE, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
        0x44, 0xAE, 0x42, 0x60, 0x82,
      ]);
      await validAvatar.writeAsBytes(validBytes);

      final service = ImportService(dataDir.path);
      final now = DateTime.utc(2026, 12, 6);

      Character charWithAvatar(String avatarPath) => Character(
            id: 'c1',
            name: 'Hero',
            assets: CharacterAssets(avatarPath: avatarPath),
            createdAt: now,
            modifiedAt: now,
          );

      // 1. Traversal and outside absolute paths are rejected in exportToCharX
      //    (no avatar.png entry containing secret bytes) and exportToPng.
      for (final badPath in <String>[
        '../data/vault.sqlite',
        'avatars/../vault.sqlite',
        'vault.sqlite',
        secretFile.path,
      ]) {
        final charx = await service.exportToCharX(charWithAvatar(badPath), null);
        final decoded = ZipDecoder().decodeBytes(charx);
        expect(
          decoded.files.any((f) => f.name == 'avatar.png'),
          isFalse,
          reason: 'Rejected avatarPath "$badPath" must not be packed into CharX',
        );

        final png = await service.exportToPng(charWithAvatar(badPath), null);
        expect(
          String.fromCharCodes(png),
          isNot(contains('TOP-SECRET-VAULT-DATA')),
          reason: 'Rejected avatarPath "$badPath" must not leak into PNG export',
        );
      }

      // 2. Relative path inside avatars/ succeeds.
      final validCharx =
          await service.exportToCharX(charWithAvatar('avatars/hero.png'), null);
      final validArchive = ZipDecoder().decodeBytes(validCharx);
      final avatarEntry =
          validArchive.files.firstWhere((f) => f.name == 'avatar.png');
      expect(avatarEntry.content, equals(validBytes));
    });
  });
}
