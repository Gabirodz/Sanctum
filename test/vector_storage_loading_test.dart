import 'dart:convert';
import 'dart:io';

import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/vector_storage_service.dart';
import 'package:native_tavern/presentation/providers/vector_storage_providers.dart';
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';

class _FakePathProvider extends PathProviderPlatform {
  final String path;

  _FakePathProvider(this.path);

  @override
  Future<String?> getApplicationDocumentsPath() async => path;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('collection notifier waits for an in-flight disk load', () async {
    final tempDir = Directory.systemTemp.createTempSync('nt_vector_load');
    addTearDown(() => tempDir.deleteSync(recursive: true));
    PathProviderPlatform.instance = _FakePathProvider(tempDir.path);

    final storageDir = Directory('${tempDir.path}/NativeTavern')..createSync();
    File('${storageDir.path}/vector_collections.json').writeAsStringSync(
      jsonEncode([
        {
          'id': 'persisted-collection',
          'name': 'Persisted',
          'dimensions': 1536,
          'documents': [],
          'createdAt': DateTime(2026).toIso8601String(),
          'updatedAt': DateTime(2026).toIso8601String(),
        }
      ]),
    );

    final service = VectorStorageService();
    final load = service.load();
    final notifier = VectorCollectionsNotifier(service);
    addTearDown(notifier.dispose);

    await load;
    await Future<void>.delayed(Duration.zero);

    expect(notifier.state.map((collection) => collection.id),
        contains('persisted-collection'));
  });

  test('encrypts vector_collections.json at rest and refuses plaintext writes when locked',
      () async {
    final db = AppDatabase.forTesting(NativeDatabase.memory());
    addTearDown(db.close);
    addTearDown(VaultMediaCipher.instance.resetForTesting);
    final tempDir = Directory.systemTemp.createTempSync('nt_vector_enc');
    addTearDown(() => tempDir.deleteSync(recursive: true));
    PathProviderPlatform.instance = _FakePathProvider(tempDir.path);

    await VaultMediaCipher.instance.initializeFromDatabase(db);
    final service = VectorStorageService();
    final col = service.createCollection(name: 'Private Notes');
    service.addDocument(
      collectionId: col.id,
      content: 'CONFIDENTIAL_VECTOR_CHUNK_99',
    );
    await service.persist();

    final file = File('${tempDir.path}/NativeTavern/vector_collections.json');
    final diskBytes = await file.readAsBytes();
    expect(VaultMediaCipher.isEncryptedBytes(diskBytes), isTrue);
    expect(
      utf8.decode(diskBytes, allowMalformed: true),
      isNot(contains('CONFIDENTIAL_VECTOR_CHUNK_99')),
    );

    // Reloading with the active vault key decrypts the document cleanly.
    final reloaded = VectorStorageService();
    await reloaded.load();
    expect(
      reloaded.getCollection(col.id)?.documents.single.content,
      'CONFIDENTIAL_VECTOR_CHUNK_99',
    );

    // Locking the vault prevents subsequent plaintext writes.
    VaultMediaCipher.instance.clearKey();
    service.addDocument(
      collectionId: col.id,
      content: 'LOCKED_WRITE_MUST_NOT_LAND',
    );
    await service.persist();
    expect(await file.readAsBytes(), equals(diskBytes));
  });
}
