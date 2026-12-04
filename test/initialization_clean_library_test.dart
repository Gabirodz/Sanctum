import 'dart:io';

import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart' hide Character;
import 'package:native_tavern/data/models/character.dart';
import 'package:native_tavern/data/repositories/character_repository.dart';
import 'package:native_tavern/data/repositories/world_info_repository.dart';
import 'package:native_tavern/presentation/providers/character_providers.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late AppDatabase database;
  late Directory tempDir;

  setUp(() {
    SharedPreferences.setMockInitialValues({});
    InitializationService.resetForTesting();
    database = AppDatabase.forTesting(NativeDatabase.memory());
    tempDir = Directory.systemTemp.createTempSync('nt_clean_library_test_');
  });

  tearDown(() async {
    InitializationService.resetForTesting();
    await database.close();
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  test(
      'fresh initialization leaves zero characters and still loads built-in world infos',
      () async {
    final initData = await InitializationService.initialize(
      database: database,
      dataPath: tempDir.path,
    );

    expect(initData.database, same(database));
    expect(initData.dataPath, tempDir.path);
    expect(Directory('${tempDir.path}/characters').existsSync(), isTrue);
    expect(Directory('${tempDir.path}/worlds').existsSync(), isTrue);

    final characterRepo = CharacterRepository(database, tempDir.path);
    expect(await characterRepo.getAllCharacters(), isEmpty);
    expect(await characterRepo.getCharacterCount(), 0);

    final worldInfoRepo = WorldInfoRepository(database);
    final worldInfos = await worldInfoRepo.getAllWorldInfos();
    expect(
      worldInfos.map((w) => w.id),
      containsAll(<String>[
        'builtin_spirit_realm_cultivation',
        'builtin_guardian_universe',
        'builtin_eldia_legend',
      ]),
    );
    expect(worldInfos.any((w) => w.entries.isNotEmpty), isTrue);

    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getBool('builtin_worldinfos_loaded'), isTrue);
    expect(prefs.containsKey('default_character_created'), isFalse);
    expect(prefs.containsKey('builtin_characters_v22_loaded'), isFalse);
  });

  test(
      'CharacterRepository.loadBuiltInCharacters is a harmless no-op leaving 0 characters',
      () async {
    final characterRepo = CharacterRepository(database, tempDir.path);

    await characterRepo.loadBuiltInCharacters();

    expect(await characterRepo.getAllCharacters(), isEmpty);
    expect(await characterRepo.getCharacterCount(), 0);

    final now = DateTime.utc(2026, 12, 4);
    await characterRepo.createCharacter(
      Character(
        id: 'user-created-1',
        name: 'Custom Character',
        createdAt: now,
        modifiedAt: now,
      ),
    );
    expect(await characterRepo.getCharacterCount(), 1);
  });

  test(
      'characterListProvider handles empty library cleanly and supports adding characters',
      () async {
    final characterRepo = CharacterRepository(database, tempDir.path);
    final container = ProviderContainer(
      overrides: [
        characterRepositoryProvider.overrideWithValue(characterRepo),
      ],
    );
    addTearDown(container.dispose);

    final initial = await container.read(characterListProvider.future);
    expect(initial, isEmpty);

    final notifier = container.read(characterListProvider.notifier);
    await notifier.loadMore();
    await notifier.setQuery('missing');
    expect(container.read(characterListProvider).valueOrNull, isEmpty);

    await notifier.setQuery('');
    final now = DateTime.utc(2026, 12, 4);
    await notifier.addCharacter(
      Character(
        id: 'imported-1',
        name: 'Imported Character',
        createdAt: now,
        modifiedAt: now,
      ),
    );
    final updated = container.read(characterListProvider).valueOrNull;
    expect(updated, hasLength(1));
    expect(updated!.first.name, 'Imported Character');
  });
}
