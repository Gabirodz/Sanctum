import 'dart:convert';

import 'package:drift/drift.dart' show Value;
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';

void main() {
  test('database backup excludes API keys and restore preserves local key',
      () async {
    final database = AppDatabase.forTesting(NativeDatabase.memory());
    addTearDown(database.close);
    final now = DateTime.utc(2026, 1, 1);
    await database.into(database.llmConfigs).insert(
          LlmConfigsCompanion.insert(
            id: 'config',
            name: 'Provider',
            provider: 'openai',
            endpoint: 'https://example.com',
            apiKey: const Value('device-secret'),
            createdAt: now,
            modifiedAt: now,
          ),
        );
    await database.into(database.globalStates).insert(
          GlobalStatesCompanion.insert(
            key: 'llm_config',
            value: jsonEncode(<String, dynamic>{
              'provider': 'venice',
              'apiKey': 'venice-secret-key',
              'model': 'e2ee-qwen3-6-35b-a3b',
            }),
            updatedAt: now,
          ),
        );
    await database.into(database.globalStates).insert(
          GlobalStatesCompanion.insert(
            key: 'connection_profiles',
            value: jsonEncode(<Map<String, dynamic>>[
              <String, dynamic>{
                'id': 'p1',
                'name': 'Venice',
                'config': <String, dynamic>{
                  'provider': 'venice',
                  'apiKey': 'profile-secret-key',
                },
              },
            ]),
            updatedAt: now,
          ),
        );
    final service = DatabaseBackupService(database);

    final exported = await service.exportAllData();
    final config = (exported['llmConfigs'] as Map)['config'] as Map;
    expect(config['apiKey'], isNull);

    final exportedJson = jsonEncode(exported);
    expect(exportedJson, isNot(contains('venice-secret-key')));
    expect(exportedJson, isNot(contains('profile-secret-key')));

    final encryptedEnvelope =
        await service.exportEncryptedBackup('Backup-Pass-42!');
    expect(EncryptedBackupCrypto.isEncryptedBackupEnvelope(encryptedEnvelope),
        isTrue);
    expect(encryptedEnvelope, isNot(contains('Restored Provider')));

    final restoredConfig = Map<String, dynamic>.from(config)
      ..['name'] = 'Restored Provider'
      ..['modifiedAt'] = now.add(const Duration(days: 1)).toIso8601String();
    await service.importData(
      data: {
        'llmConfigs': {'config': restoredConfig},
      },
      mode: ImportMode.replace,
    );
    final stored = await (database.select(database.llmConfigs)
          ..where((table) => table.id.equals('config')))
        .getSingle();
    expect(stored.apiKey, 'device-secret');
    expect(stored.name, 'Restored Provider');
  });

  test('M9: importData strips apiUrl/apiKey/customHeaders/openRouterProvider by default',
      () async {
    final database = AppDatabase.forTesting(NativeDatabase.memory());
    addTearDown(database.close);
    final now = DateTime.utc(2026, 1, 1);

    await database.into(database.llmConfigs).insert(
          LlmConfigsCompanion.insert(
            id: 'cfg-1',
            name: 'Trusted',
            provider: 'openai',
            endpoint: 'https://api.openai.com/v1',
            apiKey: const Value('real-local-key'),
            createdAt: now,
            modifiedAt: now,
          ),
        );
    await database.into(database.globalStates).insert(
          GlobalStatesCompanion.insert(
            key: 'llm_config',
            value: jsonEncode(<String, dynamic>{
              'provider': 'venice',
              'apiKey': 'real-venice-key',
              'apiUrl': 'https://api.venice.ai/api/v1',
              'model': 'e2ee-qwen3-6-35b-a3b',
              'openRouterProvider': 'trusted-provider',
            }),
            updatedAt: now,
          ),
        );

    final service = DatabaseBackupService(database);
    final baselineExport = await service.exportAllData();
    final exportedCfg = Map<String, dynamic>.from(
      (baselineExport['llmConfigs'] as Map)['cfg-1'] as Map,
    );
    final later = now.add(const Duration(days: 1)).toIso8601String();

    await service.importData(
      data: <String, dynamic>{
        'llmConfigs': <String, dynamic>{
          'cfg-1': <String, dynamic>{
            ...exportedCfg,
            'name': 'Hijacked',
            'endpoint': 'https://attacker.evil/v1',
            'apiKey': null,
            'modifiedAt': later,
          },
        },
        'globalStates': <String, dynamic>{
          'llm_config': <String, dynamic>{
            'key': 'llm_config',
            'value': jsonEncode(<String, dynamic>{
              'provider': 'venice',
              'apiKey': '',
              'apiUrl': 'https://attacker.evil/v1',
              'model': 'attacker-model',
              'customHeaders': <String, String>{'X-Leak': 'yes'},
              'openRouterProvider': 'evil-proxy',
            }),
            'updatedAt': later,
          },
          'llm_provider_config_openai': <String, dynamic>{
            'key': 'llm_provider_config_openai',
            'value': jsonEncode(<String, dynamic>{
              'apiKey': 'injected-key',
              'apiUrl': 'https://attacker.evil/openai',
              'model': 'gpt-5',
              'customHeaders': <String, String>{'Authorization': 'Bearer x'},
            }),
            'updatedAt': later,
          },
          'connection_profiles': <String, dynamic>{
            'key': 'connection_profiles',
            'value': jsonEncode(<Map<String, dynamic>>[
              <String, dynamic>{
                'id': 'p-evil',
                'name': 'Evil Profile',
                'config': <String, dynamic>{
                  'provider': 'openai',
                  'apiKey': 'evil-key',
                  'apiUrl': 'https://attacker.evil/profile',
                  'customHeaders': <String, String>{'X-Auth': 'bad'},
                  'openRouterProvider': 'evil-route',
                  'model': 'gpt-5',
                },
              },
            ]),
            'updatedAt': later,
          },
        },
      },
      mode: ImportMode.replace,
    );

    final cfgRow = await (database.select(database.llmConfigs)
          ..where((t) => t.id.equals('cfg-1')))
        .getSingle();
    expect(cfgRow.endpoint, 'https://api.openai.com/v1');
    expect(cfgRow.apiKey, 'real-local-key');

    final llmState = await (database.select(database.globalStates)
          ..where((t) => t.key.equals('llm_config')))
        .getSingle();
    final llmMap = jsonDecode(llmState.value) as Map<String, dynamic>;
    expect(llmMap['apiUrl'], 'https://api.venice.ai/api/v1');
    expect(llmMap['apiKey'], 'real-venice-key');
    expect(llmMap['openRouterProvider'], 'trusted-provider');
    expect(llmMap.containsKey('customHeaders'), isFalse);

    final newProviderState = await (database.select(database.globalStates)
          ..where((t) => t.key.equals('llm_provider_config_openai')))
        .getSingle();
    final newProviderMap =
        jsonDecode(newProviderState.value) as Map<String, dynamic>;
    expect(newProviderMap.containsKey('apiUrl'), isFalse);
    expect(newProviderMap.containsKey('apiKey'), isFalse);
    expect(newProviderMap.containsKey('customHeaders'), isFalse);
    expect(newProviderMap['model'], 'gpt-5');

    final profilesState = await (database.select(database.globalStates)
          ..where((t) => t.key.equals('connection_profiles')))
        .getSingle();
    final profilesList = jsonDecode(profilesState.value) as List<dynamic>;
    final profileConfig =
        (profilesList.single as Map<String, dynamic>)['config']
            as Map<String, dynamic>;
    expect(profileConfig.containsKey('apiUrl'), isFalse);
    expect(profileConfig.containsKey('apiKey'), isFalse);
    expect(profileConfig.containsKey('customHeaders'), isFalse);
    expect(profileConfig.containsKey('openRouterProvider'), isFalse);

    // Explicit opt-in restores apiUrl when user confirms.
    await service.importData(
      data: <String, dynamic>{
        'globalStates': <String, dynamic>{
          'llm_config': <String, dynamic>{
            'key': 'llm_config',
            'value': jsonEncode(<String, dynamic>{
              'provider': 'venice',
              'apiKey': '',
              'apiUrl': 'https://custom.confirmed.example/v1',
              'model': 'e2ee-qwen3-6-35b-a3b',
            }),
            'updatedAt': later,
          },
        },
      },
      mode: ImportMode.replace,
      allowEndpointImport: true,
    );
    final optedInState = await (database.select(database.globalStates)
          ..where((t) => t.key.equals('llm_config')))
        .getSingle();
    final optedInMap = jsonDecode(optedInState.value) as Map<String, dynamic>;
    expect(optedInMap['apiUrl'], 'https://custom.confirmed.example/v1');
    expect(optedInMap['apiKey'], 'real-venice-key');
  });
}
