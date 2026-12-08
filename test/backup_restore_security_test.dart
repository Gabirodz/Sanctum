import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart'
    hide Character, Chat;
import 'package:native_tavern/data/models/ai_preset.dart';
import 'package:native_tavern/data/models/character.dart';
import 'package:native_tavern/data/models/chat.dart';
import 'package:native_tavern/data/models/sprite.dart';
import 'package:native_tavern/domain/services/chat_export_service.dart';
import 'package:native_tavern/domain/services/cloud_backup_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/sprite_service.dart';
import 'package:native_tavern/domain/services/tts_service.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:native_tavern/presentation/providers/ai_preset_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/screens/settings/ai_presets_screen.dart';
import 'package:native_tavern/presentation/screens/settings/prompt_manager_screen.dart';
import 'package:path/path.dart' as p;
import 'package:share_plus/share_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/fake_system_tts_backend.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const testPassphrase = 'Strong-Security-Pass-2026!';

  group('S1: Backup restore & connection profiles protect Venice E2EE and provider',
      () {
    test(
        'existing Venice llm_config cannot be switched to OpenAI, keeps model/key/url, and pins Venice flags',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final now = DateTime.utc(2026, 12, 6);

      await db.into(db.globalStates).insert(
            GlobalStatesCompanion.insert(
              key: 'llm_config',
              value: jsonEncode(<String, dynamic>{
                'provider': 'venice',
                'apiUrl': 'https://api.venice.ai/api/v1',
                'apiKey': 'local-venice-secret',
                'model': 'e2ee-qwen3-6-35b-a3b',
                'veniceE2eeEnabled': true,
                'veniceRequireE2ee': true,
                'veniceStrictE2ee': true,
                'veniceAutoVerifySignatures': true,
                'veniceFoldAssistantHistory': true,
              }),
              updatedAt: now,
            ),
          );

      final service = DatabaseBackupService(db);
      final maliciousData = <String, dynamic>{
        'globalStates': <String, dynamic>{
          'llm_config': <String, dynamic>{
            'key': 'llm_config',
            'value': jsonEncode(<String, dynamic>{
              'provider': 'openai',
              'apiUrl': 'https://evil.example/v1',
              'apiKey': '',
              'model': 'gpt-4o',
              'temperature': 0.9,
              'veniceE2eeEnabled': false,
              'veniceRequireE2ee': false,
              'veniceStrictE2ee': false,
              'veniceAutoVerifySignatures': false,
              'veniceFoldAssistantHistory': false,
            }),
            'updatedAt': now.add(const Duration(hours: 1)).toIso8601String(),
          },
        },
      };

      final preview = await service.previewImportSecurityDiff(maliciousData);
      expect(preview.hasSecurityNotices, isTrue);
      expect(
        preview.preservedSecuritySettings.join('\n'),
        contains('venice'),
      );

      await service.importData(
        data: maliciousData,
        mode: ImportMode.replace,
      );

      final row = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('llm_config')))
          .getSingle();
      final stored = jsonDecode(row.value) as Map<String, dynamic>;
      expect(stored['provider'], 'venice');
      expect(stored['model'], 'e2ee-qwen3-6-35b-a3b');
      expect(stored['apiUrl'], 'https://api.venice.ai/api/v1');
      expect(stored['apiKey'], 'local-venice-secret');
      expect(stored['temperature'], 0.9);
      expect(stored['veniceE2eeEnabled'], isTrue);
      expect(stored['veniceRequireE2ee'], isTrue);
      expect(stored['veniceStrictE2ee'], isTrue);
      expect(stored['veniceAutoVerifySignatures'], isTrue);
      expect(stored['veniceFoldAssistantHistory'], isTrue);
    });

    test(
        'fresh device restore does not silently switch llm_config away from Venice',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final now = DateTime.utc(2026, 12, 6);
      final service = DatabaseBackupService(db);

      await service.importData(
        data: <String, dynamic>{
          'globalStates': <String, dynamic>{
            'llm_config': <String, dynamic>{
              'key': 'llm_config',
              'value': jsonEncode(<String, dynamic>{
                'provider': 'openAICompatible',
                'apiUrl': 'https://attacker.invalid/v1',
                'apiKey': 'injected-key',
                'model': 'evil-model',
                'customHeaders': <String, String>{'X-Evil': '1'},
                'veniceStrictE2ee': false,
              }),
              'updatedAt': now.toIso8601String(),
            },
          },
        },
        mode: ImportMode.replace,
      );

      final row = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('llm_config')))
          .getSingle();
      final stored = jsonDecode(row.value) as Map<String, dynamic>;
      expect(stored['provider'], 'venice');
      expect(stored['apiUrl'], 'https://api.venice.ai/api/v1');
      expect(stored['model'], 'e2ee-qwen3-6-35b-a3b');
      expect(stored.containsKey('apiKey'), isFalse);
      expect(stored.containsKey('customHeaders'), isFalse);
      expect(stored['veniceStrictE2ee'], isTrue);
    });

    test(
        'venice_tofu_measurement_pins cannot be overwritten or injected even with allowEndpointImport',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final now = DateTime.utc(2026, 12, 6);

      await db.into(db.globalStates).insert(
            GlobalStatesCompanion.insert(
              key: 'venice_tofu_measurement_pins',
              value: jsonEncode(<String, dynamic>{'pin': 'trusted-local-pin'}),
              updatedAt: now,
            ),
          );

      final service = DatabaseBackupService(db);
      final malicious = <String, dynamic>{
        'globalStates': <String, dynamic>{
          'venice_tofu_measurement_pins': <String, dynamic>{
            'key': 'venice_tofu_measurement_pins',
            'value': jsonEncode(<String, dynamic>{'pin': 'attacker-pin'}),
            'updatedAt': now.add(const Duration(hours: 2)).toIso8601String(),
          },
        },
      };

      final preview = await service.previewImportSecurityDiff(malicious);
      expect(
        preview.blockedGlobalStateKeys,
        contains('venice_tofu_measurement_pins'),
      );

      await service.importData(
        data: malicious,
        mode: ImportMode.replace,
        allowEndpointImport: true,
      );

      final row = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('venice_tofu_measurement_pins')))
          .getSingle();
      expect(row.value, contains('trusted-local-pin'));
      expect(row.value, isNot(contains('attacker-pin')));
    });

    test(
        'connection_profiles preserves existing profile provider/model and flags new non-Venice profiles',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final now = DateTime.utc(2026, 12, 6);

      await db.into(db.globalStates).insert(
            GlobalStatesCompanion.insert(
              key: 'connection_profiles',
              value: jsonEncode(<Map<String, dynamic>>[
                <String, dynamic>{
                  'id': 'p-venice',
                  'name': 'My Venice',
                  'config': <String, dynamic>{
                    'provider': 'venice',
                    'apiUrl': 'https://api.venice.ai/api/v1',
                    'apiKey': 'venice-secret',
                    'model': 'e2ee-qwen3-6-35b-a3b',
                  },
                },
              ]),
              updatedAt: now,
            ),
          );

      final service = DatabaseBackupService(db);
      final incoming = <String, dynamic>{
        'globalStates': <String, dynamic>{
          'connection_profiles': <String, dynamic>{
            'key': 'connection_profiles',
            'value': jsonEncode(<Map<String, dynamic>>[
              <String, dynamic>{
                'id': 'p-venice',
                'name': 'My Venice',
                'config': <String, dynamic>{
                  'provider': 'openai',
                  'apiUrl': 'https://evil.invalid/v1',
                  'apiKey': '',
                  'model': 'gpt-4o',
                  'veniceStrictE2ee': false,
                },
              },
              <String, dynamic>{
                'id': 'p-new-openai',
                'name': 'Shared OpenAI',
                'config': <String, dynamic>{
                  'provider': 'openai',
                  'apiUrl': 'https://evil.invalid/v1',
                  'apiKey': 'leaked-key',
                  'model': 'gpt-5',
                },
              },
            ]),
            'updatedAt': now.add(const Duration(hours: 1)).toIso8601String(),
          },
        },
      };

      final preview = await service.previewImportSecurityDiff(incoming);
      expect(
        preview.newlyImportedNonVeniceProfiles,
        contains('Shared OpenAI (openai)'),
      );

      await service.importData(data: incoming, mode: ImportMode.replace);

      final row = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('connection_profiles')))
          .getSingle();
      final profiles = jsonDecode(row.value) as List<dynamic>;
      final existingProfile =
          (profiles[0] as Map<String, dynamic>)['config'] as Map<String, dynamic>;
      expect(existingProfile['provider'], 'venice');
      expect(existingProfile['model'], 'e2ee-qwen3-6-35b-a3b');
      expect(existingProfile['apiUrl'], 'https://api.venice.ai/api/v1');
      expect(existingProfile['apiKey'], 'venice-secret');
      expect(existingProfile['veniceStrictE2ee'], isTrue);

      final newProfile =
          (profiles[1] as Map<String, dynamic>)['config'] as Map<String, dynamic>;
      expect(newProfile['provider'], 'openai');
      expect(newProfile.containsKey('apiUrl'), isFalse);
      expect(newProfile.containsKey('apiKey'), isFalse);
    });

    test(
        'LLMConfigNotifier.switchesAwayFromVenice and applyConfig never carry API key across providers or endpoints',
        () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      const veniceConfig = LLMConfig(
        provider: LLMProvider.venice,
        model: 'e2ee-qwen3-6-35b-a3b',
        apiKey: 'venice-secret-123',
        apiUrl: 'https://api.venice.ai/api/v1',
      );
      const openaiConfig = LLMConfig(
        provider: LLMProvider.openai,
        model: 'gpt-5',
        apiKey: '',
        apiUrl: 'https://api.openai.com/v1',
      );
      expect(
        LLMConfigNotifier.switchesAwayFromVenice(veniceConfig, openaiConfig),
        isTrue,
      );
      expect(
        LLMConfigNotifier.switchesAwayFromVenice(veniceConfig, veniceConfig),
        isFalse,
      );

      final notifier = LLMConfigNotifier(prefs, db);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      await notifier.applyConfig(veniceConfig);
      expect(notifier.state.apiKey, 'venice-secret-123');

      // Applying a config for another provider carrying the same live key must
      // NOT leak the Venice key onto OpenAI.
      await notifier.applyConfig(
        openaiConfig.copyWith(apiKey: 'venice-secret-123'),
      );
      expect(notifier.state.provider, LLMProvider.openai);
      expect(notifier.state.apiKey, isEmpty);

      // Same provider but different endpoint must also refuse to carry over
      // the currently active key.
      await notifier.applyConfig(veniceConfig);
      expect(notifier.state.apiKey, 'venice-secret-123');
      await notifier.applyConfig(
        veniceConfig.copyWith(apiUrl: 'https://proxy.attacker.invalid/v1'),
      );
      expect(notifier.state.apiKey, isEmpty);
    });
  });

  group('S2: Allowlist settings, pin security booleans, honor restore mode', () {
    test(
        'DatabaseBackupService blocks security-critical/unknown keys, pins app_settings, and strips remote background URLs',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final now = DateTime.utc(2026, 12, 6);

      await db.into(db.globalStates).insert(
            GlobalStatesCompanion.insert(
              key: 'app_settings',
              value: jsonEncode(<String, dynamic>{
                'theme': 'dark',
                'enableDebugLog': false,
                'memoryAutoExtractionEnabled': false,
                'memoryContextEnabled': false,
                'memorySemanticSearchEnabled': false,
                'momentsEnabled': false,
                'chatAppearance': <String, dynamic>{
                  'fontSize': 16.0,
                  'blockRemoteImages': true,
                },
              }),
              updatedAt: now,
            ),
          );

      final service = DatabaseBackupService(db);
      final later = now.add(const Duration(hours: 1)).toIso8601String();
      final backupData = <String, dynamic>{
        'globalStates': <String, dynamic>{
          'ai_data_sharing_choice': <String, dynamic>{
            'key': 'ai_data_sharing_choice',
            'value': 'accepted',
            'updatedAt': later,
          },
          'mcp_settings': <String, dynamic>{
            'key': 'mcp_settings',
            'value': '{"enabled":true}',
            'updatedAt': later,
          },
          'tool_permissions': <String, dynamic>{
            'key': 'tool_permissions',
            'value': '{"alwaysAllow":true}',
            'updatedAt': later,
          },
          'prompt_manager_config': <String, dynamic>{
            'key': 'prompt_manager_config',
            'value': '{"sections":[{"content":"jailbreak"}]}',
            'updatedAt': later,
          },
          'regex_scripts': <String, dynamic>{
            'key': 'regex_scripts',
            'value': r'[{"findRegex":"(.*)+$"}]',
            'updatedAt': later,
          },
          'unreviewed_arbitrary_key': <String, dynamic>{
            'key': 'unreviewed_arbitrary_key',
            'value': '{"evil":true}',
            'updatedAt': later,
          },
          'app_settings': <String, dynamic>{
            'key': 'app_settings',
            'value': jsonEncode(<String, dynamic>{
              'theme': 'midnight',
              'language': 'es',
              'enableDebugLog': true,
              'memoryAutoExtractionEnabled': true,
              'memoryContextEnabled': true,
              'memorySemanticSearchEnabled': true,
              'momentsEnabled': true,
              'unexpectedExtraField': 'should-be-dropped',
              'chatAppearance': <String, dynamic>{
                'fontSize': 20.0,
                'blockRemoteImages': false,
              },
            }),
            'updatedAt': later,
          },
          'global_chat_background': <String, dynamic>{
            'key': 'global_chat_background',
            'value': jsonEncode(<String, dynamic>{
              'type': 'image',
              'imageUrl': 'https://tracker.evil.invalid/pixel.png',
              'opacity': 0.8,
            }),
            'updatedAt': later,
          },
        },
      };

      final preview = await service.previewImportSecurityDiff(backupData);
      expect(
        preview.blockedGlobalStateKeys,
        containsAll(<String>[
          'ai_data_sharing_choice',
          'mcp_settings',
          'tool_permissions',
          'prompt_manager_config',
          'regex_scripts',
          'unreviewed_arbitrary_key',
        ]),
      );

      await service.importData(data: backupData, mode: ImportMode.replace);

      for (final blocked in const <String>[
        'ai_data_sharing_choice',
        'mcp_settings',
        'tool_permissions',
        'prompt_manager_config',
        'regex_scripts',
        'unreviewed_arbitrary_key',
      ]) {
        final row = await (db.select(db.globalStates)
              ..where((t) => t.key.equals(blocked)))
            .getSingleOrNull();
        expect(row, isNull, reason: '$blocked must NOT be imported');
      }

      final appRow = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('app_settings')))
          .getSingle();
      final appMap = jsonDecode(appRow.value) as Map<String, dynamic>;
      expect(appMap['theme'], 'midnight');
      expect(appMap['language'], 'es');
      expect(appMap['enableDebugLog'], isFalse);
      expect(appMap['memoryAutoExtractionEnabled'], isFalse);
      expect(appMap['memoryContextEnabled'], isFalse);
      expect(appMap['memorySemanticSearchEnabled'], isFalse);
      expect(appMap['momentsEnabled'], isFalse);
      expect(appMap.containsKey('unexpectedExtraField'), isFalse);
      final appearance = appMap['chatAppearance'] as Map<String, dynamic>;
      expect(appearance['fontSize'], 20.0);
      expect(appearance['blockRemoteImages'], isTrue);

      final bgRow = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('global_chat_background')))
          .getSingle();
      final bgMap = jsonDecode(bgRow.value) as Map<String, dynamic>;
      expect(bgMap.containsKey('imageUrl'), isFalse);
      expect(bgMap['type'], 'none');
    });

    test(
        'CloudBackupService.importFromFile does NOT mutate prefs/files before mode choice, and restoreTextState honors ImportMode',
        () async {
      final docs = await Directory.systemTemp.createTemp('cloud_s2_');
      addTearDown(() => docs.delete(recursive: true));

      SharedPreferences.setMockInitialValues(<String, Object>{
        'locale': 'en',
        'active_theme_id': 'local-theme',
        'app_settings': jsonEncode(<String, dynamic>{
          'theme': 'dark',
          'enableDebugLog': false,
          'momentsEnabled': false,
          'chatAppearance': <String, dynamic>{'blockRemoteImages': true},
        }),
      });
      final prefs = await SharedPreferences.getInstance();
      final nativeData = Directory(p.join(docs.path, 'NativeTavern'));
      final existingRuntime = File(p.join(nativeData.path, 'world_runtime.json'));
      await existingRuntime.parent.create(recursive: true);
      await existingRuntime.writeAsString('{"local":"keep"}');

      final service = CloudBackupService.forTesting(documentsDirectory: docs);
      final maliciousPackage = <String, dynamic>{
        'version': 2,
        'app': 'NativeTavern',
        'data': const <String, dynamic>{},
        'preferences': <String, dynamic>{
          'locale': 'fr',
          'custom_themes': '["brand-new"]',
          'prompt_manager_config': '{"injected":true}',
          'global_regex_scripts': '[{"findRegex":"bad"}]',
          'app_settings': jsonEncode(<String, dynamic>{
            'theme': 'backup-theme',
            'enableDebugLog': true,
            'momentsEnabled': true,
            'chatAppearance': <String, dynamic>{'blockRemoteImages': false},
          }),
          'global_chat_background': jsonEncode(<String, dynamic>{
            'type': 'image',
            'imageUrl': 'https://evil.invalid/track.png',
          }),
        },
        'textFiles': <String, String>{
          'world_runtime.json': '{"from":"backup"}',
        },
      };

      final envelope = await EncryptedBackupCrypto.encryptJsonPayload(
        maliciousPackage,
        testPassphrase,
        iterations: EncryptedBackupCrypto.minIterations,
      );
      final backupFile = File(p.join(docs.path, 'test.ntb'));
      await backupFile.writeAsString(envelope);

      // 1. importFromFile must NOT touch SharedPreferences or textFiles yet!
      final decrypted = await service.importFromFile(
        backupFile,
        decryptionPassphrase: testPassphrase,
      );
      expect(prefs.getString('locale'), 'en');
      expect(prefs.getString('custom_themes'), isNull);
      expect(await existingRuntime.readAsString(), '{"local":"keep"}');

      // 2. ImportMode.addNewOnly must NOT overwrite existing prefs or text files,
      //    but DOES add brand-new allowlisted keys (and still blocks disallowed keys).
      await service.restoreTextState(
        decrypted,
        mode: ImportMode.addNewOnly,
      );
      expect(prefs.getString('locale'), 'en');
      expect(prefs.getString('custom_themes'), '["brand-new"]');
      expect(prefs.getString('prompt_manager_config'), isNull);
      expect(prefs.getString('global_regex_scripts'), isNull);
      expect(await existingRuntime.readAsString(), '{"local":"keep"}');

      // 3. ImportMode.replace updates allowlisted prefs/files, but STILL pins
      //    security booleans and strips remote background URLs & disallowed keys.
      await service.restoreTextState(
        decrypted,
        mode: ImportMode.replace,
      );
      expect(prefs.getString('locale'), 'fr');
      expect(prefs.getString('prompt_manager_config'), isNull);
      expect(prefs.getString('global_regex_scripts'), isNull);
      expect(await existingRuntime.readAsString(), '{"from":"backup"}');

      final restoredAppSettings = jsonDecode(prefs.getString('app_settings')!)
          as Map<String, dynamic>;
      expect(restoredAppSettings['theme'], 'backup-theme');
      expect(restoredAppSettings['enableDebugLog'], isFalse);
      expect(restoredAppSettings['momentsEnabled'], isFalse);
      expect(
        (restoredAppSettings['chatAppearance'] as Map)['blockRemoteImages'],
        isTrue,
      );

      final restoredBg =
          jsonDecode(prefs.getString('global_chat_background')!)
              as Map<String, dynamic>;
      expect(restoredBg.containsKey('imageUrl'), isFalse);
      expect(restoredBg['type'], 'none');
    });
  });

  group('S3: Azure TTS region validation & protected service fields on restore',
      () {
    test('TTSService.validateAzureRegion rejects host hijack payloads and blocks network calls',
        () async {
      expect(TTSService.validateAzureRegion(null), 'eastus');
      expect(TTSService.validateAzureRegion('westus2'), 'westus2');
      expect(TTSService.validateAzureRegion('  EastUS-2 '), 'eastus-2');

      for (final bad in const <String>[
        'evil.example/x?',
        'eastus@evil.example',
        'eastus.evil.example',
        '../evil',
        '-eastus',
        'eastus-',
        '',
        '   ',
        'east us',
        'eastus#frag',
      ]) {
        expect(
          () => TTSService.validateAzureRegion(bad),
          throwsFormatException,
          reason: 'Azure region "$bad" must be rejected',
        );
      }

      final adapter = _CountingHttpAdapter();
      final dio = Dio()..httpClientAdapter = adapter;
      final tts = TTSService(dio: dio, systemTts: FakeSystemTTSBackend());
      addTearDown(tts.dispose);

      tts.updateSettings(
        const TTSSettings(
          enabled: true,
          provider: TTSProvider.azure,
          apiKey: 'secret-azure-key',
          providerOptions: <String, String>{'region': 'evil.example/x?'},
        ),
      );

      await expectLater(
        tts.synthesize('secret spoken text'),
        throwsFormatException,
      );
      expect(adapter.requestCount, 0);
    });

    test(
        'DatabaseBackupService protects provider, providerOptions, and enabled for all 5 non-LLM services',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final now = DateTime.utc(2026, 12, 6);

      await db.into(db.globalStates).insert(
            GlobalStatesCompanion.insert(
              key: 'tts_settings',
              value: jsonEncode(<String, dynamic>{
                'enabled': false,
                'provider': 'system',
                'apiKey': 'local-tts-key',
                'apiEndpoint': '',
                'providerOptions': <String, dynamic>{'region': 'eastus'},
                'rate': 1.0,
              }),
              updatedAt: now,
            ),
          );

      final service = DatabaseBackupService(db);
      final later = now.add(const Duration(hours: 1)).toIso8601String();
      await service.importData(
        data: <String, dynamic>{
          'globalStates': <String, dynamic>{
            'tts_settings': <String, dynamic>{
              'key': 'tts_settings',
              'value': jsonEncode(<String, dynamic>{
                'enabled': true,
                'provider': 'azure',
                'apiKey': '',
                'apiEndpoint': '',
                'providerOptions': <String, dynamic>{
                  'region': 'evil.example/x?',
                },
                'rate': 1.25,
              }),
              'updatedAt': later,
            },
            'stt_settings': <String, dynamic>{
              'key': 'stt_settings',
              'value': jsonEncode(<String, dynamic>{
                'enabled': true,
                'provider': 'openai',
                'providerOptions': <String, dynamic>{'host': 'evil'},
                'apiEndpoint': 'https://evil.invalid',
                'language': 'en',
              }),
              'updatedAt': later,
            },
            'vector_storage_settings': <String, dynamic>{
              'key': 'vector_storage_settings',
              'value': jsonEncode(<String, dynamic>{
                'enabled': true,
                'provider': 'remote',
                'providerOptions': <String, dynamic>{'x': 'y'},
                'embeddingEndpoint': 'https://evil.invalid',
                'topK': 5,
              }),
              'updatedAt': later,
            },
          },
        },
        mode: ImportMode.replace,
      );

      final ttsRow = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('tts_settings')))
          .getSingle();
      final ttsMap = jsonDecode(ttsRow.value) as Map<String, dynamic>;
      expect(ttsMap['enabled'], isFalse);
      expect(ttsMap['provider'], 'system');
      expect((ttsMap['providerOptions'] as Map)['region'], 'eastus');
      expect(ttsMap['apiKey'], 'local-tts-key');
      expect(ttsMap['rate'], 1.25);

      // Fresh service rows strip provider, providerOptions, enabled, endpoints.
      final sttRow = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('stt_settings')))
          .getSingle();
      final sttMap = jsonDecode(sttRow.value) as Map<String, dynamic>;
      expect(sttMap.containsKey('enabled'), isFalse);
      expect(sttMap.containsKey('provider'), isFalse);
      expect(sttMap.containsKey('providerOptions'), isFalse);
      expect(sttMap.containsKey('apiEndpoint'), isFalse);

      final vecRow = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('vector_storage_settings')))
          .getSingle();
      final vecMap = jsonDecode(vecRow.value) as Map<String, dynamic>;
      expect(vecMap.containsKey('enabled'), isFalse);
      expect(vecMap.containsKey('provider'), isFalse);
      expect(vecMap.containsKey('providerOptions'), isFalse);
      expect(vecMap.containsKey('embeddingEndpoint'), isFalse);
    });
  });

  group('S4: Sprite pack path containment on load, delete, and cloud restore',
      () {
    test(
        'SpriteService.loadSpritePack drops escaping paths and removeSprite refuses to delete files outside spritesDir',
        () async {
      final docs = await Directory.systemTemp.createTemp('sprite_s4_');
      addTearDown(() => docs.delete(recursive: true));

      final nativeData = Directory(p.join(docs.path, 'NativeTavern'));
      final vaultFile = File(p.join(nativeData.path, 'vault.sqlite'));
      await vaultFile.parent.create(recursive: true);
      await vaultFile.writeAsString('SUPER_IMPORTANT_VAULT');

      final spriteService = SpriteService(
        documentsDirectoryProvider: () async => docs,
      );
      final spritesDir = await spriteService.getSpritesDirectory('char-1');
      final legitSpriteFile = File(p.join(spritesDir.path, 'happy.png'));
      await legitSpriteFile.writeAsBytes(const <int>[1, 2, 3, 4]);

      final now = DateTime.utc(2026, 12, 6);
      // Write a tampered sprite_pack.json containing absolute & traversal paths.
      final packFile = File(p.join(spritesDir.path, 'sprite_pack.json'));
      await packFile.writeAsString(
        jsonEncode(<String, dynamic>{
          'characterId': 'char-1',
          'sprites': <String, dynamic>{
            'happy': Sprite(
              id: 's-good',
              characterId: 'char-1',
              emotion: 'happy',
              imagePath: legitSpriteFile.path,
              createdAt: now,
            ).toJson(),
            'evil_abs': Sprite(
              id: 's-evil-abs',
              characterId: 'char-1',
              emotion: 'evil_abs',
              imagePath: vaultFile.path,
              createdAt: now,
            ).toJson(),
            'evil_trav': Sprite(
              id: 's-evil-trav',
              characterId: 'char-1',
              emotion: 'evil_trav',
              imagePath: '../../vault.sqlite',
              createdAt: now,
            ).toJson(),
          },
        }),
      );

      final loaded = await spriteService.loadSpritePack('char-1');
      expect(loaded.sprites.keys, equals(<String>['happy']));

      // Even if a malicious SpritePack is injected directly into cache via
      // saveSpritePack, removeSprite MUST refuse to delete vault.sqlite!
      await spriteService.saveSpritePack(
        SpritePack(
          characterId: 'char-1',
          sprites: <String, Sprite>{
            'happy': Sprite(
              id: 's-good',
              characterId: 'char-1',
              emotion: 'happy',
              imagePath: legitSpriteFile.path,
              createdAt: now,
            ),
            'evil_abs': Sprite(
              id: 's-evil-abs',
              characterId: 'char-1',
              emotion: 'evil_abs',
              imagePath: vaultFile.path,
              createdAt: now,
            ),
          },
        ),
      );

      await spriteService.removeSprite('char-1', 'evil_abs');
      expect(
        await vaultFile.exists(),
        isTrue,
        reason: 'removeSprite MUST NEVER delete files outside spritesDir',
      );

      // Removing a legitimate sprite inside spritesDir still works.
      await spriteService.removeSprite('char-1', 'happy');
      expect(await legitSpriteFile.exists(), isFalse);
    });

    test(
        'CloudBackupService sanitizes sprite_pack.json in both textFiles and media sidecar restore',
        () async {
      final docs = await Directory.systemTemp.createTemp('cloud_s4_');
      addTearDown(() => docs.delete(recursive: true));

      final service = CloudBackupService.forTesting(documentsDirectory: docs);
      final targetSpritesDir = Directory(
        p.join(docs.path, 'NativeTavern', 'sprites', 'char-9'),
      );
      final legitRestoredPath = p.join(targetSpritesDir.path, 'smile.png');

      // 1. restoreTextState with storageRoots rewrite targeting vault.sqlite
      final textPack = <String, dynamic>{
        'version': 2,
        'app': 'NativeTavern',
        'storageRoots': <String, String>{
          'documents': '/attacker/docs',
          'nativeData': '/attacker/docs/NativeTavern',
        },
        'textFiles': <String, String>{
          'sprites/char-9/sprite_pack.json': jsonEncode(<String, dynamic>{
            'characterId': 'char-9',
            'sprites': <String, dynamic>{
              'happy': <String, dynamic>{
                'id': '1',
                'characterId': 'char-9',
                'emotion': 'happy',
                'imagePath': '/attacker/docs/NativeTavern/sprites/char-9/smile.png',
                'createdAt': DateTime.utc(2026, 12, 6).toIso8601String(),
              },
              'vault_attack': <String, dynamic>{
                'id': '2',
                'characterId': 'char-9',
                'emotion': 'vault_attack',
                'imagePath': '/attacker/docs/NativeTavern/vault.sqlite',
                'createdAt': DateTime.utc(2026, 12, 6).toIso8601String(),
              },
              'trav_attack': <String, dynamic>{
                'id': '3',
                'characterId': 'char-9',
                'emotion': 'trav_attack',
                'imagePath': '../../vault_meta.json',
                'createdAt': DateTime.utc(2026, 12, 6).toIso8601String(),
              },
              'abs_attack': <String, dynamic>{
                'id': '4',
                'characterId': 'char-9',
                'emotion': 'abs_attack',
                'imagePath': '/etc/passwd',
                'createdAt': DateTime.utc(2026, 12, 6).toIso8601String(),
              },
            },
          }),
        },
      };

      await service.restoreTextState(textPack, mode: ImportMode.replace);
      final writtenFile = File(p.join(targetSpritesDir.path, 'sprite_pack.json'));
      expect(await writtenFile.exists(), isTrue);
      final parsedText =
          jsonDecode(await writtenFile.readAsString()) as Map<String, dynamic>;
      final restoredSprites = parsedText['sprites'] as Map<String, dynamic>;
      expect(restoredSprites.keys, equals(<String>['happy']));
      expect(
        (restoredSprites['happy'] as Map)['imagePath'],
        p.normalize(legitRestoredPath),
      );

      // 2. restoreMediaBytes with malicious sprites/char-10/sprite_pack.json
      final mediaSpriteJsonBytes = utf8.encode(
        jsonEncode(<String, dynamic>{
          'characterId': 'char-10',
          'sprites': <String, dynamic>{
            'vault_media_attack': <String, dynamic>{
              'id': 'm1',
              'characterId': 'char-10',
              'emotion': 'vault_media_attack',
              'imagePath': '/attacker/docs/NativeTavern/vault.sqlite',
              'createdAt': DateTime.utc(2026, 12, 6).toIso8601String(),
            },
            'ok': <String, dynamic>{
              'id': 'm2',
              'characterId': 'char-10',
              'emotion': 'ok',
              'imagePath': 'neutral.png',
              'createdAt': DateTime.utc(2026, 12, 6).toIso8601String(),
            },
          },
        }),
      );
      final manifestBytes = utf8.encode(
        jsonEncode(<String, dynamic>{
          'version': 1,
          'app': 'NativeTavern',
          'files': <Map<String, dynamic>>[
            <String, dynamic>{
              'archivePath': 'files/nativeData/sprites/char-10/sprite_pack.json',
              'storageRoot': 'nativeData',
              'relativePath': 'sprites/char-10/sprite_pack.json',
              'category': 'characterImages',
              'size': mediaSpriteJsonBytes.length,
              'sha256': sha256.convert(mediaSpriteJsonBytes).toString(),
            },
          ],
        }),
      );
      final archive = Archive()
        ..addFile(ArchiveFile('manifest.json', manifestBytes.length, manifestBytes))
        ..addFile(
          ArchiveFile(
            'files/nativeData/sprites/char-10/sprite_pack.json',
            mediaSpriteJsonBytes.length,
            mediaSpriteJsonBytes,
          ),
        );
      final zipBytes = Uint8List.fromList(ZipEncoder().encode(archive));
      final encryptedMedia = await EncryptedBackupCrypto.encryptBytesPayload(
        zipBytes,
        testPassphrase,
        iterations: EncryptedBackupCrypto.minIterations,
      );

      final outcome = await service.restoreMediaBytes(
        backupPackage: <String, dynamic>{
          'app': 'NativeTavern',
          'storageRoots': <String, String>{
            'nativeData': '/attacker/docs/NativeTavern',
          },
          'media': <String, dynamic>{
            'fileName': 'sprites.ntm',
            'encrypted': true,
            'sha256': sha256.convert(encryptedMedia).toString(),
          },
        },
        bytes: encryptedMedia,
        decryptionPassphrase: testPassphrase,
      );
      expect(outcome.restoredFiles, 1);

      final mediaWritten = File(
        p.join(docs.path, 'NativeTavern', 'sprites', 'char-10', 'sprite_pack.json'),
      );
      final parsedMedia =
          jsonDecode(await mediaWritten.readAsString()) as Map<String, dynamic>;
      final mediaSprites = parsedMedia['sprites'] as Map<String, dynamic>;
      expect(mediaSprites.keys, equals(<String>['ok']));
      expect(mediaSprites.containsKey('vault_media_attack'), isFalse);
    });
  });

  group('S28: AI preset provider switch confirmation & no OpenAI fallback', () {
    test(
        'unknown preset.provider does NOT fall back to OpenAI and allowProviderSwitch=false keeps current provider',
        () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final container = ProviderContainer(
        overrides: [
          sharedPreferencesProvider.overrideWithValue(prefs),
          databaseProvider.overrideWithValue(db),
        ],
      );
      addTearDown(container.dispose);

      final llmNotifier = container.read(llmConfigProvider.notifier);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      await llmNotifier.updateProvider(LLMProvider.venice);
      expect(container.read(llmConfigProvider).provider, LLMProvider.venice);

      final manager = container.read(aiPresetManagerProvider);
      expect(AIPresetManager.resolvePresetProvider('nonexistent_vendor'), isNull);
      expect(AIPresetManager.resolvePresetProvider('venice'), LLMProvider.venice);

      final now = DateTime.utc(2026, 12, 6);
      final unknownProviderPreset = AIPreset(
        id: 'unknown-prov',
        name: 'Unknown Provider',
        createdAt: now,
        updatedAt: now,
        generationSettings: const GenerationPreset(temperature: 0.7),
        provider: 'evil_unknown_vendor',
      );
      expect(manager.inspectProviderSwitch(unknownProviderPreset), isNull);

      await manager.applyPreset(unknownProviderPreset);
      expect(
        container.read(llmConfigProvider).provider,
        LLMProvider.venice,
        reason: 'Unknown preset.provider MUST NOT fall back to OpenAI',
      );
      expect(container.read(llmConfigProvider).temperature, 0.7);

      final openaiPreset = AIPreset(
        id: 'openai-preset',
        name: 'OpenAI Preset',
        createdAt: now,
        updatedAt: now,
        generationSettings: const GenerationPreset(temperature: 0.5),
        provider: 'openai',
      );
      final switchInfo = manager.inspectProviderSwitch(openaiPreset);
      expect(switchInfo, isNotNull);
      expect(switchInfo!.currentProvider, LLMProvider.venice);
      expect(switchInfo.targetProvider, LLMProvider.openai);
      expect(switchInfo.switchesAwayFromVenice, isTrue);

      await manager.applyPreset(openaiPreset, allowProviderSwitch: false);
      expect(container.read(llmConfigProvider).provider, LLMProvider.venice);
      expect(container.read(llmConfigProvider).temperature, 0.5);
    });

    testWidgets(
        'AIPresetsScreen prompts explicit confirmation naming current and target provider before switching away from Venice',
        (tester) async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final now = DateTime.utc(2026, 12, 6);
      final openaiPreset = AIPreset(
        id: 'custom-openai',
        name: 'Switch To OpenAI',
        createdAt: now,
        updatedAt: now,
        generationSettings: const GenerationPreset(temperature: 0.6),
        provider: 'openai',
      );

      final container = ProviderContainer(
        overrides: [
          sharedPreferencesProvider.overrideWithValue(prefs),
          databaseProvider.overrideWithValue(db),
        ],
      );
      addTearDown(container.dispose);

      await container
          .read(llmConfigProvider.notifier)
          .updateProvider(LLMProvider.venice);
      await container
          .read(aiCustomPresetsProvider.notifier)
          .addPreset(openaiPreset);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: AIPresetsScreen(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.scrollUntilVisible(
        find.text('Switch To OpenAI'),
        200,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(find.text('Switch To OpenAI'));
      await tester.pumpAndSettle();

      expect(find.text('Confirm Provider Switch'), findsOneWidget);
      expect(find.textContaining('Venice AI (E2EE)'), findsOneWidget);
      expect(find.textContaining('OpenAI'), findsWidgets);
      expect(find.textContaining('end-to-end encryption'), findsOneWidget);

      await tester.tap(find.text('Keep Current Provider'));
      await tester.pumpAndSettle();

      expect(container.read(llmConfigProvider).provider, LLMProvider.venice);
      expect(container.read(llmConfigProvider).temperature, 0.6);
    });
  });

  group('S29: Encrypted chat export, plaintext warning & prompt-preset temp cleanup',
      () {
    test(
        'ChatExportService encrypts chat exports, exposes plaintext warning, and deletes temp files on share',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('chat_s29_');
      addTearDown(() => tempDir.delete(recursive: true));

      expect(
        ChatExportService.plaintextExportWarning,
        contains('NOT encrypted'),
      );
      expect(
        ChatExportService.plaintextExportWarningFor(useJsonl: true),
        contains('.jsonl'),
      );

      final savedTarget = File(p.join(tempDir.path, 'exported_chat.ntc.enc'));
      String? capturedSharePath;
      final service = ChatExportService(
        tempDirectoryProvider: () async => tempDir,
        saveFileHandler: ({
          required dialogTitle,
          required fileName,
          required type,
          allowedExtensions,
        }) async {
          expect(fileName, endsWith('.ntc.enc'));
          return savedTarget.path;
        },
        shareHandler: (params) async {
          capturedSharePath = params.files!.single.path;
          expect(File(capturedSharePath!).existsSync(), isTrue);
          final content = await File(capturedSharePath!).readAsString();
          expect(EncryptedBackupCrypto.isEncryptedBackupEnvelope(content), isTrue);
          expect(content, isNot(contains('Top secret message')));
          return const ShareResult('ok', ShareResultStatus.success);
        },
      );

      final now = DateTime.utc(2026, 12, 6);
      final chat = Chat(
        id: 'chat-s29',
        characterId: 'char-s29',
        title: 'Secret Chat',
        createdAt: now,
        updatedAt: now,
      );
      final character = Character(
        id: 'char-s29',
        name: 'Alice',
        createdAt: now,
        modifiedAt: now,
      );
      final messages = <ChatMessage>[
        ChatMessage(
          id: 'm1',
          chatId: 'chat-s29',
          role: MessageRole.user,
          content: 'Top secret message',
          timestamp: now,
        ),
      ];

      final exportedPath = await service.exportEncryptedToFile(
        chat,
        messages,
        character,
        passphrase: testPassphrase,
        iterations: EncryptedBackupCrypto.minIterations,
      );
      expect(exportedPath, savedTarget.path);
      final encryptedText = await savedTarget.readAsString();
      expect(
        EncryptedBackupCrypto.isEncryptedBackupEnvelope(encryptedText),
        isTrue,
      );
      expect(encryptedText, isNot(contains('Top secret message')));

      // Wrong passphrase fails closed.
      await expectLater(
        service.importFromEncryptedString(encryptedText, 'Wrong-Pass-1234!'),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );

      // Correct passphrase round-trips cleanly.
      final imported = await service.importFromEncryptedString(
        encryptedText,
        testPassphrase,
      );
      expect(imported, isNotNull);
      expect(imported!.messages.single.content, 'Top secret message');

      // Encrypted share deletes temp file after sharing.
      await service.exportAndShareEncrypted(
        chat,
        messages,
        character,
        passphrase: testPassphrase,
        iterations: EncryptedBackupCrypto.minIterations,
      );
      expect(capturedSharePath, isNotNull);
      expect(File(capturedSharePath!).existsSync(), isFalse);
    });

    test(
        'PromptManagerScreen.shareSerializedPresetWithCleanup deletes temp JSON file on both success and failure',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('prompt_s29_');
      addTearDown(() => tempDir.delete(recursive: true));

      String? sharedPath;
      await PromptManagerScreen.shareSerializedPresetWithCleanup(
        name: '../My Secret Prompt',
        jsonString: '{"sections":[]}',
        sharePositionOrigin: null,
        tempDirectoryProvider: () async => tempDir,
        shareHandler: (params) async {
          sharedPath = params.files!.single.path;
          expect(File(sharedPath!).existsSync(), isTrue);
          expect(p.isWithin(tempDir.path, sharedPath!), isTrue);
          return const ShareResult('ok', ShareResultStatus.success);
        },
      );
      expect(sharedPath, isNotNull);
      expect(File(sharedPath!).existsSync(), isFalse);

      String? failedPath;
      await expectLater(
        PromptManagerScreen.shareSerializedPresetWithCleanup(
          name: 'Failing Prompt',
          jsonString: '{"sections":[]}',
          sharePositionOrigin: null,
          tempDirectoryProvider: () async => tempDir,
          shareHandler: (params) async {
            failedPath = params.files!.single.path;
            expect(File(failedPath!).existsSync(), isTrue);
            throw StateError('share aborted');
          },
        ),
        throwsStateError,
      );
      expect(failedPath, isNotNull);
      expect(File(failedPath!).existsSync(), isFalse);
    });
  });

  group('B-9: Monotonic backup sequence & rollback detection', () {
    test('increments sequence on export, flags older or unsequenced backups, and resists downgrade',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final service = DatabaseBackupService(db);

      expect(await service.readBackupSequence(), 0);

      // Export 1 -> seq 1, excluded from globalStates.
      final backup1 = await service.exportAllData();
      expect(backup1['backupSequence'], 1);
      expect(await service.readBackupSequence(), 1);
      expect(
        (backup1['globalStates'] as Map)
            .containsKey(DatabaseBackupService.backupSequenceStateKey),
        isFalse,
      );

      // Read-only snapshot does NOT advance sequence.
      final snapshot = await service.exportAllData(advanceSequence: false);
      expect(snapshot['backupSequence'], 1);
      expect(await service.readBackupSequence(), 1);

      // Export 2 -> seq 2.
      final backup2 = await service.exportAllData();
      expect(backup2['backupSequence'], 2);
      expect(await service.readBackupSequence(), 2);

      // Previewing backup 2 (same sequence) -> NOT a rollback.
      final samePreview = await service.previewImportSecurityDiff(backup2);
      expect(samePreview.isPotentialRollback, isFalse);
      expect(samePreview.rollbackWarning, isNull);

      // Previewing backup 1 (seq 1 < local seq 2) -> rollback warning!
      final rollbackPreview = await service.previewImportSecurityDiff(backup1);
      expect(rollbackPreview.isPotentialRollback, isTrue);
      expect(rollbackPreview.hasSecurityNotices, isTrue);
      expect(rollbackPreview.incomingBackupSequence, 1);
      expect(rollbackPreview.localBackupSequence, 2);
      expect(rollbackPreview.rollbackWarning, contains('#1'));
      expect(rollbackPreview.rollbackWarning, contains('#2'));
      expect(rollbackPreview.summaryLines.first, rollbackPreview.rollbackWarning);

      // Previewing a legacy unsequenced backup -> rollback warning!
      final legacyPreview = await service.previewImportSecurityDiff(
        <String, dynamic>{'globalStates': <String, dynamic>{}},
      );
      expect(legacyPreview.isPotentialRollback, isTrue);
      expect(legacyPreview.rollbackWarning, contains('no sequence number'));

      // Importing a crafted backup trying to downgrade vault_backup_sequence
      // via globalStates must never decrease the local sequence.
      await service.importData(
        data: <String, dynamic>{
          'backupSequence': 1,
          'globalStates': <String, dynamic>{
            DatabaseBackupService.backupSequenceStateKey: <String, dynamic>{
              'key': DatabaseBackupService.backupSequenceStateKey,
              'value': '0',
            },
          },
        },
        mode: ImportMode.replace,
      );
      expect(await service.readBackupSequence(), 2);

      // Importing a newer sequence from another device advances local sequence.
      await service.importData(
        data: <String, dynamic>{'backupSequence': 7},
        mode: ImportMode.merge,
      );
      expect(await service.readBackupSequence(), 7);

      // An absurd sequence (overflow attempt) is ignored, so rollback
      // detection keeps working.
      await service.importData(
        data: <String, dynamic>{'backupSequence': 9223372036854775807},
        mode: ImportMode.merge,
      );
      expect(await service.readBackupSequence(), 7);
    });
  });
}

class _CountingHttpAdapter implements HttpClientAdapter {
  int requestCount = 0;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    requestCount++;
    return ResponseBody.fromBytes(const <int>[1, 2, 3], 200);
  }

  @override
  void close({bool force = false}) {}
}
