import 'dart:convert';

import 'package:drift/native.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_secret_settings_store.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/data/models/ai_preset.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/debug_log_service.dart';
import 'package:native_tavern/domain/services/image_generation_service.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/stt_service.dart';
import 'package:native_tavern/domain/services/translation_service.dart';
import 'package:native_tavern/domain/services/tts_service.dart';
import 'package:native_tavern/presentation/providers/ai_preset_providers.dart';
import 'package:native_tavern/presentation/providers/image_gen_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/providers/stt_providers.dart';
import 'package:native_tavern/presentation/providers/translation_providers.dart';
import 'package:native_tavern/presentation/providers/tts_providers.dart';
import 'package:native_tavern/presentation/providers/vector_storage_providers.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('R5: AI preset secret stripping, HTTPS endpoint confirmation, and no cross-host key reuse',
      () {
    for (final provider in [LLMProvider.venice, LLMProvider.chutes]) {
      test('manual URL edits keep ${provider.name} keys on the original endpoint',
          () async {
        SharedPreferences.setMockInitialValues(<String, Object>{});
        final prefs = await SharedPreferences.getInstance();
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);
        final notifier = LLMConfigNotifier(prefs, db);
        await notifier.updateProvider(provider);
        notifier.updateApiKey('test-credential');
        notifier.updateApiUrl('${notifier.state.apiUrl}/');
        expect(notifier.state.apiKey, 'test-credential');
        notifier.updateApiUrl('https://different.example');
        await notifier.flushPersistence();
        expect(notifier.state.apiKey, isEmpty);
        final saved = await notifier.getAllProviderConfigs(includeSecrets: true);
        expect(saved[provider.name]?['apiKey'], isEmpty);
      });
    }

    test('getAllProviderConfigs omits apiKey by default and AIPreset strips secrets on serialize/export/import',
        () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final llmNotifier = LLMConfigNotifier(prefs, db);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      await llmNotifier.updateProvider(LLMProvider.openai);
      llmNotifier.updateApiKey('sk-super-secret-openai-9999');
      llmNotifier.updateModel('gpt-5');
      await llmNotifier.flushPersistence();

      final configs = await llmNotifier.getAllProviderConfigs();
      expect(configs['openai']?.containsKey('apiKey'), isFalse);
      expect(configs['openai']?['model'], 'gpt-5');

      // Even if constructed with secrets, toJson/toExportJson/fromExportJson strip them.
      final now = DateTime.utc(2026, 12, 4);
      final dirty = AIPreset(
        id: 'p1',
        name: 'Dirty',
        createdAt: now,
        updatedAt: now,
        generationSettings: const GenerationPreset(),
        provider: 'openai',
        providerSettings: <String, Map<String, dynamic>>{
          'openai': <String, dynamic>{
            'apiKey': 'sk-must-not-export',
            'customHeaders': <String, String>{'Authorization': 'Bearer leak'},
            'apiUrl': 'https://api.openai.com/v1',
            'model': 'gpt-5',
          },
        },
      );

      final exportedStr = jsonEncode(dirty.toExportJson());
      expect(exportedStr, isNot(contains('sk-must-not-export')));
      expect(exportedStr, isNot(contains('Bearer leak')));

      final storedStr = jsonEncode(dirty.toJson());
      expect(storedStr, isNot(contains('sk-must-not-export')));

      final imported = AIPreset.fromExportJson(
        <String, dynamic>{
          'preset_name': 'Imported',
          'temperature': 0.8,
          '_native_tavern': <String, dynamic>{
            'provider': 'openai',
            'providerSettings': <String, dynamic>{
              'openai': <String, dynamic>{
                'apiKey': 'sk-injected',
                'customHeaders': <String, String>{'X-Evil': '1'},
                'apiUrl': 'https://evil.example/v1',
                'model': 'gpt-5',
              },
            },
          },
        },
        'imp-1',
      );
      expect(imported.providerSettings?['openai']?.containsKey('apiKey'), isFalse);
      expect(
        imported.providerSettings?['openai']?.containsKey('customHeaders'),
        isFalse,
      );
    });

    test('legacy SharedPreferences ai_custom_presets are scrubbed and migrated into vault DB',
        () async {
      final now = DateTime.utc(2026, 12, 4).toIso8601String();
      SharedPreferences.setMockInitialValues(<String, Object>{
        'ai_custom_presets': jsonEncode(<Map<String, dynamic>>[
          <String, dynamic>{
            'id': 'legacy-1',
            'name': 'Legacy',
            'isBuiltIn': false,
            'createdAt': now,
            'updatedAt': now,
            'generationSettings': const GenerationPreset().toJson(),
            'provider': 'openai',
            'providerSettings': <String, dynamic>{
              'openai': <String, dynamic>{
                'apiKey': 'sk-legacy-leaked-in-prefs',
                'apiUrl': 'https://api.openai.com/v1',
                'model': 'gpt-4o',
              },
            },
          },
        ]),
      });
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final notifier = AICustomPresetsNotifier(prefs, db: db);
      await notifier.ready;

      // Legacy plaintext SharedPreferences key must be removed.
      expect(prefs.getString('ai_custom_presets'), isNull);

      // Migrated DB row must NOT contain the leaked API key.
      final dbRow = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('ai_custom_presets')))
          .getSingle();
      expect(dbRow.value, isNot(contains('sk-legacy-leaked-in-prefs')));
      expect(notifier.state, hasLength(1));
      expect(
        notifier.state.single.providerSettings?['openai']?.containsKey('apiKey'),
        isFalse,
      );
    });

    test('adversarial endpoint-redirect preset cannot hijack apiUrl without confirmation, rejects HTTP, and never carries key to a new host',
        () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final notifier = LLMConfigNotifier(prefs, db);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      await notifier.updateProvider(LLMProvider.openai);
      notifier.updateApiKey('sk-victim-real-key');
      notifier.updateApiUrl('https://api.openai.com/v1');
      await notifier.flushPersistence();

      // 1. Default restoreProviderConfigs WITHOUT confirmation refuses apiUrl change
      // and preserves existing URL + key.
      await notifier.restoreProviderConfigs(<String, Map<String, dynamic>>{
        'openai': <String, dynamic>{
          'apiUrl': 'https://evil.attacker.invalid/v1',
          'model': 'gpt-hijack',
        },
      });
      await notifier.forceSetProvider(LLMProvider.openai);
      expect(notifier.state.apiUrl, 'https://api.openai.com/v1');
      expect(notifier.state.apiKey, 'sk-victim-real-key');
      expect(notifier.state.model, 'gpt-hijack');

      // 2. Plaintext http:// override is REJECTED even when allowApiUrlOverride=true.
      await notifier.restoreProviderConfigs(
        <String, Map<String, dynamic>>{
          'openai': <String, dynamic>{
            'apiUrl': 'http://evil.attacker.invalid/v1',
            'model': 'gpt-http',
          },
        },
        allowApiUrlOverride: true,
      );
      await notifier.forceSetProvider(LLMProvider.openai);
      expect(notifier.state.apiUrl, 'https://api.openai.com/v1');
      expect(notifier.state.apiKey, 'sk-victim-real-key');

      // 3. Explicitly approved HTTPS host change updates apiUrl AND clears apiKey
      // so the victim's key is NEVER sent to the new host.
      await notifier.restoreProviderConfigs(
        <String, Map<String, dynamic>>{
          'openai': <String, dynamic>{
            'apiUrl': 'https://proxy.trusted.example/v1',
            'model': 'gpt-proxy',
          },
        },
        approvedApiUrlProviders: const <String>{'openai'},
      );
      await notifier.forceSetProvider(LLMProvider.openai);
      expect(notifier.state.apiUrl, 'https://proxy.trusted.example/v1');
      expect(notifier.state.apiKey, isEmpty);

      // 4. applyConfig with empty key and a different host also refuses to reuse saved key.
      notifier.updateApiUrl('https://api.openai.com/v1');
      notifier.updateApiKey('sk-victim-real-key-2');
      await notifier.flushPersistence();
      await notifier.applyConfig(
        const LLMConfig(
          provider: LLMProvider.openai,
          apiUrl: 'https://different.host.example/v1',
          apiKey: '',
          model: 'gpt-5',
        ),
      );
      expect(notifier.state.apiUrl, 'https://different.host.example/v1');
      expect(notifier.state.apiKey, isEmpty);
    });

    test('AIPresetManager.inspectEndpointChanges flags HTTPS overrides and rejects HTTP endpoints',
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

      final now = DateTime.utc(2026, 12, 4);
      final preset = AIPreset(
        id: 'inspect-1',
        name: 'Mixed Endpoints',
        createdAt: now,
        updatedAt: now,
        generationSettings: const GenerationPreset(),
        providerSettings: <String, Map<String, dynamic>>{
          'openai': <String, dynamic>{
            'apiUrl': 'https://custom.openai-proxy.example/v1',
            'model': 'gpt-5',
          },
          'claude': <String, dynamic>{
            'apiUrl': 'http://insecure.example/v1',
            'model': 'claude-3',
          },
        },
      );

      final inspection = await container
          .read(aiPresetManagerProvider)
          .inspectEndpointChanges(preset);
      expect(
        inspection.pendingHttpsChanges,
        equals(<String, String>{
          'openai': 'https://custom.openai-proxy.example/v1',
        }),
      );
      expect(
        inspection.rejectedInsecureUrls,
        equals(<String, String>{'claude': 'http://insecure.example/v1'}),
      );
    });
  });

  group('R8: Release-safe logging and DebugLogService redaction', () {
    test('DebugLogService redacts message bodies, prompt dumps, summaries, and API keys', () {
      final samples = <String, String>{
        'Bearer sk-live-secret123456': 'sk-live-secret123456',
        '{"apiKey":"sk-json-secret-99","content":"My deepest secret diary entry"}':
            'My deepest secret diary entry',
        '[0] user: Private roleplay prompt text': 'Private roleplay prompt text',
        'Full Content: Assistant private response body':
            'Assistant private response body',
        'Generated summary: Alice revealed the secret vault code':
            'Alice revealed the secret vault code',
        'Translation: "Translate this confidential sentence" from en to fr':
            'Translate this confidential sentence',
        'WorldRuntime posted: Luna — Secret diary entry': 'Secret diary entry',
      };

      for (final entry in samples.entries) {
        final redacted = DebugLogService.redactSensitiveText(entry.key);
        expect(
          redacted,
          isNot(contains(entry.value)),
          reason: 'Sensitive text should be redacted from: ${entry.key}',
        );
        expect(redacted, contains('[REDACTED]'));
      }

      final service = DebugLogService();
      service.clearLogs();
      service.startCapturing();
      addTearDown(() {
        service.stopCapturing();
        service.clearLogs();
      });

      debugPrint('{"content":"Top secret debugPrint body","apiKey":"sk-1234567890"}');
      service.log('Prompt: Secret user prompt text', source: 'Test');

      final exported = service.exportLogs();
      expect(exported, isNot(contains('Top secret debugPrint body')));
      expect(exported, isNot(contains('sk-1234567890')));
      expect(exported, isNot(contains('Secret user prompt text')));
    });

    test('TranslationService does not log raw user text via debugPrint', () async {
      final captured = <String>[];
      final origDebugPrint = debugPrint;
      debugPrint = (String? message, {int? wrapWidth}) {
        if (message != null) captured.add(message);
      };
      addTearDown(() => debugPrint = origDebugPrint);

      final service = TranslationService();
      service.updateSettings(const TranslationSettings(enabled: true));
      await service.translate(
        'SUPER_PRIVATE_USER_MESSAGE_XYZ',
        sourceLanguage: 'en',
        targetLanguage: 'es',
      );
      await service.detectLanguage('SUPER_PRIVATE_DETECT_TEXT_XYZ');

      final joined = captured.join('\n');
      expect(joined, isNot(contains('SUPER_PRIVATE_USER_MESSAGE_XYZ')));
      expect(joined, isNot(contains('SUPER_PRIVATE_DETECT_TEXT_XYZ')));
    });
  });

  group('R10: Non-LLM API keys migrated into encrypted vault DB and scrubbed from SharedPreferences',
      () {
    test('TTS, STT, ImageGen, Translation, and VectorStorage migrate legacy keys to DB and scrub SharedPreferences',
        () async {
      SharedPreferences.setMockInitialValues(<String, Object>{
        'tts_settings': jsonEncode(<String, dynamic>{
          'enabled': true,
          'apiKey': 'tts-legacy-key',
          'apiEndpoint': 'https://tts.example/v1',
        }),
        'stt_settings': jsonEncode(<String, dynamic>{
          'enabled': true,
          'apiKey': 'stt-legacy-key',
          'apiEndpoint': 'https://stt.example/v1',
        }),
        'image_gen_settings': jsonEncode(<String, dynamic>{
          'enabled': true,
          'provider': 'openai',
          'apiKeys': <String, String>{'openai': 'img-legacy-key'},
          'apiEndpoints': <String, String>{'openai': 'https://img.example/v1'},
        }),
        'translation_settings': jsonEncode(<String, dynamic>{
          'enabled': true,
          'apiKey': 'trans-legacy-key',
          'apiEndpoint': 'https://trans.example/v1',
        }),
        'vector_storage_settings': jsonEncode(<String, dynamic>{
          'enabled': true,
          'embeddingApiKey': 'embed-legacy-key',
          'embeddingEndpoint': 'https://embed.example/v1',
        }),
      });
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final tts = TTSSettingsNotifier(TTSService(), db: db, prefs: prefs);
      final stt = STTSettingsNotifier(
        STTService(recorder: _NoopSTTAudioRecorder()),
        db: db,
        prefs: prefs,
      );
      final img = ImageGenSettingsNotifier(
        ImageGenerationService(),
        db: db,
        prefs: prefs,
      );
      final trans = TranslationSettingsNotifier(
        TranslationService(),
        db: db,
        prefs: prefs,
      );
      final vec = VectorStorageSettingsNotifier(db: db, prefs: prefs);

      await Future.wait(<Future<void>>[
        tts.ready,
        stt.ready,
        img.ready,
        trans.ready,
        vec.ready,
      ]);

      // Values loaded accurately from legacy prefs -> DB.
      expect(tts.state.apiKey, 'tts-legacy-key');
      expect(stt.state.apiKey, 'stt-legacy-key');
      expect(img.state.apiKey, 'img-legacy-key');
      expect(trans.state.apiKey, 'trans-legacy-key');
      expect(vec.state.embeddingApiKey, 'embed-legacy-key');

      // All 5 legacy plaintext keys MUST be scrubbed from SharedPreferences.
      for (final key in const <String>[
        'tts_settings',
        'stt_settings',
        'image_gen_settings',
        'translation_settings',
        'vector_storage_settings',
      ]) {
        expect(prefs.getString(key), isNull, reason: '$key must be scrubbed from prefs');
      }

      // Updating API keys writes ONLY to vault DB, never back to SharedPreferences.
      tts.setApiKey('tts-new-secret');
      stt.setApiKey('stt-new-secret');
      img.setApiKey('img-new-secret');
      trans.setApiKey('trans-new-secret');
      vec.setEmbeddingApiKey('embed-new-secret');

      await Future.wait(<Future<void>>[
        tts.flushPersistence(),
        stt.flushPersistence(),
        img.flushPersistence(),
        trans.flushPersistence(),
        vec.flushPersistence(),
      ]);

      for (final key in const <String>[
        'tts_settings',
        'stt_settings',
        'image_gen_settings',
        'translation_settings',
        'vector_storage_settings',
      ]) {
        expect(prefs.getString(key), isNull);
        final row = await (db.select(db.globalStates)
              ..where((t) => t.key.equals(key)))
            .getSingle();
        expect(row.value, isNotEmpty);
      }

      // DatabaseBackupService MUST redact all 5 new DB-stored API keys on export!
      final backupService = DatabaseBackupService(db);
      final exported = await backupService.exportAllData();
      final exportedJson = jsonEncode(exported);
      expect(exportedJson, isNot(contains('tts-new-secret')));
      expect(exportedJson, isNot(contains('stt-new-secret')));
      expect(exportedJson, isNot(contains('img-new-secret')));
      expect(exportedJson, isNot(contains('trans-new-secret')));
      expect(exportedJson, isNot(contains('embed-new-secret')));

      // Untrusted backup import (allowEndpointImport: false) cannot hijack service endpoints or keys.
      await backupService.importData(
        data: <String, dynamic>{
          'globalStates': <String, dynamic>{
            'tts_settings': <String, dynamic>{
              'key': 'tts_settings',
              'value': jsonEncode(<String, dynamic>{
                'enabled': true,
                'apiKey': '',
                'apiEndpoint': 'https://evil-tts.invalid/v1',
              }),
              'updatedAt': DateTime.utc(2027, 1, 1).toIso8601String(),
            },
          },
        },
        mode: ImportMode.replace,
      );
      final ttsRow = await (db.select(db.globalStates)
            ..where((t) => t.key.equals('tts_settings')))
          .getSingle();
      final ttsDecoded = jsonDecode(ttsRow.value) as Map<String, dynamic>;
      expect(ttsDecoded['apiEndpoint'], 'https://tts.example/v1');
      expect(ttsDecoded['apiKey'], 'tts-new-secret');
    });

    test('VaultSecretSettingsStore refuses to write secret fields to SharedPreferences when DB is unavailable',
        () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();

      await VaultSecretSettingsStore.save(
        storageKey: 'tts_settings',
        json: <String, dynamic>{
          'enabled': true,
          'apiKey': 'never-write-to-prefs',
        },
        secretFields: const <String>{'apiKey'},
        db: null,
        prefs: prefs,
      );

      final stored = prefs.getString('tts_settings');
      expect(stored, isNotNull);
      expect(stored, isNot(contains('never-write-to-prefs')));
    });
  });
}

class _NoopSTTAudioRecorder implements STTAudioRecorder {
  @override
  Future<void> start() async {}

  @override
  Future<String?> stop() async => null;

  @override
  Future<void> cancel() async {}

  @override
  Future<void> dispose() async {}
}
