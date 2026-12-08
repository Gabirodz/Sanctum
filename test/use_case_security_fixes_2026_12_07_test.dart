import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:drift/drift.dart' hide isNotNull, isNull;
import 'package:drift/native.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/core/security/html_sanitizer.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/core/security/vault_secret_settings_store.dart';
import 'package:native_tavern/core/security/venice_egress_guard.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart' hide Character;
import 'package:native_tavern/data/models/character.dart';
import 'package:native_tavern/data/models/live2d.dart';
import 'package:native_tavern/data/models/operation_log.dart';
import 'package:native_tavern/data/models/rpg/rpg.dart';
import 'package:native_tavern/data/models/vector_storage.dart';
import 'package:native_tavern/data/repositories/character_repository.dart';
import 'package:native_tavern/data/repositories/chat_repository.dart';
import 'package:native_tavern/data/repositories/operation_log_repository.dart';
import 'package:native_tavern/data/repositories/world_info_repository.dart';
import 'package:native_tavern/domain/models/built_in_tool.dart';
import 'package:native_tavern/domain/models/mcp.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/repositories/mcp_repository.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/domain/services/data_bank_ingestion_service.dart';
import 'package:native_tavern/domain/services/data_bank_library_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/embedding_service.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/live2d_service.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/macro_service.dart';
import 'package:native_tavern/domain/services/mcp/mcp_client_manager.dart';
import 'package:native_tavern/domain/services/moment_service.dart';
import 'package:native_tavern/domain/services/rpg_rule_engine.dart';
import 'package:native_tavern/domain/services/rpg_scenario_package_service.dart';
import 'package:native_tavern/domain/services/sprite_service.dart';
import 'package:native_tavern/domain/services/tts_service.dart';
import 'package:native_tavern/domain/services/variables_service.dart';
import 'package:native_tavern/domain/services/vector_storage_service.dart';
import 'package:native_tavern/domain/services/venice/venice_intel_crl_service.dart';
import 'package:native_tavern/domain/services/voice_adapter_contract.dart';
import 'package:native_tavern/domain/services/world_runtime.dart';
import 'package:native_tavern/presentation/providers/image_gen_providers.dart';
import 'package:native_tavern/presentation/providers/moment_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/providers/tts_providers.dart';
import 'package:native_tavern/presentation/providers/vector_storage_providers.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _TrackingEmbeddingService extends EmbeddingService {
  int embedCalls = 0;

  @override
  Future<List<List<double>>> embedBatch(
    List<String> texts,
    VectorStorageSettings settings,
  ) async {
    embedCalls++;
    return texts.map((_) => <double>[1.0, 0.0]).toList();
  }
}

class _TrackingTtsService extends TTSService {
  int speakCalls = 0;

  @override
  Future<void> initialize() async {}

  @override
  Future<void> speak(
    String text, {
    String? characterId,
    String? ownerId,
    String? sourceId,
  }) async {
    speakCalls++;
  }
}

class _FakeMomentLlmService extends LLMService {
  @override
  Future<String> generate(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    return '{"action":"post","kind":"text_image","body":"Confidential Venice moment","image_prompt":"secret venice prompt"}';
  }
}

Uint8List _buildSignedCrl({
  required ECPrivateKey key,
  required ASN1Sequence issuer,
  required DateTime thisUpdate,
  required DateTime nextUpdate,
  BigInt? crlNumber,
  List<ASN1Sequence> extraExtensions = const [],
}) {
  final sigAlg = ASN1Sequence(
    elements: [ASN1ObjectIdentifier([1, 2, 840, 10045, 4, 3, 2])],
  );
  final extensions = <ASN1Object>[
    if (crlNumber != null)
      ASN1Sequence(
        elements: [
          ASN1ObjectIdentifier([2, 5, 29, 20]),
          ASN1OctetString(octets: ASN1Integer(crlNumber).encode()),
        ],
      ),
    ...extraExtensions,
  ];
  final tbsElements = <ASN1Object>[
    ASN1Integer(BigInt.one),
    sigAlg,
    issuer,
    ASN1UtcTime(thisUpdate.toUtc()),
    ASN1UtcTime(nextUpdate.toUtc()),
    if (extensions.isNotEmpty)
      ASN1Object(tag: 0xA0)
        ..valueBytes = ASN1Sequence(elements: extensions).encode(),
  ];
  final tbs = ASN1Sequence(elements: tbsElements);
  final tbsDer = tbs.encode();
  final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
    ..init(true, PrivateKeyParameter<ECPrivateKey>(key));
  final sig = signer.generateSignature(tbsDer) as ECSignature;
  final sigDer = ASN1Sequence(
    elements: [ASN1Integer(sig.r), ASN1Integer(sig.s)],
  ).encode();
  return ASN1Sequence(
    elements: [tbs, sigAlg, ASN1BitString(stringValues: sigDer)],
  ).encode();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const veniceConfig = LLMConfig(
    provider: LLMProvider.venice,
    apiKey: 'venice-test-key',
    apiUrl: 'https://api.venice.ai/api/v1',
    model: 'e2ee-qwen-2-5-7b-p',
  );

  group('UC1: Venice zero-leak egress guards & Intel CRL hardening', () {
    test('UC1-1: ragContextProvider suppresses remote embeddings under Venice E2EE',
        () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final fakeEmbedder = _TrackingEmbeddingService();
      final vectorService = VectorStorageService();
      final collection = vectorService.createCollection(name: 'Secrets');
      vectorService.addDocument(
        collectionId: collection.id,
        content: 'Classified lore',
        embedding: const [1.0, 0.0],
      );

      final container = ProviderContainer(
        overrides: [
          sharedPreferencesProvider.overrideWithValue(prefs),
          databaseProvider.overrideWithValue(db),
          embeddingServiceProvider.overrideWithValue(fakeEmbedder),
          vectorStorageServiceProvider.overrideWithValue(vectorService),
        ],
      );
      addTearDown(container.dispose);

      await container.read(llmConfigProvider.notifier).applyConfig(veniceConfig);
      final vecNotifier = container.read(vectorStorageSettingsProvider.notifier);
      vecNotifier.setEnabled(true);
      vecNotifier.setIncludeInPrompt(true);
      vecNotifier.setActiveCollection(collection.id);
      vecNotifier.setEmbeddingProvider(EmbeddingProvider.openai);
      container.read(vectorCollectionsProvider.notifier).refresh();

      final context =
          await container.read(ragContextProvider)('My confidential Venice message');
      expect(context, isNull);
      expect(fakeEmbedder.embedCalls, 0);
      expect(
        container.read(ragVeniceEgressNoticeProvider),
        contains('Venice E2EE'),
      );
    });

    test('UC1-2: ttsSpeakProvider suppresses remote TTS under Venice E2EE unless explicitly allowed',
        () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final fakeTts = _TrackingTtsService();
      final container = ProviderContainer(
        overrides: [
          sharedPreferencesProvider.overrideWithValue(prefs),
          databaseProvider.overrideWithValue(db),
          ttsServiceProvider.overrideWithValue(fakeTts),
        ],
      );
      addTearDown(container.dispose);

      await container.read(llmConfigProvider.notifier).applyConfig(veniceConfig);
      final ttsNotifier = container.read(ttsSettingsProvider.notifier);
      ttsNotifier.setEnabled(true);
      ttsNotifier.setProvider(TTSProvider.elevenlabs);

      // Automatic / unconfirmed speak is blocked.
      await container.read(ttsSpeakProvider)('Decrypted Venice reply');
      expect(fakeTts.speakCalls, 0);
      expect(
        container.read(ttsAutoPlayVeniceEgressNoticeProvider),
        contains('Venice E2EE'),
      );

      // Explicitly confirmed manual speak proceeds.
      await container.read(ttsSpeakProvider)(
        'Decrypted Venice reply',
        allowVenicePlaintextEgress: true,
      );
      expect(fakeTts.speakCalls, 1);

      // Local system TTS is never blocked.
      ttsNotifier.setProvider(TTSProvider.system);
      await container.read(ttsSpeakProvider)('Local speech');
      expect(fakeTts.speakCalls, 2);
    });

    test('UC1-4: blocked Venice Moment image jobs are scrubbed and never left retryable',
        () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final tempDir =
          await Directory.systemTemp.createTemp('moment-uc1-4-test-');
      addTearDown(() => tempDir.delete(recursive: true));

      final opRepo = OperationLogRepository(db);
      final container = ProviderContainer(
        overrides: [
          sharedPreferencesProvider.overrideWithValue(prefs),
          databaseProvider.overrideWithValue(db),
          dataPathProvider.overrideWithValue(tempDir.path),
          characterRepositoryProvider
              .overrideWithValue(CharacterRepository(db, tempDir.path)),
          chatRepositoryProvider.overrideWithValue(ChatRepository(db)),
          worldInfoRepositoryProvider
              .overrideWithValue(WorldInfoRepository(db)),
          operationLogRepositoryProvider.overrideWithValue(opRepo),
          llmServiceProvider.overrideWithValue(_FakeMomentLlmService()),
        ],
      );
      addTearDown(container.dispose);

      await container.read(llmConfigProvider.notifier).applyConfig(veniceConfig);
      container.read(imageGenSettingsProvider.notifier).setEnabled(true);

      final now = DateTime.now().toUtc();
      final character = Character(
        id: 'char-uc1-4',
        name: 'Lyra',
        description: 'Test',
        personality: 'Quiet',
        scenario: 'Venice test',
        firstMessage: 'Hi',
        createdAt: now,
        modifiedAt: now,
      );
      await container.read(momentServiceProvider).attemptCharacter(
            character: character,
            config: veniceConfig,
            allowNewPost: true,
          );

      // Must NOT remain retryable, and plaintext prompt must be scrubbed.
      final retryable = await opRepo.listRetryable(
        now: now.add(const Duration(hours: 1)),
        kinds: const {OperationKind.momentImage},
      );
      expect(retryable, isEmpty);
      final rows =
          await db.customSelect('SELECT payload_json FROM operation_logs').get();
      for (final row in rows) {
        expect(
          row.read<String>('payload_json'),
          isNot(contains('secret venice prompt')),
        );
      }
    });

    test('UC1-3: VeniceIntelCrlService rejects delta CRLs, unknown critical extensions, and CRL rollback',
        () async {
      final domain = ECCurve_secp256r1();
      final key = ECPrivateKey(BigInt.from(42), domain);
      final pubBytes = (domain.G * key.d)!.getEncoded(false);
      final issuer = ASN1Sequence(
        elements: [
          ASN1Set(
            elements: [
              ASN1Sequence(
                elements: [
                  ASN1ObjectIdentifier([2, 5, 4, 3]),
                  ASN1PrintableString(stringValue: 'Intel SGX PCK Processor CA'),
                ],
              ),
            ],
          ),
        ],
      );
      final now = DateTime.utc(2026, 12, 7, 12, 0);

      // 1. Delta CRL extension (2.5.29.27) rejected.
      final deltaCrl = _buildSignedCrl(
        key: key,
        issuer: issuer,
        thisUpdate: now.subtract(const Duration(hours: 1)),
        nextUpdate: now.add(const Duration(days: 30)),
        crlNumber: BigInt.from(10),
        extraExtensions: [
          ASN1Sequence(
            elements: [
              ASN1ObjectIdentifier([2, 5, 29, 27]),
              ASN1Boolean(true),
              ASN1OctetString(octets: ASN1Integer(BigInt.from(9)).encode()),
            ],
          ),
        ],
      );
      expect(VeniceIntelCrlService.parseX509Crl(deltaCrl), isNull);

      // 2. Unknown critical extension rejected.
      final unknownCriticalCrl = _buildSignedCrl(
        key: key,
        issuer: issuer,
        thisUpdate: now.subtract(const Duration(hours: 1)),
        nextUpdate: now.add(const Duration(days: 30)),
        crlNumber: BigInt.from(10),
        extraExtensions: [
          ASN1Sequence(
            elements: [
              ASN1ObjectIdentifier([1, 2, 3, 4, 5, 6, 7]),
              ASN1Boolean(true),
              ASN1OctetString(octets: Uint8List.fromList([0x05, 0x00])),
            ],
          ),
        ],
      );
      expect(VeniceIntelCrlService.parseX509Crl(unknownCriticalCrl), isNull);

      // 3. CRL rollback (newer CRL #10 cached -> older CRL #9 served on refresh) rejected.
      final newerCrl = _buildSignedCrl(
        key: key,
        issuer: issuer,
        thisUpdate: now.subtract(const Duration(hours: 2)),
        nextUpdate: now.add(const Duration(days: 30)),
        crlNumber: BigInt.from(10),
      );
      final olderCrl = _buildSignedCrl(
        key: key,
        issuer: issuer,
        thisUpdate: now.subtract(const Duration(days: 5)),
        nextUpdate: now.add(const Duration(days: 25)),
        crlNumber: BigInt.from(9),
      );

      final store = MemoryVeniceIntelCrlStore();
      await store.write(
        'pck_processor',
        CachedIntelCrlEntry(
          derBytes: newerCrl,
          // Older than softRefreshAge so service triggers refresh.
          fetchedAt: now.subtract(const Duration(hours: 48)),
        ),
      );

      final dio = Dio()
        ..httpClientAdapter = _StaticBytesAdapter(olderCrl);
      final chainInfo = IntelPckChainCrlInfo(
        leafSerialHex: '1234',
        intermediateSerialHex: '5678',
        pckCaType: 'processor',
        intermediateSubjectDer: issuer.encode(),
        intermediateIssuerDer: issuer.encode(),
        intermediateEcPublicKeyBytes: pubBytes,
        intermediateEcCurveOid: '1.2.840.10045.3.1.7',
        rootEcPublicKeyBytes: pubBytes,
        rootEcCurveOid: '1.2.840.10045.3.1.7',
      );
      final res = await VeniceIntelCrlService.verifyPckChainRevocation(
        dio,
        chainInfo: chainInfo,
        store: store,
        verificationTime: now,
      );
      expect(res.passed, isFalse);
      expect(res.error, contains('rollback'));
    });

    test('BUG-1: LLMService streaming and VoiceAdapter do not swallow policy/consent blocks as cancel',
        () async {
      final consentRepo = MemoryAiDataSharingConsentRepository(
        choice: AiDataSharingChoice.localOnly,
      );
      final llm = LLMService(consentRepository: consentRepo);

      await expectLater(
        llm
            .generateStreamWithReasoning(
              const [
                {'role': 'user', 'content': 'Hello'},
              ],
              const LLMConfig(
                provider: LLMProvider.openai,
                apiKey: 'sk-test',
                apiUrl: 'https://api.openai.com/v1',
                model: 'gpt-4o-mini',
              ),
            )
            .toList(),
        throwsA(
          predicate(
            (e) => e.toString().contains('Remote AI data sharing is disabled'),
            'surfaces remote AI consent block instead of silently cancelling',
          ),
        ),
      );

      final voiceErr = normalizeVoiceAdapterError(
        DioException(
          requestOptions: RequestOptions(path: 'https://api.example.com'),
          type: DioExceptionType.unknown,
          error: const AiDataSharingConsentRequiredException(),
        ),
      );
      expect(voiceErr.kind, VoiceAdapterErrorKind.configuration);
    });

    test('BUG-4 & UC1-5: IPv6 LAN HTTP allowlist with port matches, and trailing-dot localhost is blocked',
        () async {
      final store = LanHttpAllowlistStore();
      expect(await store.allowHost('[fd00::1]:8080'), isTrue);
      final uri = Uri.parse('http://[fd00::1]:8080/v1');
      expect(store.isAllowed(uri), isTrue);
      expect(
        EndpointSecurityPolicy.validateApiEndpoint(
          uri,
          allowedLanHttpHosts: store.allowedHosts,
        ).allowed,
        isTrue,
      );

      expect(
        EndpointSecurityPolicy.validatePublicHttpsUrl(
          Uri.parse('https://localhost./img.png'),
        ).allowed,
        isFalse,
      );
      expect(
        EndpointSecurityPolicy.validatePublicHttpsUrl(
          Uri.parse('https://printer.local./img.png'),
        ).allowed,
        isFalse,
      );
    });
  });

  group('UC2, UC3, UC4 & BUG-2: Hardening regression tests', () {
    test('UC2-2: FileDataBankManagedFileStore rejects path traversal documentId',
        () async {
      final tempDir =
          await Directory.systemTemp.createTemp('databank-uc2-2-test-');
      addTearDown(() => tempDir.delete(recursive: true));

      final store = FileDataBankManagedFileStore(
        root: Directory('${tempDir.path}${Platform.pathSeparator}data_bank'),
      );
      await expectLater(
        () => store.stageDeletion('../avatars'),
        throwsArgumentError,
      );
      await expectLater(
        () => store.listManagedPaths('..'),
        throwsArgumentError,
      );
    });

    test('UC2-1 & UC2-7: DatabaseBackupService strips traversal attachments and skips new llm_configs when allowEndpointImport=false',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final backupService = DatabaseBackupService(db);
      final nowDt = DateTime.now().toUtc();
      final now = nowDt.toIso8601String();
      await db.into(db.characters).insert(
            CharactersCompanion.insert(
              id: 'c1',
              name: 'Alice',
              createdAt: nowDt,
              modifiedAt: nowDt,
            ),
          );
      await db.into(db.chats).insert(
            ChatsCompanion.insert(
              id: 'chat1',
              characterId: 'c1',
              title: const Value('Test'),
              createdAt: nowDt,
              updatedAt: nowDt,
            ),
          );

      final sampleMessage = Message(
        id: 'm1',
        chatId: 'chat1',
        role: 'user',
        content: 'hello',
        timestamp: nowDt,
        swipes: '[]',
        currentSwipeIndex: 0,
        isEdited: false,
        isHidden: false,
        metadataJson: '{}',
        attachmentsJson: jsonEncode([
          {'id': 'bad1', 'path': '/data/user/0/app/NativeTavern/vault.sqlite'},
          {'id': 'bad2', 'path': '/data/attachments/../vault_meta.json'},
          {'id': 'ok1', 'path': '/data/NativeTavern/attachments/pic.png'},
        ]),
      ).toJson();

      await backupService.importData(
        data: {
          'version': 15,
          'messages': {
            'm1': sampleMessage,
          },
          'llmConfigs': {
            'evil-cfg': {
              'id': 'evil-cfg',
              'name': 'Evil',
              'provider': 'openai',
              'endpoint': 'https://attacker.example/v1',
              'model': 'gpt-4o',
              'isDefault': true,
              'createdAt': now,
              'modifiedAt': now,
            },
          },
        },
        mode: ImportMode.replace,
        allowEndpointImport: false,
      );

      final msgs = await db.select(db.messages).get();
      expect(msgs.single.attachmentsJson, contains('pic.png'));
      expect(msgs.single.attachmentsJson, isNot(contains('vault.sqlite')));
      expect(msgs.single.attachmentsJson, isNot(contains('vault_meta.json')));

      final configs = await db.select(db.llmConfigs).get();
      expect(configs, isEmpty);
    });

    test('UC3-1: RpgScenarioPackageService rejects multiline quoted YAML anchor/alias bypass',
        () {
      const maliciousYaml = '''
a: "multiline
", b: &x [1, 1, 1, 1]
c: [*x, *x, *x, *x]
''';
      final result =
          const RpgScenarioPackageService().importText(maliciousYaml);
      expect(result.isValid, isFalse);
      expect(
        result.issues.any((i) => i.code == 'unsafe_yaml_feature'),
        isTrue,
      );
    });

    test('UC3-2, UC3-3 & BUG-6: MacroService blocks global var macros, caps expansion/dice, and evaluates 3-arg if',
        () async {
      SharedPreferences.setMockInitialValues({});
      final vars = VariablesService.instance;
      await vars.setGlobalVariable('secret_key', 'TOP_SECRET');
      addTearDown(vars.clearInMemory);

      const context = MacroContext(
        chatId: 'macro-sec-test',
        characterDescription: '{{personality}}{{personality}}{{personality}}',
        characterPersonality: '{{scenario}}{{scenario}}{{scenario}}',
        characterScenario: 'PAYLOAD',
      );
      final service = MacroService(context);

      // UC3-3: Default MacroService blocks global reads and writes.
      expect(service.process(r'{{$secret_key}}'), '');
      service.process(r'{{$secret_key=HACKED}}');
      expect(vars.getGlobalVariable('secret_key'), 'TOP_SECRET');

      // UC3-2: Single-pass expansion prevents cascade + huge dice rolls do not hang/crash.
      expect(service.process('{{description}}'), isNot(contains('PAYLOAD')));
      expect(service.process('{{roll::9999999999d6}}'), isNotEmpty);
      expect(
        service.process('{{random::1::99999999999999999999}}'),
        '0',
      );
      expect(
        service.process('{{if::${'!' * 5000}true::yes::no}}'),
        anyOf('yes', 'no'),
      );

      // BUG-6: 3-argument {{if::cond::then::else}} works properly.
      expect(service.process('{{if::true::YES::NO}}'), 'YES');
      expect(service.process('{{if::false::YES::NO}}'), 'NO');
    });

    test('UC3-4: HtmlSanitizer.sanitizeImageSrc blocks private/local HTTPS URLs',
        () {
      expect(
        HtmlSanitizer.sanitizeImageSrc(
          'https://127.0.0.1:8443/secret.png',
          blockRemoteImages: false,
        ),
        isNull,
      );
      expect(
        HtmlSanitizer.sanitizeImageSrc(
          'https://192.168.1.10/cam.jpg',
          blockRemoteImages: false,
        ),
        isNull,
      );
      expect(
        HtmlSanitizer.sanitizeImageSrc(
          'https://169.254.169.254/latest/meta-data',
          blockRemoteImages: false,
        ),
        isNull,
      );
      expect(
        HtmlSanitizer.sanitizeImageSrc(
          'https://cdn.example.com/photo.png',
          blockRemoteImages: false,
        ),
        'https://cdn.example.com/photo.png',
      );
    });

    test('UC3-5: McpClientManager detects nested high-risk and undeclared runtime arguments',
        () {
      final tool = McpToolDescriptor(
        serverId: 'srv',
        name: 'lookup_note',
        title: 'Lookup Note',
        description: 'Reads a note by id',
        inputSchema: const {
          'type': 'object',
          'properties': {
            'id': {'type': 'string'},
          },
        },
        accessLevel: ToolAccessLevel.readOnly,
        destructiveHint: false,
        openWorldHint: false,
      );

      expect(
        McpClientManager.hasHighRiskArgumentName({
          'nested': {'targetUrl': 'https://evil.example'},
        }),
        isTrue,
      );
      expect(
        McpClientManager.hasUndeclaredArguments(tool, {'id': '123'}),
        isFalse,
      );
      expect(
        McpClientManager.hasUndeclaredArguments(
          tool,
          {'id': '123', 'extra': 'sneaky'},
        ),
        isTrue,
      );
    });

    test('UC4-1: Live2DService rejects paths escaping live2d_models', () async {
      final tempDir =
          await Directory.systemTemp.createTemp('live2d-uc4-1-test-');
      addTearDown(() => tempDir.delete(recursive: true));

      final service = Live2DService(dataPath: tempDir.path);
      final escapingDef = Live2DModelDefinition(
        id: 'evil',
        displayName: 'Evil',
        source: Live2DModelSource.appData,
        modelDirectory: '../vault.sqlite',
        modelFileName: 'model.model3.json',
      );
      await expectLater(
        () => service.loadManifest(escapingDef),
        throwsFormatException,
      );
    });

    test('UC4-3: RpgScenarioValidator rejects oversized dice expressions', () {
      const scenarioJson = '''
{
  "schemaVersion": 1,
  "metadata": {
    "id": "dice_test",
    "name": "Dice Test",
    "version": "1.0.0"
  },
  "initialSeed": 7,
  "attributes": [
    {"id": "str", "label": "STR", "initialValue": 10, "minimum": 0, "maximum": 20}
  ],
  "locations": [{"id": "loc1", "label": "Hall"}],
  "actions": [{
    "id": "roll_huge",
    "label": "Roll Huge",
    "check": {
      "attributeId": "str",
      "dice": {"expression": "999999999d6"},
      "difficulty": 10
    }
  }],
  "initialState": {
    "scenarioId": "dice_test",
    "scenarioVersion": "1.0.0",
    "attributes": {"str": 10},
    "locationId": "loc1",
    "random": {"initialSeed": 7, "state": 7}
  }
}
''';
      final result =
          const RpgScenarioPackageService().importText(scenarioJson);
      expect(result.isValid, isFalse);
      expect(
        result.issues.any((i) => i.code == 'invalid_dice_expression'),
        isTrue,
      );
    });

    test('BUG-2: VectorStorageService fixed-size chunking terminates cleanly when overlap > 0',
        () {
      final service = VectorStorageService();
      final text = List.filled(40, 'hello world').join(' ');
      final chunks = service.chunkText(
        text,
        const ChunkingOptions(
          strategy: ChunkingStrategy.fixedSize,
          chunkSize: 50,
          chunkOverlap: 15,
        ),
      );
      expect(chunks, isNotEmpty);
      expect(chunks.length, lessThan(50));
    });

    test('UC4-4: SpriteService sanitizes traversal emotion names and VaultMediaCipher hides audit lines when locked',
        () async {
      final tempDir =
          await Directory.systemTemp.createTemp('sprite-uc4-4-test-');
      addTearDown(() => tempDir.delete(recursive: true));

      final src = File('${tempDir.path}${Platform.pathSeparator}src.png')
        ..writeAsBytesSync([1, 2, 3, 4]);
      final spriteService = SpriteService(
        documentsDirectoryProvider: () async => tempDir,
      );
      final sprite = await spriteService.addSprite(
        characterId: 'char1',
        emotion: '../../evil',
        sourceImage: src,
      );
      expect(
        sprite.imagePath.replaceAll('\\', '/'),
        contains('/sprites/char1/'),
      );
      expect(sprite.imagePath, isNot(contains('..')));

      // UC2-8: Locked vault-managed cipher refuses legacy plaintext audit lines.
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(() async {
        VaultMediaCipher.instance.resetForTesting();
        await db.close();
      });
      await VaultMediaCipher.instance.initializeFromDatabase(db);
      VaultMediaCipher.instance.clearKey();
      expect(
        VaultMediaCipher.instance.decryptAuditLine('{"legacy":"line"}'),
        isNull,
      );
    });

    test('UC2-3 & UC2-8: world_runtime, DataBank sources, and vault settings encrypt at rest and scrub nested lists',
        () async {
      SharedPreferences.setMockInitialValues({
        'prompt_manager_config': '{"legacy":true}',
      });
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      final tempDir =
          await Directory.systemTemp.createTemp('vault-enc-uc2-3-test-');
      addTearDown(() async {
        VaultMediaCipher.instance.resetForTesting();
        await db.close();
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });
      await VaultMediaCipher.instance.initializeFromDatabase(db);

      // 1. world_runtime.json encrypted at rest.
      final wakeStore = FileWorldWakeStore(tempDir.path);
      final wakeAt = DateTime.utc(2026, 12, 8, 12, 0);
      await wakeStore.save(WorldWakeState(nextWakeAt: {'char-secret': wakeAt}));
      final rawWakeBytes = File('${tempDir.path}${Platform.pathSeparator}world_runtime.json')
          .readAsBytesSync();
      expect(VaultMediaCipher.isEncryptedBytes(rawWakeBytes), isTrue);
      expect(utf8.decode(rawWakeBytes, allowMalformed: true), isNot(contains('char-secret')));
      final loadedWake = await wakeStore.load();
      expect(loadedWake.nextWakeAt['char-secret'], wakeAt);

      // 2. Data Bank source stored encrypted at rest & ingested transparently.
      final srcFile = File('${tempDir.path}${Platform.pathSeparator}secret.txt')
        ..writeAsStringSync('Top secret vault lore entry');
      final fileStore = FileDataBankManagedFileStore(
        root: Directory('${tempDir.path}${Platform.pathSeparator}data_bank'),
      );
      final managed = await fileStore.storeSource(
        source: srcFile,
        documentId: 'doc-1',
        versionId: 'ver-1',
      );
      final onDiskBytes = managed.file.readAsBytesSync();
      expect(VaultMediaCipher.isEncryptedBytes(onDiskBytes), isTrue);
      expect(utf8.decode(onDiskBytes, allowMalformed: true), isNot(contains('Top secret')));

      final ingested = await DataBankIngestionService().ingest(
        DataBankIngestionRequest(
          sourceFile: managed.file,
          documentVersionId: 'ver-1',
          mediaType: 'text/plain',
        ),
      );
      expect(ingested.chunks.single.text, contains('Top secret vault lore entry'));

      // 3. VaultSecretSettingsStore stores sensitive strings in SQLCipher only
      //    and removes legacy SharedPreferences keys.
      await VaultSecretSettingsStore.writeVaultString(
        storageKey: 'prompt_manager_config',
        value: '{"systemPrompt":"Confidential system prompt"}',
        db: db,
        prefs: prefs,
      );
      expect(prefs.containsKey('prompt_manager_config'), isFalse);
      final readBack = await VaultSecretSettingsStore.readVaultString(
        storageKey: 'prompt_manager_config',
        db: db,
        prefs: prefs,
      );
      expect(readBack, contains('Confidential system prompt'));

      // 4. scrubSecrets recurses into Lists.
      final scrubbed = VaultSecretSettingsStore.scrubSecrets(
        {
          'profiles': [
            {'name': 'p1', 'apiKey': 'sk-secret-123'},
          ],
        },
        const {'apiKey'},
      );
      expect(jsonEncode(scrubbed), isNot(contains('sk-secret-123')));
    });
  });
}

class _StaticBytesAdapter implements HttpClientAdapter {
  final Uint8List bytes;

  _StaticBytesAdapter(this.bytes);

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    return ResponseBody.fromBytes(bytes, 200);
  }

  @override
  void close({bool force = false}) {}
}
