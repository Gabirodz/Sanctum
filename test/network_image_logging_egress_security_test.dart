import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/core/security/safe_network_image_provider.dart';
import 'package:native_tavern/core/security/venice_egress_guard.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart' hide Character;
import 'package:native_tavern/data/models/character.dart';
import 'package:native_tavern/data/models/chat_background.dart';
import 'package:native_tavern/data/models/vector_storage.dart';
import 'package:native_tavern/data/repositories/character_repository.dart';
import 'package:native_tavern/data/repositories/chat_repository.dart';
import 'package:native_tavern/data/repositories/world_info_repository.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/image_generation_service.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/stt_service.dart';
import 'package:native_tavern/domain/services/tts_service.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:native_tavern/presentation/providers/background_providers.dart';
import 'package:native_tavern/presentation/providers/image_gen_providers.dart';
import 'package:native_tavern/presentation/providers/moment_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/providers/stt_providers.dart';
import 'package:native_tavern/presentation/providers/tts_providers.dart';
import 'package:native_tavern/presentation/providers/vector_storage_providers.dart';
import 'package:native_tavern/presentation/screens/ai_config/ai_config_screen.dart';
import 'package:native_tavern/presentation/screens/settings/image_gen_settings_screen.dart';
import 'package:native_tavern/presentation/screens/settings/stt_settings_screen.dart';
import 'package:native_tavern/presentation/screens/settings/tts_settings_screen.dart';
import 'package:native_tavern/presentation/screens/settings/vector_storage_settings_screen.dart';
import 'package:native_tavern/presentation/widgets/chat/chat_background_widget.dart';
import 'package:native_tavern/presentation/widgets/chat/image_generation_dialog.dart';
import 'package:native_tavern/presentation/widgets/chat/message_content_widget.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/fake_system_tts_backend.dart';

const List<int> _valid1x1Png = <int>[
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
  0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
  0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
  0x42, 0x60, 0x82,
];

Widget _wrapLocalized(Widget child) {
  return MaterialApp(
    localizationsDelegates: const [
      AppLocalizations.delegate,
      GlobalMaterialLocalizations.delegate,
      GlobalWidgetsLocalizations.delegate,
      GlobalCupertinoLocalizations.delegate,
    ],
    supportedLocales: AppLocalizations.supportedLocales,
    home: child,
  );
}

void main() {
  group('S5: Dart-level HTTPS enforcement & shared endpoint validator', () {
    setUp(() {
      LanHttpAllowlistStore.instance.replaceForTesting(const []);
    });

    tearDown(() {
      LanHttpAllowlistStore.instance.replaceForTesting(const []);
    });

    test('EndpointSecurityPolicy validates https, loopback, LAN opt-in, and public http',
        () async {
      expect(
        EndpointSecurityPolicy.validateApiEndpointString(
          'https://api.venice.ai/api/v1',
        ).allowed,
        isTrue,
      );
      expect(
        EndpointSecurityPolicy.validateApiEndpointString(
          'http://localhost:11434/v1',
        ).decision,
        EndpointCleartextDecision.allowedLoopback,
      );
      expect(
        EndpointSecurityPolicy.validateApiEndpointString(
          'http://127.0.0.1:8080/v1',
        ).decision,
        EndpointCleartextDecision.allowedLoopback,
      );
      expect(
        EndpointSecurityPolicy.validateApiEndpointString(
          'http://[::1]:8080/v1',
        ).decision,
        EndpointCleartextDecision.allowedLoopback,
      );
      expect(
        EndpointSecurityPolicy.validateApiEndpointString(
          'http://10.0.2.2:11434/v1',
        ).decision,
        EndpointCleartextDecision.allowedLoopback,
      );

      final publicHttp = EndpointSecurityPolicy.validateApiEndpointString(
        'http://api.example.com/v1',
      );
      expect(publicHttp.allowed, isFalse);
      expect(publicHttp.decision, EndpointCleartextDecision.blockedPublicHttp);
      expect(publicHttp.canOptInLanHttp, isFalse);

      final lanHttp = EndpointSecurityPolicy.validateApiEndpointString(
        'http://192.168.1.42:8080/v1',
      );
      expect(lanHttp.allowed, isFalse);
      expect(lanHttp.decision, EndpointCleartextDecision.blockedLanHttp);
      expect(lanHttp.canOptInLanHttp, isTrue);

      // Refuses adding public hosts to LAN allowlist
      expect(
        await LanHttpAllowlistStore.instance.allowHost('api.example.com'),
        isFalse,
      );

      // Permits adding numeric RFC1918 LAN host:port
      expect(
        await LanHttpAllowlistStore.instance.allowHost('192.168.1.42:8080'),
        isTrue,
      );
      final lanAllowed = EndpointSecurityPolicy.validateApiEndpointString(
        'http://192.168.1.42:8080/v1',
      );
      expect(lanAllowed.allowed, isTrue);
      expect(lanAllowed.decision, EndpointCleartextDecision.allowedLanOptIn);
    });

    test('isInsecureCleartextHttpApiUrl stays backward-compatible and permits 10.0.2.2',
        () {
      expect(isInsecureCleartextHttpApiUrl('http://api.example.com/v1'), isTrue);
      expect(
          isInsecureCleartextHttpApiUrl('http://192.168.1.50:8080/v1'), isTrue);
      expect(isInsecureCleartextHttpApiUrl('http://localhost:8080/v1'), isFalse);
      expect(isInsecureCleartextHttpApiUrl('http://127.0.0.1:11434'), isFalse);
      expect(isInsecureCleartextHttpApiUrl('http://[::1]:8080/v1'), isFalse);
      expect(isInsecureCleartextHttpApiUrl('http://10.0.2.2:11434'), isFalse);
      expect(
          isInsecureCleartextHttpApiUrl('https://api.venice.ai/api/v1'), isFalse);
      expect(isInsecureCleartextHttpApiUrl(''), isFalse);
    });

    testWidgets(
      'confirmAndValidateApiEndpoint blocks public http:// and prompts opt-in for private LAN http://',
      (tester) async {
        final store = LanHttpAllowlistStore();
        EndpointValidationResult? lastResult;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Builder(
                builder: (context) => Column(
                  children: [
                    ElevatedButton(
                      key: const Key('check-public'),
                      onPressed: () async {
                        lastResult = await confirmAndValidateApiEndpoint(
                          context,
                          'http://public.example.com/v1',
                          allowlistStore: store,
                        );
                      },
                      child: const Text('Public'),
                    ),
                    ElevatedButton(
                      key: const Key('check-lan'),
                      onPressed: () async {
                        lastResult = await confirmAndValidateApiEndpoint(
                          context,
                          'http://192.168.1.77:11434/v1',
                          allowlistStore: store,
                        );
                      },
                      child: const Text('LAN'),
                    ),
                  ],
                ),
              ),
            ),
          ),
        );

        // 1. Public cleartext HTTP is blocked outright without opt-in dialog.
        await tester.tap(find.byKey(const Key('check-public')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('lan-http-opt-in-dialog')), findsNothing);
        expect(lastResult?.allowed, isFalse);
        expect(lastResult?.decision, EndpointCleartextDecision.blockedPublicHttp);

        // 2. Private LAN HTTP shows opt-in dialog; cancelling keeps it blocked.
        await tester.tap(find.byKey(const Key('check-lan')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('lan-http-opt-in-dialog')), findsOneWidget);
        expect(find.textContaining('192.168.1.77:11434'), findsOneWidget);

        await tester.tap(find.byKey(const Key('lan-http-opt-in-cancel')));
        await tester.pumpAndSettle();
        expect(lastResult?.allowed, isFalse);
        expect(store.allowedHosts, isEmpty);

        // 3. Confirming LAN opt-in adds host to store and allows saving.
        await tester.tap(find.byKey(const Key('check-lan')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('lan-http-opt-in-confirm')));
        await tester.pumpAndSettle();
        expect(lastResult?.allowed, isTrue);
        expect(store.allowedHosts, contains('192.168.1.77:11434'));
      },
    );

    test('ExternalCallAuditInterceptor rejects cleartext public and non-opted-in LAN http://',
        () async {
      final adapter = _CountingAdapter();
      final dio = Dio()..httpClientAdapter = adapter;
      dio.interceptors.add(
        ExternalCallAuditInterceptor(
          repository: MemoryExternalCallAuditRepository(),
          capabilityId: 'tts',
          classifyData: (_) => const {ExternalDataType.chatText},
        ),
      );

      await expectLater(
        dio.post<void>('http://tts.example.com/speak'),
        throwsA(
          isA<DioException>().having(
            (e) => e.error,
            'error',
            isA<CleartextHttpBlockedException>(),
          ),
        ),
      );
      await expectLater(
        dio.post<void>('http://10.0.0.15:9880/tts'),
        throwsA(
          isA<DioException>().having(
            (e) => e.error,
            'error',
            isA<CleartextHttpBlockedException>(),
          ),
        ),
      );
      expect(adapter.calls, 0);

      await dio.post<void>('http://127.0.0.1:9880/tts');
      await dio.post<void>('http://10.0.2.2:9880/tts');
      expect(adapter.calls, 2);
    });
  });

  group('S1: Connection profile switch off Venice E2EE requires confirmation', () {
    testWidgets(
      'applying a non-Venice profile while Venice is active prompts confirmation',
      (tester) async {
        SharedPreferences.setMockInitialValues({});
        final prefs = await SharedPreferences.getInstance();
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);

        final tempDir =
            Directory.systemTemp.createTempSync('s1-profile-test-');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final container = ProviderContainer(
          overrides: [
            sharedPreferencesProvider.overrideWithValue(prefs),
            databaseProvider.overrideWithValue(db),
            dataPathProvider.overrideWithValue(tempDir.path),
            llmServiceProvider.overrideWithValue(LLMService()),
          ],
        );
        addTearDown(container.dispose);

        // Save an OpenAI connection profile, then switch active provider back to Venice.
        await container.read(llmConfigProvider.notifier).applyConfig(
              const LLMConfig(
                provider: LLMProvider.openai,
                model: 'gpt-4o',
                apiUrl: 'https://api.openai.com/v1',
                apiKey: 'sk-test',
              ),
            );
        await container
            .read(connectionProfilesProvider.notifier)
            .saveCurrent('OpenAI Plaintext');

        await container.read(llmConfigProvider.notifier).applyConfig(
              const LLMConfig(
                provider: LLMProvider.venice,
                model: 'e2ee-qwen3-30b-a3b-p',
                apiUrl: 'https://api.venice.ai/api/v1',
                apiKey: 'venice-key',
              ),
            );

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: _wrapLocalized(const AIConfigScreen()),
          ),
        );
        await tester.pumpAndSettle();

        // Scroll to Connection Profiles and open bottom sheet.
        final profilesTile = find.byIcon(Icons.bookmarks_outlined);
        await tester.scrollUntilVisible(
          profilesTile,
          300,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.tap(profilesTile);
        await tester.pumpAndSettle();

        // Tap the OpenAI profile -> must show S1 confirmation dialog.
        await tester.tap(find.text('OpenAI Plaintext'));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('venice-profile-switch-confirm-dialog')),
          findsOneWidget,
        );
        expect(find.textContaining('switch off Venice E2EE'), findsOneWidget);

        // Cancel -> remains on Venice.
        await tester.tap(find.byKey(const Key('venice-profile-switch-cancel')));
        await tester.pumpAndSettle();
        expect(container.read(llmConfigProvider).provider, LLMProvider.venice);

        // Confirm -> applies OpenAI profile.
        await tester.tap(find.text('OpenAI Plaintext'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('venice-profile-switch-confirm')));
        await tester.pumpAndSettle();
        expect(container.read(llmConfigProvider).provider, LLMProvider.openai);
      },
    );
  });

  group('S21: Remote image hardening', () {
    test('SafeNetworkImageProvider blocks cleartext, private IPs, DNS rebinding, redirects, and oversize payloads',
        () async {
      // Cleartext HTTP
      await expectLater(
        const SafeNetworkImageProvider('http://cdn.example/a.png')
            .fetchValidatedBytes(),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );

      // Loopback / RFC1918 / IMDS / .local
      for (final unsafeUrl in const [
        'https://127.0.0.1/secret.png',
        'https://192.168.1.1/admin.png',
        'https://169.254.169.254/latest/meta-data',
        'https://localhost/a.png',
        'https://printer.local/a.png',
      ]) {
        await expectLater(
          SafeNetworkImageProvider(unsafeUrl).fetchValidatedBytes(),
          throwsA(isA<UnsafeRemoteUrlException>()),
          reason: 'Expected $unsafeUrl to be blocked',
        );
      }

      // DNS rebinding to internal IP
      await expectLater(
        SafeNetworkImageProvider(
          'https://rebind.example/pic.png',
          dnsLookup: (_) async => [InternetAddress('169.254.169.254')],
        ).fetchValidatedBytes(),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );

      // HTTP 302 redirect refused and followRedirects set to false
      final redirectClient = _FakeHttpClient(
        statusCode: HttpStatus.found,
        bodyBytes: const [],
      );
      await expectLater(
        SafeNetworkImageProvider(
          'https://cdn.example/redirect.png',
          httpClient: redirectClient,
          dnsLookup: (_) async => [InternetAddress('93.184.216.34')],
        ).fetchValidatedBytes(),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );
      expect(redirectClient.lastRequest?.followRedirects, isFalse);

      // Oversized payload rejected
      final bigClient = _FakeHttpClient(
        statusCode: HttpStatus.ok,
        bodyBytes: Uint8List(512),
      );
      await expectLater(
        SafeNetworkImageProvider(
          'https://cdn.example/huge.png',
          maxBytes: 128,
          httpClient: bigClient,
          dnsLookup: (_) async => [InternetAddress('93.184.216.34')],
        ).fetchValidatedBytes(),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );

      // Valid public HTTPS 200 succeeds
      final okClient = _FakeHttpClient(
        statusCode: HttpStatus.ok,
        bodyBytes: _valid1x1Png,
      );
      final bytes = await SafeNetworkImageProvider(
        'https://cdn.example/ok.png',
        httpClient: okClient,
        dnsLookup: (_) async => [InternetAddress('93.184.216.34')],
      ).fetchValidatedBytes();
      expect(bytes, _valid1x1Png);
      expect(okClient.lastRequest?.followRedirects, isFalse);
    });

    test('N-8: remote image fetches are recorded in the external-call audit log',
        () async {
      final audit = MemoryExternalCallAuditRepository();
      SafeNetworkImageProvider.auditSink = audit;
      addTearDown(() => SafeNetworkImageProvider.auditSink = null);
      final publicDns = (String _) async => [InternetAddress('93.184.216.34')];

      await SafeNetworkImageProvider(
        'https://cdn.example/ok.png?token=secret',
        httpClient: _FakeHttpClient(
          statusCode: HttpStatus.ok,
          bodyBytes: _valid1x1Png,
        ),
        dnsLookup: publicDns,
      ).fetchValidatedBytes();

      await expectLater(
        SafeNetworkImageProvider(
          'https://cdn.example/missing.png',
          httpClient: _FakeHttpClient(
            statusCode: HttpStatus.notFound,
            bodyBytes: const [],
          ),
          dnsLookup: publicDns,
        ).fetchValidatedBytes(),
        throwsA(anything),
      );

      // Rejected before any network access: not an external call.
      await expectLater(
        const SafeNetworkImageProvider('http://cdn.example/a.png')
            .fetchValidatedBytes(),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );

      final records = await audit.readRecent();
      expect(records, hasLength(2));
      expect(records.every((r) => r.targetDomain == 'cdn.example'), isTrue);
      expect(
        records.every(
          (r) => r.capabilityId == SafeNetworkImageProvider.auditCapabilityId,
        ),
        isTrue,
      );
      expect(
        records.map((r) => r.outcome).toSet(),
        {ExternalCallOutcome.succeeded, ExternalCallOutcome.failed},
      );
      expect(
        records.map((r) => r.toJson().toString()).join(),
        isNot(contains('token=secret')),
      );
    });

    testWidgets(
      'ChatBackgroundWidget and BackgroundPreview respect blockRemoteImages and use SafeNetworkImageProvider',
      (tester) async {
        final remoteBg = ChatBackground.imageUrl('https://cdn.example/bg.png');
        final httpBg = ChatBackground.imageUrl('http://cdn.example/bg.png');
        final privateBg = ChatBackground.imageUrl('https://192.168.1.9/bg.png');

        // 1. Blocked by default when blockRemoteImages is true.
        await tester.pumpWidget(
          ProviderScope(
            key: const ValueKey('bg-remote-blocked'),
            overrides: [
              effectiveBackgroundProvider.overrideWith(
                (ref, id) async => remoteBg,
              ),
            ],
            child: const MaterialApp(
              home: Scaffold(
                body: ChatBackgroundWidget(
                  characterId: 'c1',
                  blockRemoteImages: true,
                  child: Text('Body'),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(Image), findsNothing);

        // 2. Even when blockRemoteImages is false, http:// and private IPs are blocked.
        for (final unsafeBg in [httpBg, privateBg]) {
          await tester.pumpWidget(
            ProviderScope(
              key: ValueKey('bg-unsafe-${unsafeBg.imageUrl}'),
              overrides: [
                effectiveBackgroundProvider.overrideWith(
                  (ref, id) async => unsafeBg,
                ),
              ],
              child: const MaterialApp(
                home: Scaffold(
                  body: ChatBackgroundWidget(
                    characterId: 'c1',
                    blockRemoteImages: false,
                    child: Text('Body'),
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(find.byType(Image), findsNothing);
        }

        // 3. When blockRemoteImages is false and URL is public https://, uses SafeNetworkImageProvider.
        await tester.pumpWidget(
          ProviderScope(
            key: const ValueKey('bg-remote-allowed'),
            overrides: [
              effectiveBackgroundProvider.overrideWith(
                (ref, id) async => remoteBg,
              ),
            ],
            child: const MaterialApp(
              home: Scaffold(
                body: ChatBackgroundWidget(
                  characterId: 'c1',
                  blockRemoteImages: false,
                  child: Text('Body'),
                ),
              ),
            ),
          ),
        );
        await tester.pump();
        final bgImage = tester.widget<Image>(find.byType(Image));
        expect(bgImage.image, isA<SafeNetworkImageProvider>());

        // 4. BackgroundPreview blocks when blockRemoteImages is true and uses SafeNetworkImageProvider when false.
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: BackgroundPreview(
                background: remoteBg,
                blockRemoteImages: true,
              ),
            ),
          ),
        );
        expect(find.byType(Image), findsNothing);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: BackgroundPreview(
                background: remoteBg,
                blockRemoteImages: false,
              ),
            ),
          ),
        );
        await tester.pump();
        final previewImage = tester.widget<Image>(find.byType(Image));
        expect(previewImage.image, isA<SafeNetworkImageProvider>());
      },
    );

    testWidgets(
      'MessageContentWidget blocks private HTTPS hosts and uses SafeNetworkImageProvider for public HTTPS',
      (tester) async {
        // Private IP over HTTPS must be blocked even when blockRemoteImages == false.
        await tester.pumpWidget(
          const MaterialApp(
            home: Scaffold(
              body: MessageContentWidget(
                content: '![LAN](https://192.168.1.1/router.png)',
                textColor: Colors.white,
                blockRemoteImages: false,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('blocked-private-host-image-card')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('load-remote-image-button')), findsNothing);
        expect(find.byType(Image), findsNothing);

        // Public HTTPS image after explicit approval renders with SafeNetworkImageProvider.
        await tester.pumpWidget(
          const MaterialApp(
            home: Scaffold(
              body: MessageContentWidget(
                content: '![Art](https://cdn.example/art.png)',
                textColor: Colors.white,
                blockRemoteImages: true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(Image), findsNothing);
        await tester.tap(find.byKey(const Key('load-remote-image-button')));
        await tester.pump();
        final msgImage = tester.widget<Image>(
          find.byKey(const Key('safe-remote-network-image')),
        );
        expect(msgImage.image, isA<SafeNetworkImageProvider>());
      },
    );

    test(
      'F-12: ImageGenerationService.downloadImage rejects userinfo URLs and enforces remote-AI consent off-origin',
      () async {
        final auditRepo = MemoryExternalCallAuditRepository();
        final consentRepo = MemoryAiDataSharingConsentRepository(
          choice: AiDataSharingChoice.localOnly,
        );
        final service = ImageGenerationService(
          auditRepository: auditRepo,
          consentRepository: consentRepo,
        );
        service.updateSettings(
          const ImageGenSettings(
            provider: ImageGenProvider.openai,
            apiEndpoints: <String, String>{
              'openai': 'https://api.openai.com/v1',
            },
          ),
        );

        // Userinfo URLs must be rejected before any network call.
        final withUserInfo = await service.downloadImage(
          'https://attacker:secret@api.openai.com/v1/image.png',
        );
        expect(withUserInfo, isNull);

        // Off-origin URLs must fail closed when remote AI sharing is disabled.
        final offOriginBlocked = await service.downloadImage(
          'https://cdn.example.com/generated.png',
        );
        expect(offOriginBlocked, isNull);
        expect(await auditRepo.readRecent(), isEmpty);
      },
    );
  });

  group('S7: Release logcat leak prevention (static audit)', () {
    final auditedFiles = <String>[
      'lib/domain/services/world_runtime.dart',
      'lib/presentation/providers/chat_providers.dart',
      'lib/presentation/screens/chat/chat_screen.dart',
      'lib/domain/services/google_drive_service.dart',
    ];

    test('forbidden sensitive identifiers are never passed to debugPrint', () {
      final forbiddenPatterns = <String, RegExp>{
        'world_runtime.dart publicBody':
            RegExp(r'debugPrint\([^;]*publicBody(?!\.length)'),
        'world_runtime.dart comment body':
            RegExp(r'debugPrint\([^;]*comment!\.body(?!\.length)'),
        'chat_providers.dart summary substring':
            RegExp(r'(latestSummary|summary)\.content\.substring'),
        'google_drive_service.dart email':
            RegExp(r'debugPrint\([^;]*_currentUser[!?]\.email'),
        'chat_screen.dart file path/name':
            RegExp(r'debugPrint\([^;]*file\.(path|name)'),
      };

      final sources = {
        for (final path in auditedFiles) path: File(path).readAsStringSync(),
      };

      expect(
        forbiddenPatterns['world_runtime.dart publicBody']!
            .hasMatch(sources['lib/domain/services/world_runtime.dart']!),
        isFalse,
      );
      expect(
        forbiddenPatterns['world_runtime.dart comment body']!
            .hasMatch(sources['lib/domain/services/world_runtime.dart']!),
        isFalse,
      );
      expect(
        forbiddenPatterns['chat_providers.dart summary substring']!
            .hasMatch(sources['lib/presentation/providers/chat_providers.dart']!),
        isFalse,
      );
      expect(
        forbiddenPatterns['google_drive_service.dart email']!
            .hasMatch(sources['lib/domain/services/google_drive_service.dart']!),
        isFalse,
      );
      expect(
        forbiddenPatterns['chat_screen.dart file path/name']!
            .hasMatch(sources['lib/presentation/screens/chat/chat_screen.dart']!),
        isFalse,
      );
    });

    test('every debugPrint call in S7-audited files is guarded by kDebugMode', () {
      for (final path in auditedFiles) {
        final lines = File(path).readAsLinesSync();
        for (var i = 0; i < lines.length; i++) {
          if (!lines[i].contains('debugPrint(')) continue;
          // Look back up to 5 lines for a kDebugMode guard in the enclosing if.
          final start = (i - 5).clamp(0, i);
          final window = lines.sublist(start, i + 1).join('\n');
          expect(
            window.contains('kDebugMode'),
            isTrue,
            reason: 'Unguarded debugPrint at $path:${i + 1}: ${lines[i].trim()}',
          );
        }
      }
    });
  });

  group('S11: Venice E2EE plaintext egress guards', () {
    const veniceConfig = LLMConfig(
      provider: LLMProvider.venice,
      model: 'e2ee-qwen3-30b-a3b-p',
      apiUrl: 'https://api.venice.ai/api/v1',
      apiKey: 'venice-key',
    );
    const openAiConfig = LLMConfig(
      provider: LLMProvider.openai,
      model: 'gpt-4o',
      apiUrl: 'https://api.openai.com/v1',
      apiKey: 'sk-key',
    );

    test('isVeniceE2eeActive and shouldBlockAutomaticPlaintextEgress behave accurately',
        () {
      expect(isVeniceE2eeActive(veniceConfig), isTrue);
      expect(isVeniceE2eeActive(openAiConfig), isFalse);

      expect(
        shouldBlockAutomaticPlaintextEgress(
          llmConfig: veniceConfig,
          userExplicitlyAllowedEgress: false,
        ),
        isTrue,
      );
      expect(
        shouldBlockAutomaticPlaintextEgress(
          llmConfig: veniceConfig,
          userExplicitlyAllowedEgress: true,
        ),
        isFalse,
      );
      expect(
        shouldBlockAutomaticPlaintextEgress(
          llmConfig: openAiConfig,
          userExplicitlyAllowedEgress: false,
        ),
        isFalse,
      );
    });

    testWidgets(
      'ImageGenerationDialog shows Venice E2EE banner and requires confirmation before generating',
      (tester) async {
        SharedPreferences.setMockInitialValues({});
        final prefs = await SharedPreferences.getInstance();
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);
        final fakeImageService = _TrackingImageGenService();

        final container = ProviderContainer(
          overrides: [
            sharedPreferencesProvider.overrideWithValue(prefs),
            databaseProvider.overrideWithValue(db),
            imageGenServiceProvider.overrideWithValue(fakeImageService),
          ],
        );
        addTearDown(container.dispose);

        await container
            .read(llmConfigProvider.notifier)
            .applyConfig(veniceConfig);
        container.read(imageGenSettingsProvider.notifier).setEnabled(true);

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: _wrapLocalized(
              const Scaffold(
                body: ImageGenerationDialog(
                  basePrompt: 'A secret scene under Venice E2EE',
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('venice-egress-warning-banner')),
          findsOneWidget,
        );
        expect(find.textContaining('outside the Venice TEE'), findsOneWidget);

        // Tapping Generate opens the plaintext egress confirmation dialog.
        await tester.tap(find.byIcon(Icons.auto_awesome));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('venice-egress-confirm-dialog')),
          findsOneWidget,
        );

        // Cancelling prevents any call to ImageGenerationService.
        await tester.tap(find.byKey(const Key('venice-egress-cancel-button')));
        await tester.pumpAndSettle();
        expect(fakeImageService.generateCalls, 0);

        // Confirming proceeds with generation.
        await tester.tap(find.byIcon(Icons.auto_awesome));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('venice-egress-confirm-button')));
        await tester.pumpAndSettle();
        expect(fakeImageService.generateCalls, 1);
      },
    );

    test(
      'momentServiceProvider skips automatic Moments image generation when Venice E2EE is active',
      () async {
        SharedPreferences.setMockInitialValues({});
        final prefs = await SharedPreferences.getInstance();
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);
        final tempDir =
            await Directory.systemTemp.createTemp('moments-egress-test-');
        addTearDown(() => tempDir.delete(recursive: true));

        final fakeImageService = _TrackingImageGenService();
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
            imageGenServiceProvider.overrideWithValue(fakeImageService),
            llmServiceProvider.overrideWithValue(_FakeMomentLlmService()),
          ],
        );
        addTearDown(container.dispose);

        await container
            .read(llmConfigProvider.notifier)
            .applyConfig(veniceConfig);
        container.read(imageGenSettingsProvider.notifier).setEnabled(true);

        final now = DateTime.now().toUtc();
        final character = Character(
          id: 'char-venice-1',
          name: 'Aria',
          description: 'Test character',
          personality: 'Curious',
          scenario: 'Private roleplay',
          firstMessage: 'Hello',
          createdAt: now,
          modifiedAt: now,
        );
        final momentService = container.read(momentServiceProvider);
        final wakeResult = await momentService.attemptCharacter(
          character: character,
          config: veniceConfig,
          allowNewPost: true,
        );

        // Image generator must NOT be called under Venice E2EE, and notice must be recorded.
        expect(fakeImageService.generateCalls, 0);
        expect(wakeResult.post?.hasPhoto ?? false, isFalse);
        expect(
          container.read(momentsAutoImageEgressNoticeProvider),
          contains('Venice E2EE'),
        );
      },
    );

    testWidgets(
      'TTS, STT, ImageGen, and VectorStorage settings screens show Venice E2EE egress banner',
      (tester) async {
        SharedPreferences.setMockInitialValues({});
        final prefs = await SharedPreferences.getInstance();
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);

        final tempDir =
            Directory.systemTemp.createTempSync('s11-settings-test-');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final container = ProviderContainer(
          overrides: [
            sharedPreferencesProvider.overrideWithValue(prefs),
            databaseProvider.overrideWithValue(db),
            dataPathProvider.overrideWithValue(tempDir.path),
            ttsServiceProvider.overrideWithValue(
              TTSService(systemTts: FakeSystemTTSBackend()),
            ),
            availableVoicesProvider.overrideWith((ref) async => const [
                  TTSVoice(
                    id: 'v1',
                    name: 'Voice 1',
                    provider: TTSProvider.elevenlabs,
                  ),
                ]),
            sttAvailableProvider.overrideWith((ref) async => true),
          ],
        );
        addTearDown(container.dispose);

        await container
            .read(llmConfigProvider.notifier)
            .applyConfig(veniceConfig);

        // 1. TTS: System provider -> no banner; remote provider -> banner shown.
        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: _wrapLocalized(const TTSSettingsScreen()),
          ),
        );
        await tester.pumpAndSettle();
        expect(
            find.byKey(const Key('venice-egress-warning-banner')), findsNothing);

        container
            .read(ttsSettingsProvider.notifier)
            .setProvider(TTSProvider.elevenlabs);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('venice-egress-warning-banner')),
            findsOneWidget);

        // 2. STT: System provider -> no banner; remote provider -> banner shown.
        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: _wrapLocalized(const STTSettingsScreen()),
          ),
        );
        await tester.pumpAndSettle();
        expect(
            find.byKey(const Key('venice-egress-warning-banner')), findsNothing);

        container
            .read(sttSettingsProvider.notifier)
            .setProvider(STTProvider.elevenLabs);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('venice-egress-warning-banner')),
            findsOneWidget);

        // 3. ImageGen: banner shown under Venice.
        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: _wrapLocalized(const ImageGenSettingsScreen()),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('venice-egress-warning-banner')),
            findsOneWidget);

        // 4. VectorStorage / RAG: banner shown under Venice.
        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: _wrapLocalized(const VectorStorageSettingsScreen()),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('venice-egress-warning-banner')),
            findsOneWidget);
        expect(
          container.read(vectorStorageSettingsProvider).embeddingProvider,
          EmbeddingProvider.openai,
        );
      },
    );
  });
}

class _CountingAdapter implements HttpClientAdapter {
  int calls = 0;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    calls++;
    return ResponseBody.fromString('{}', 200);
  }

  @override
  void close({bool force = false}) {}
}

class _TrackingImageGenService extends ImageGenerationService {
  int generateCalls = 0;

  @override
  Future<ImageGenResult?> generate(
    ImageGenRequest request, {
    CancelToken? cancelToken,
  }) async {
    generateCalls++;
    return ImageGenResult(
      images: [Uint8List.fromList(_valid1x1Png)],
      prompt: request.prompt,
      seed: 1,
    );
  }
}

class _FakeMomentLlmService extends LLMService {
  @override
  Future<String> generate(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    return '{"action":"post","kind":"text_image","body":"Quiet evening by the window","image_prompt":"moonlit window portrait"}';
  }
}

class _FakeHttpClient implements HttpClient {
  final int statusCode;
  final List<int> bodyBytes;
  _FakeHttpClientRequest? lastRequest;

  _FakeHttpClient({
    required this.statusCode,
    required this.bodyBytes,
  });

  @override
  Future<HttpClientRequest> getUrl(Uri url) async {
    final req = _FakeHttpClientRequest(
      uri: url,
      response: _FakeHttpClientResponse(
        statusCode: statusCode,
        bodyBytes: bodyBytes,
      ),
    );
    lastRequest = req;
    return req;
  }

  @override
  void close({bool force = false}) {}

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FakeHttpClientRequest implements HttpClientRequest {
  @override
  final Uri uri;
  final _FakeHttpClientResponse _response;
  @override
  bool followRedirects = true;
  @override
  int maxRedirects = 5;
  @override
  final HttpHeaders headers = _FakeHttpHeaders();

  _FakeHttpClientRequest({
    required this.uri,
    required _FakeHttpClientResponse response,
  }) : _response = response;

  @override
  Future<HttpClientResponse> close() async => _response;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FakeHttpClientResponse extends Stream<List<int>>
    implements HttpClientResponse {
  @override
  final int statusCode;
  final List<int> bodyBytes;
  @override
  final HttpHeaders headers = _FakeHttpHeaders();

  _FakeHttpClientResponse({
    required this.statusCode,
    required this.bodyBytes,
  });

  @override
  int get contentLength => bodyBytes.length;

  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int> event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    return Stream<List<int>>.fromIterable([bodyBytes]).listen(
      onData,
      onError: onError,
      onDone: onDone,
      cancelOnError: cancelOnError,
    );
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FakeHttpHeaders implements HttpHeaders {
  @override
  ContentType? contentType = ContentType('image', 'png');

  @override
  void set(String name, Object value, {bool preserveHeaderCase = false}) {}

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
