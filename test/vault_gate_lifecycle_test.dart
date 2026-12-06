import 'dart:io';

import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
import 'package:native_tavern/core/security/vault_metadata.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/screens/security/vault_gate_app.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// In-memory key-checked SQLCipher simulator so widget/lifecycle tests can run
/// deterministically on host platforms without native libsqlcipher binaries.
class _SimulatedEncryptedStore {
  static const String _filePrefix = 'sim-sqlcipher:';
  final Map<String, String> _keyByPath = <String, String>{};
  final Set<String> _verifiedKeys = <String>{};

  String? _readEmbeddedKey(File file) {
    if (!file.existsSync()) return null;
    try {
      final raw = file.readAsStringSync();
      if (raw.startsWith(_filePrefix)) {
        return raw.substring(_filePrefix.length);
      }
    } catch (_) {}
    return null;
  }

  AppDatabase open(File file, String rawKeyHex) {
    final path = file.path;
    if (!file.existsSync()) {
      file.parent.createSync(recursive: true);
      file.writeAsStringSync('$_filePrefix$rawKeyHex');
      _keyByPath[path] = rawKeyHex;
    } else if (!_keyByPath.containsKey(path)) {
      final embeddedKey = _readEmbeddedKey(file);
      if (embeddedKey != null) {
        _keyByPath[path] = embeddedKey;
      }
    }

    final expectedKey = _keyByPath[path];
    if (expectedKey != rawKeyHex) {
      // Return a DB that will be rejected by verify().
      return AppDatabase.forTesting(NativeDatabase.memory());
    }
    _verifiedKeys.add(rawKeyHex);
    return AppDatabase.forTesting(NativeDatabase.memory());
  }

  Future<void> verify(File file, String rawKeyHex, AppDatabase db) async {
    final expectedKey = _keyByPath[file.path] ?? _readEmbeddedKey(file);
    if (expectedKey != rawKeyHex) {
      throw const InvalidVaultPassphraseException('Incorrect vault passphrase.');
    }
    await db.customSelect('SELECT count(*) FROM sqlite_master;').get();
  }

  Future<void> rekey(File file, AppDatabase db, String newRawKeyHex) async {
    _keyByPath[file.path] = newRawKeyHex;
    if (file.existsSync()) {
      file.writeAsStringSync('$_filePrefix$newRawKeyHex');
    }
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  late Directory tempDir;

  setUp(() async {
    rootBundle.clear();
    InitializationService.resetForTesting();
    tempDir = await Directory.systemTemp.createTemp('nt_vault_gate_test_');
  });

  tearDown(() async {
    InitializationService.resetForTesting();
    if (tempDir.existsSync()) {
      await tempDir.delete(recursive: true);
    }
  });

  VaultService createTestVaultService(
    _SimulatedEncryptedStore store,
    SharedPreferences prefs,
  ) {
    late String lastKeyHex;
    late File lastFile;
    return VaultService(
      tempDir.path,
      prefs: prefs,
      kdfIterations: VaultMetadata.minIterations,
      databaseOpener: (file, rawKeyHex) {
        lastFile = file;
        lastKeyHex = rawKeyHex;
        return store.open(file, rawKeyHex);
      },
      databaseVerifier: (db) => store.verify(lastFile, lastKeyHex, db),
      databaseRekeyer: (db, newKeyHex) => store.rekey(lastFile, db, newKeyHex),
      plaintextDatabaseMigrator: ({
        required sourcePlaintextFile,
        required destinationVaultFile,
        required rawKeyHex,
      }) async {
        return const <String, int>{};
      },
    );
  }

  Future<void> waitForFinder(
    WidgetTester tester,
    Finder finder, {
    int maxTicks = 80,
  }) async {
    for (var i = 0; i < maxTicks; i++) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await tester.pump();
      if (finder.evaluate().isNotEmpty) {
        return;
      }
    }
    throw TestFailure('Timed out waiting for $finder');
  }

  testWidgets(
    'enforces mandatory passphrase setup, DB-only secret storage, manual lock, wrong passphrase rejection, auto-lock, rekey, and wipe',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1200, 1600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final store = _SimulatedEncryptedStore();
      var monotonicElapsed = Duration.zero;

      // Seed legacy plaintext SharedPreferences + legacy unencrypted DB.
      SharedPreferences.setMockInitialValues(<String, Object>{
        'llm_config': '{"apiKey":"legacy-leaked-key"}',
        'llm_provider_config_venice': '{"apiKey":"legacy-venice-key"}',
        'connection_profiles': '[{"id":"1","name":"old","config":{"apiKey":"old-key"}}]',
      });
      final prefs = await SharedPreferences.getInstance();
      final vaultService = createTestVaultService(store, prefs);
      // Real async file I/O never completes inside the fake-async zone of
      // testWidgets, so seed the legacy file synchronously.
      vaultService.legacyPlaintextDbFile.writeAsStringSync('legacy-sqlite');

      VaultController? activeController;
      ProviderContainer? capturedContainer;

      await tester.pumpWidget(
        VaultGateApp(
          vaultService: vaultService,
          prefs: prefs,
          monotonicElapsedProvider: () => monotonicElapsed,
          wipeCountdownDuration: Duration.zero,
          unlockedAppBuilder: (context) {
            return MaterialApp(
              home: Consumer(
                builder: (context, ref, _) {
                  activeController = ref.watch(vaultControllerProvider);
                  capturedContainer = ProviderScope.containerOf(context);
                  final config = ref.watch(llmConfigProvider);
                  return Scaffold(
                    body: Column(
                      children: [
                        const Text('UNLOCKED_HOME'),
                        Text('KEY:${config.apiKey}'),
                      ],
                    ),
                  );
                },
              ),
            );
          },
        ),
      );
      await tester.pumpAndSettle();

      // 1. Starts in Create Vault mode with legacy DB warning.
      expect(find.text('Create Encrypted Vault'), findsOneWidget);
      expect(find.byKey(const Key('vault-legacy-warning-card')), findsOneWidget);
      expect(find.text('UNLOCKED_HOME'), findsNothing);

      // 2. Create vault with strong passphrase.
      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'Correct-Horse-42!',
      );
      await tester.enterText(
        find.byKey(const Key('vault-confirm-field')),
        'Correct-Horse-42!',
      );
      await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
      await tester.pump();

      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('UNLOCKED_HOME'));
      await tester.pumpAndSettle();

      expect(find.text('UNLOCKED_HOME'), findsOneWidget);
      expect(vaultService.legacyPlaintextDbFile.existsSync(), isFalse);
      expect(prefs.containsKey('llm_config'), isFalse);
      expect(prefs.containsKey('llm_provider_config_venice'), isFalse);
      expect(prefs.containsKey('connection_profiles'), isFalse);

      // 3. Save a Venice API key & connection profile -> MUST NOT write to SharedPreferences!
      await tester.runAsync(() async {
        final llmNotifier = capturedContainer!.read(llmConfigProvider.notifier);
        await llmNotifier.updateProvider(LLMProvider.venice);
        llmNotifier.updateApiKey('sk-venice-super-secret');
        await llmNotifier.flushPersistence();

        await capturedContainer!
            .read(connectionProfilesProvider.notifier)
            .saveCurrent('Venice E2EE Profile');
      });
      await tester.pumpAndSettle();

      expect(prefs.containsKey('llm_config'), isFalse);
      expect(prefs.containsKey('llm_provider_config_venice'), isFalse);
      expect(prefs.containsKey('connection_profiles'), isFalse);
      for (final key in prefs.getKeys()) {
        final rawVal = prefs.get(key)?.toString() ?? '';
        expect(rawVal, isNot(contains('sk-venice-super-secret')));
      }

      // 4. Manual lock -> returns immediately to Unlock mode.
      await tester.runAsync(() async {
        await activeController!.lockVault();
      });
      await tester.pumpAndSettle();
      expect(find.text('Unlock NativeTavern Vault'), findsOneWidget);
      expect(find.text('UNLOCKED_HOME'), findsNothing);

      // 5. Wrong passphrase is rejected with inline error.
      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'WrongPassphrase99!',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.byKey(const Key('vault-error-text')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('vault-error-text')), findsOneWidget);
      expect(find.text('UNLOCKED_HOME'), findsNothing);

      // 6. Correct passphrase unlocks cleanly.
      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'Correct-Horse-42!',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('UNLOCKED_HOME'));
      await tester.pumpAndSettle();
      expect(find.text('UNLOCKED_HOME'), findsOneWidget);

      // 7. Rekey passphrase, then test auto-lock on background timeout.
      await tester.runAsync(() async {
        await activeController!.changePassphrase(
          currentPassphrase: 'Correct-Horse-42!',
          newPassphrase: 'BrandNew-Pass-99!',
        );
      });

      // Background app for 2 minutes (> default 1-minute monotonic auto-lock timeout).
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      monotonicElapsed += const Duration(minutes: 2);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await waitForFinder(tester, find.text('Unlock NativeTavern Vault'));
      await tester.pumpAndSettle();
      expect(find.text('Unlock NativeTavern Vault'), findsOneWidget);

      // Old passphrase now fails; new passphrase unlocks.
      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'Correct-Horse-42!',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.byKey(const Key('vault-error-text')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vault-error-text')), findsOneWidget);

      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'BrandNew-Pass-99!',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('UNLOCKED_HOME'));
      await tester.pumpAndSettle();
      expect(find.text('UNLOCKED_HOME'), findsOneWidget);

      // 8. Wipe vault returns to fresh Create Vault setup.
      await tester.runAsync(() async {
        await activeController!.wipeVault();
      });
      await tester.pumpAndSettle();
      expect(find.text('Create Encrypted Vault'), findsOneWidget);
      expect(vaultService.hasExistingVault(), isFalse);
    },
  );

  testWidgets(
    'forces FLAG_SECURE on while locked even when user disabled it, and restores preference once unlocked',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1200, 1600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      const channel = MethodChannel(AndroidSecurityChannel.channelName);
      final flagSecureCalls = <bool>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        if (call.method == AndroidSecurityChannel.setFlagSecureMethod) {
          final args = call.arguments as Map<Object?, Object?>;
          flagSecureCalls.add(args['enabled'] as bool);
          return true;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      final store = _SimulatedEncryptedStore();
      SharedPreferences.setMockInitialValues(<String, Object>{
        VaultService.flagSecurePrefsKey: false,
        'builtin_worldinfos_loaded': true,
      });
      final prefs = await SharedPreferences.getInstance();
      final vaultService = createTestVaultService(store, prefs);

      VaultController? activeController;
      await tester.pumpWidget(
        VaultGateApp(
          vaultService: vaultService,
          prefs: prefs,
          unlockedAppBuilder: (context) {
            return MaterialApp(
              home: Consumer(
                builder: (context, ref, _) {
                  activeController = ref.watch(vaultControllerProvider);
                  return const Scaffold(body: Text('UNLOCKED_FLAG_TEST'));
                },
              ),
            );
          },
        ),
      );
      await tester.pumpAndSettle();

      // Lock/setup screen MUST force FLAG_SECURE true despite user pref=false.
      expect(flagSecureCalls, <bool>[true]);

      // Create & unlock vault -> applies user's pref (false).
      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'Correct-Horse-42!',
      );
      await tester.enterText(
        find.byKey(const Key('vault-confirm-field')),
        'Correct-Horse-42!',
      );
      await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('UNLOCKED_FLAG_TEST'));
      await tester.pumpAndSettle();

      expect(flagSecureCalls, <bool>[true, false]);

      // Locking immediately forces FLAG_SECURE back to true.
      await tester.runAsync(() async {
        await activeController!.lockVault();
      });
      await tester.pumpAndSettle();
      expect(flagSecureCalls, <bool>[true, false, true]);
    },
  );

  testWidgets(
    'shows orphaned recovery mode without deleting vault.sqlite until explicitly wiped',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1200, 1600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final store = _SimulatedEncryptedStore();
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final vaultService = createTestVaultService(store, prefs);

      // Seed an orphaned vault.sqlite without vault_meta.json.
      vaultService.vaultFile.writeAsStringSync('orphaned-encrypted-vault');
      expect(vaultService.hasOrphanedVaultFile(), isTrue);

      await tester.pumpWidget(
        VaultGateApp(
          vaultService: vaultService,
          prefs: prefs,
          wipeCountdownDuration: Duration.zero,
        ),
      );
      await tester.pumpAndSettle();

      // Must enter orphaned recovery mode and preserve vault.sqlite.
      expect(find.text('Vault Metadata Missing'), findsOneWidget);
      expect(
        find.byKey(const Key('vault-orphaned-warning-card')),
        findsOneWidget,
      );
      expect(vaultService.vaultFile.existsSync(), isTrue);

      // Explicitly wipe via DELETE confirmation dialog.
      await tester.tap(find.byKey(const Key('vault-wipe-button')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('vault-wipe-confirm-field')),
        'DELETE',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-wipe-confirm-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('Create Encrypted Vault'));
      await tester.pumpAndSettle();

      expect(vaultService.vaultFile.existsSync(), isFalse);
      expect(vaultService.hasOrphanedVaultFile(), isFalse);
      expect(find.text('Create Encrypted Vault'), findsOneWidget);
    },
  );

  testWidgets(
    'monotonic auto-lock ignores shorter elapsed times and triggers only when monotonic threshold is reached',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1200, 1600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final store = _SimulatedEncryptedStore();
      var monotonicElapsed = const Duration(minutes: 10);
      SharedPreferences.setMockInitialValues(<String, Object>{
        'builtin_worldinfos_loaded': true,
      });
      final prefs = await SharedPreferences.getInstance();
      final vaultService = createTestVaultService(store, prefs);

      await tester.pumpWidget(
        VaultGateApp(
          vaultService: vaultService,
          prefs: prefs,
          monotonicElapsedProvider: () => monotonicElapsed,
          unlockedAppBuilder: (_) => const MaterialApp(
            home: Scaffold(body: Text('UNLOCKED_MONOTONIC')),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'MonotonicPass!99',
      );
      await tester.enterText(
        find.byKey(const Key('vault-confirm-field')),
        'MonotonicPass!99',
      );
      await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('UNLOCKED_MONOTONIC'));
      await tester.pumpAndSettle();

      // Background for 30s (< 1 minute default) -> stays unlocked.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      monotonicElapsed += const Duration(seconds: 30);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.text('UNLOCKED_MONOTONIC'), findsOneWidget);

      // Background and advance monotonic clock by 60s -> locks!
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      monotonicElapsed += const Duration(seconds: 60);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await waitForFinder(tester, find.text('Unlock NativeTavern Vault'));
      await tester.pumpAndSettle();
      expect(find.text('Unlock NativeTavern Vault'), findsOneWidget);
    },
  );

  testWidgets(
    'R19: auto-lock counts deep sleep via SystemClock.elapsedRealtime and wall-clock fallback',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1200, 1600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      const channel = MethodChannel(AndroidSecurityChannel.channelName);
      var fakeElapsedRealtimeMs = 100000;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        if (call.method == AndroidSecurityChannel.setFlagSecureMethod) {
          return true;
        }
        if (call.method == AndroidSecurityChannel.elapsedRealtimeMsMethod) {
          return fakeElapsedRealtimeMs;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      final store = _SimulatedEncryptedStore();
      var wallClock = DateTime.utc(2026, 12, 4, 12, 0, 0);
      SharedPreferences.setMockInitialValues(<String, Object>{
        'builtin_worldinfos_loaded': true,
      });
      final prefs = await SharedPreferences.getInstance();
      final vaultService = createTestVaultService(store, prefs);

      await tester.pumpWidget(
        VaultGateApp(
          vaultService: vaultService,
          prefs: prefs,
          // Simulate Dart Stopwatch frozen during Android deep sleep (always 0).
          monotonicElapsedProvider: () => Duration.zero,
          wallClockProvider: () => wallClock,
          unlockedAppBuilder: (_) => const MaterialApp(
            home: Scaffold(body: Text('UNLOCKED_SLEEP_TEST')),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'SleepLockPass!99',
      );
      await tester.enterText(
        find.byKey(const Key('vault-confirm-field')),
        'SleepLockPass!99',
      );
      await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('UNLOCKED_SLEEP_TEST'));
      await tester.pumpAndSettle();

      // Pause app, let channel capture start elapsedRealtimeMs, then simulate
      // 2 minutes of Android deep sleep (elapsedRealtime advances by 120s,
      // while Dart Stopwatch stays at 0 and wall clock rolls backward!).
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      fakeElapsedRealtimeMs += 120 * 1000;
      wallClock = wallClock.subtract(const Duration(minutes: 5));
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await waitForFinder(tester, find.text('Unlock NativeTavern Vault'));
      await tester.pumpAndSettle();
      expect(find.text('Unlock NativeTavern Vault'), findsOneWidget);

      // Unlock again, disable elapsedRealtime channel (non-Android fallback),
      // and verify wall-clock sleep advancement also triggers auto-lock!
      await tester.enterText(
        find.byKey(const Key('vault-passphrase-field')),
        'SleepLockPass!99',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('vault-submit-button')));
      await tester.pump();
      await waitForFinder(tester, find.text('UNLOCKED_SLEEP_TEST'));
      await tester.pumpAndSettle();

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      wallClock = wallClock.add(const Duration(minutes: 2));
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await waitForFinder(tester, find.text('Unlock NativeTavern Vault'));
      await tester.pumpAndSettle();
      expect(find.text('Unlock NativeTavern Vault'), findsOneWidget);
    },
  );
}
