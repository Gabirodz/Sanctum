import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/presentation/screens/security/vault_lock_screen.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';

Widget _wrap(Widget child) {
  return MaterialApp(
    theme: AppTheme.darkTheme,
    home: child,
  );
}

void main() {
  group('VaultLockScreen - create mode', () {
    testWidgets('validates min length, mismatch error, ack checkbox, and submits passphrase', (
      WidgetTester tester,
    ) async {
      String? submittedPassphrase;
      final submitCompleter = Completer<void>();

      await tester.pumpWidget(
        _wrap(
          VaultLockScreen(
            mode: VaultLockMode.create,
            onSubmit: (String passphrase) {
              submittedPassphrase = passphrase;
              return submitCompleter.future;
            },
          ),
        ),
      );

      expect(find.text('Create Encrypted Vault'), findsOneWidget);
      expect(find.textContaining('local database'), findsOneWidget);
      expect(
        find.textContaining('encrypts saved image media'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Live2D model assets and MCP server addresses stay unencrypted'),
        findsOneWidget,
      );
      expect(
        find.textContaining('device hardware Keystore'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('vault-legacy-warning-card')), findsNothing);
      expect(find.byKey(const Key('vault-wipe-button')), findsNothing);

      final submitFinder = find.byKey(const Key('vault-submit-button'));
      final passphraseFinder = find.byKey(const Key('vault-passphrase-field'));
      final confirmFinder = find.byKey(const Key('vault-confirm-field'));
      final ackFinder = find.byKey(const Key('vault-ack-checkbox'));
      final passToggle =
          find.byKey(const Key('vault-passphrase-visibility-toggle'));
      final confirmToggle =
          find.byKey(const Key('vault-confirm-visibility-toggle'));

      // Initially disabled.
      expect(tester.widget<FilledButton>(submitFinder).onPressed, isNull);

      // Too short (< 12 chars) -> Weak strength & still disabled.
      await tester.enterText(passphraseFinder, 'short');
      await tester.pump();
      expect(find.text('Weak'), findsOneWidget);
      expect(tester.widget<FilledButton>(submitFinder).onPressed, isNull);

      // 12 chars but weak (single character class) -> still Weak & disabled.
      await tester.enterText(passphraseFinder, 'abcdefghijkl');
      await tester.enterText(confirmFinder, 'abcdefghijkl');
      await tester.ensureVisible(ackFinder);
      await tester.tap(ackFinder);
      await tester.pump();
      expect(find.text('Weak'), findsOneWidget);
      expect(find.byKey(const Key('vault-weak-hint-text')), findsOneWidget);
      expect(tester.widget<FilledButton>(submitFinder).onPressed, isNull);

      // Uncheck ack for the remainder of the flow.
      await tester.tap(ackFinder);
      await tester.pump();

      // Strong passphrase, but non-matching confirmation shows inline mismatch error.
      await tester.enterText(passphraseFinder, 'MyStr0ng!VaultPass');
      await tester.enterText(confirmFinder, 'DifferentPass123!');
      await tester.pump();
      expect(find.text('Strong'), findsOneWidget);
      expect(find.text('Passphrases do not match.'), findsOneWidget);
      expect(tester.widget<FilledButton>(submitFinder).onPressed, isNull);

      // Matching confirmation, but checkbox not yet checked -> still disabled.
      await tester.enterText(confirmFinder, 'MyStr0ng!VaultPass');
      await tester.pump();
      expect(find.text('Passphrases do not match.'), findsNothing);
      expect(tester.widget<FilledButton>(submitFinder).onPressed, isNull);

      // Tick no-recovery acknowledgment checkbox -> submit becomes enabled.
      await tester.ensureVisible(ackFinder);
      await tester.tap(ackFinder);
      await tester.pump();
      expect(tester.widget<Checkbox>(ackFinder).value, isTrue);
      expect(tester.widget<FilledButton>(submitFinder).onPressed, isNotNull);

      await tester.ensureVisible(passToggle);
      await tester.tap(passToggle);
      await tester.ensureVisible(confirmToggle);
      await tester.tap(confirmToggle);
      await tester.pump();
      expect(tester.widget<TextField>(passphraseFinder).obscureText, isFalse);
      expect(tester.widget<TextField>(confirmFinder).obscureText, isFalse);

      // Tap submit -> shows loading spinner while KDF / setup future runs.
      await tester.ensureVisible(submitFinder);
      await tester.tap(submitFinder);
      await tester.pump();
      expect(submittedPassphrase, 'MyStr0ng!VaultPass');
      expect(find.byType(CircularProgressIndicator), findsOneWidget);
      expect(tester.widget<FilledButton>(submitFinder).onPressed, isNull);
      expect(tester.widget<TextField>(passphraseFinder).obscureText, isTrue);
      expect(tester.widget<TextField>(confirmFinder).obscureText, isTrue);
      expect(tester.widget<IconButton>(passToggle).onPressed, isNull);
      expect(tester.widget<IconButton>(confirmToggle).onPressed, isNull);

      // Finish future -> spinner disappears.
      submitCompleter.complete();
      await tester.pumpAndSettle();
      expect(find.byType(CircularProgressIndicator), findsNothing);
    });

    testWidgets('shows legacy unencrypted DB warning when hasLegacyUnencryptedDb is true', (
      WidgetTester tester,
    ) async {
      await tester.pumpWidget(
        _wrap(
          VaultLockScreen(
            mode: VaultLockMode.create,
            hasLegacyUnencryptedDb: true,
            onSubmit: (_) async {},
          ),
        ),
      );

      expect(find.byKey(const Key('vault-legacy-warning-card')), findsOneWidget);
      expect(find.textContaining('database.sqlite'), findsOneWidget);
      expect(find.textContaining('Will Be Migrated'), findsOneWidget);
    });

    testWidgets('toggles passphrase visibility with eye icon buttons', (
      WidgetTester tester,
    ) async {
      await tester.pumpWidget(
        _wrap(
          VaultLockScreen(
            mode: VaultLockMode.create,
            onSubmit: (_) async {},
          ),
        ),
      );

      final passphraseField = find.byKey(const Key('vault-passphrase-field'));
      final confirmField = find.byKey(const Key('vault-confirm-field'));

      expect(tester.widget<TextField>(passphraseField).obscureText, isTrue);
      expect(tester.widget<TextField>(confirmField).obscureText, isTrue);

      final passToggle =
          find.byKey(const Key('vault-passphrase-visibility-toggle'));
      await tester.ensureVisible(passToggle);
      await tester.tap(passToggle);
      await tester.pump();
      expect(tester.widget<TextField>(passphraseField).obscureText, isFalse);

      final confirmToggle =
          find.byKey(const Key('vault-confirm-visibility-toggle'));
      await tester.ensureVisible(confirmToggle);
      await tester.tap(confirmToggle);
      await tester.pump();
      expect(tester.widget<TextField>(confirmField).obscureText, isFalse);
    });
  });

  group('VaultLockScreen - unlock mode', () {
    testWidgets('displays inline error on wrong passphrase, clears when typing, and submits valid passphrase', (
      WidgetTester tester,
    ) async {
      var attempt = 0;
      String? acceptedPassphrase;
      final wrongAttempt = Completer<void>();

      await tester.pumpWidget(
        _wrap(
          VaultLockScreen(
            mode: VaultLockMode.unlock,
            onSubmit: (String passphrase) async {
              attempt++;
              if (passphrase != 'correct-passphrase') {
                return wrongAttempt.future;
              }
              acceptedPassphrase = passphrase;
            },
          ),
        ),
      );

      expect(find.text('Unlock Sanctum Vault'), findsOneWidget);
      expect(find.byKey(const Key('vault-confirm-field')), findsNothing);
      expect(find.byKey(const Key('vault-ack-checkbox')), findsNothing);

      final passphraseFinder = find.byKey(const Key('vault-passphrase-field'));
      final submitFinder = find.byKey(const Key('vault-submit-button'));
      final passToggle =
          find.byKey(const Key('vault-passphrase-visibility-toggle'));

      // Unlock masks a revealed passphrase while the attempt is pending.
      await tester.enterText(passphraseFinder, 'wrong-guess');
      await tester.pump();
      await tester.tap(passToggle);
      await tester.pump();
      expect(tester.widget<TextField>(passphraseFinder).obscureText, isFalse);
      await tester.tap(submitFinder);
      await tester.pump();
      expect(find.byType(CircularProgressIndicator), findsOneWidget);
      expect(tester.widget<TextField>(passphraseFinder).obscureText, isTrue);
      expect(tester.widget<IconButton>(passToggle).onPressed, isNull);

      // A failed unlock leaves the passphrase masked and displays the error.
      wrongAttempt.completeError(Exception('Wrong passphrase.'));
      await tester.pumpAndSettle();

      expect(attempt, 1);
      expect(tester.widget<TextField>(passphraseFinder).obscureText, isTrue);
      expect(tester.widget<IconButton>(passToggle).onPressed, isNotNull);
      expect(find.byKey(const Key('vault-error-text')), findsOneWidget);
      expect(find.text('Wrong passphrase.'), findsOneWidget);

      // Typing clears the inline error immediately.
      await tester.enterText(passphraseFinder, 'correct-passphrase');
      await tester.pump();
      expect(find.byKey(const Key('vault-error-text')), findsNothing);

      // Submitting via keyboard Done succeeds.
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();

      expect(attempt, 2);
      expect(acceptedPassphrase, 'correct-passphrase');
      expect(find.byKey(const Key('vault-error-text')), findsNothing);
    });

    testWidgets(
      'wipe confirmation requires both countdown completion and typing exact DELETE',
      (WidgetTester tester) async {
        var wipeCalls = 0;

        await tester.pumpWidget(
          _wrap(
            VaultLockScreen(
              mode: VaultLockMode.unlock,
              wipeCountdownDuration: const Duration(seconds: 2),
              onSubmit: (_) async {},
              onWipeVault: () async {
                wipeCalls++;
              },
            ),
          ),
        );

        final wipeButton = find.byKey(const Key('vault-wipe-button'));
        expect(wipeButton, findsOneWidget);

        await tester.tap(wipeButton);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 300));

        final confirmField = find.byKey(const Key('vault-wipe-confirm-field'));
        final confirmButton =
            find.byKey(const Key('vault-wipe-confirm-button'));

        expect(confirmField, findsOneWidget);
        expect(find.byKey(const Key('vault-wipe-countdown-text')), findsOneWidget);
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNull);

        // Even with exact "DELETE", wipe button MUST stay disabled until countdown finishes.
        await tester.enterText(confirmField, 'DELETE');
        await tester.pump();
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNull);

        // Advance past countdown -> now enabled!
        await tester.pump(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
        expect(find.byKey(const Key('vault-wipe-countdown-text')), findsNothing);
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNotNull);

        // Lowercase or partial text must still disable button after countdown.
        await tester.enterText(confirmField, 'delete');
        await tester.pump();
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNull);

        await tester.enterText(confirmField, 'DEL');
        await tester.pump();
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNull);

        await tester.enterText(confirmField, 'DELETE');
        await tester.pump();
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNotNull);

        await tester.tap(confirmButton);
        await tester.pumpAndSettle();

        expect(wipeCalls, 1);
        expect(find.byType(AlertDialog), findsNothing);
      },
    );

    testWidgets(
      'displays live backoff countdown and disables Submit until cooldown expires',
      (WidgetTester tester) async {
        var remaining = Duration.zero;

        await tester.pumpWidget(
          _wrap(
            VaultLockScreen(
              mode: VaultLockMode.unlock,
              getRemainingBackoff: () => remaining,
              onSubmit: (_) async {
                remaining = const Duration(seconds: 2);
                throw VaultLockedOutException(
                  remaining: remaining,
                  failedAttempts: 3,
                );
              },
            ),
          ),
        );

        final passphraseFinder = find.byKey(const Key('vault-passphrase-field'));
        final submitFinder = find.byKey(const Key('vault-submit-button'));

        await tester.enterText(passphraseFinder, 'wrong-attempt');
        await tester.pump();
        await tester.tap(submitFinder);
        await tester.pump();

        expect(find.byKey(const Key('vault-backoff-banner')), findsOneWidget);
        expect(find.text('Locked (2s)'), findsOneWidget);
        expect(tester.widget<FilledButton>(submitFinder).onPressed, isNull);

        // Expire the backoff source and advance timer tick.
        remaining = Duration.zero;
        await tester.pump(const Duration(milliseconds: 300));

        expect(find.byKey(const Key('vault-backoff-banner')), findsNothing);
        expect(find.text('Unlock Vault'), findsOneWidget);
        expect(tester.widget<FilledButton>(submitFinder).onPressed, isNotNull);
      },
    );
  });

  group('VaultLockScreen - orphaned recovery mode', () {
    testWidgets(
      'blocks auto-deletion and offers only confirmed Wipe & Reset',
      (WidgetTester tester) async {
        var wipeCalls = 0;

        await tester.pumpWidget(
          _wrap(
            VaultLockScreen(
              mode: VaultLockMode.orphanedRecovery,
              wipeCountdownDuration: Duration.zero,
              onWipeVault: () async {
                wipeCalls++;
              },
            ),
          ),
        );

        expect(find.text('Vault Metadata Missing'), findsOneWidget);
        expect(
          find.byKey(const Key('vault-orphaned-warning-card')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('vault-passphrase-field')), findsNothing);
        expect(find.byKey(const Key('vault-submit-button')), findsNothing);

        final wipeButton = find.byKey(const Key('vault-wipe-button'));
        expect(wipeButton, findsOneWidget);

        await tester.ensureVisible(wipeButton);
        await tester.tap(wipeButton);
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('vault-wipe-confirm-field')),
          'DELETE',
        );
        await tester.pump();
        await tester.tap(find.byKey(const Key('vault-wipe-confirm-button')));
        await tester.pumpAndSettle();

        expect(wipeCalls, 1);
      },
    );
  });
}
