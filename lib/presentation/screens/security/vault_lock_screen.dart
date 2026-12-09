import 'dart:async';

import 'package:flutter/material.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_service.dart';

/// Operating mode for [VaultLockScreen].
enum VaultLockMode {
  /// First-run or post-reset setup to choose a new vault passphrase.
  create,

  /// Returning-user prompt to decrypt an existing local vault.
  unlock,

  /// Recovery gate shown when `vault.sqlite` exists without `vault_meta.json`.
  /// Refuses automatic deletion and only allows an explicit confirmed wipe.
  orphanedRecovery,
}

/// Full-screen Material 3 lock gate for creating, unlocking, or recovering the
/// local SQLCipher-encrypted database vault.
class VaultLockScreen extends StatefulWidget {
  final VaultLockMode mode;

  /// When `true` in [VaultLockMode.create], warns the user that an existing
  /// legacy unencrypted `database.sqlite` file will be migrated into the vault.
  final bool hasLegacyUnencryptedDb;

  /// When `true` in [VaultLockMode.orphanedRecovery], informs the user that
  /// their original legacy plaintext `database.sqlite` is still intact and
  /// offers a non-destructive "Retry Vault Setup" action (S9).
  final bool canRetryLegacyMigration;

  /// Called in [VaultLockMode.orphanedRecovery] when the user taps
  /// "Retry Vault Setup" to migrate their intact legacy `database.sqlite`
  /// without wiping (S9).
  final VoidCallback? onRetryLegacyMigration;

  /// Optional callback in [VaultLockMode.create] to return to orphaned recovery
  /// options when entered via [onRetryLegacyMigration].
  final VoidCallback? onBackToOrphanedRecovery;

  /// Called when the user submits a valid passphrase to create or unlock the
  /// vault. Throwing any exception displays a clean inline error message.
  ///
  /// Unused in [VaultLockMode.orphanedRecovery].
  final Future<void> Function(String passphrase)? onSubmit;

  /// Optional escape hatch in [VaultLockMode.unlock] and
  /// [VaultLockMode.orphanedRecovery], invoked only after the deliberate wipe
  /// countdown completes and the user types `DELETE`.
  final Future<void> Function()? onWipeVault;

  /// Optional callback queried to display a live exponential-backoff countdown
  /// and disable Unlock attempts while rate-limited.
  final Duration Function()? getRemainingBackoff;

  /// Deliberate wait period enforced before the destructive Wipe Vault button
  /// can be confirmed. Defaults to 10 seconds; injectable for widget tests.
  final Duration wipeCountdownDuration;

  const VaultLockScreen({
    super.key,
    required this.mode,
    this.hasLegacyUnencryptedDb = false,
    this.canRetryLegacyMigration = false,
    this.onRetryLegacyMigration,
    this.onBackToOrphanedRecovery,
    this.onSubmit,
    this.onWipeVault,
    this.getRemainingBackoff,
    this.wipeCountdownDuration = const Duration(seconds: 10),
  });

  @override
  State<VaultLockScreen> createState() => _VaultLockScreenState();
}

class _VaultLockScreenState extends State<VaultLockScreen> {
  final TextEditingController _passphraseController = TextEditingController();
  final TextEditingController _confirmController = TextEditingController();
  final FocusNode _confirmFocusNode = FocusNode();

  bool _obscurePassphrase = true;
  bool _obscureConfirm = true;
  bool _acknowledgedNoRecovery = false;
  bool _isSubmitting = false;
  bool _isWiping = false;
  String? _errorMessage;

  Duration _remainingBackoff = Duration.zero;
  Timer? _backoffTimer;

  bool get _isCreateMode => widget.mode == VaultLockMode.create;
  bool get _isOrphanedMode => widget.mode == VaultLockMode.orphanedRecovery;
  bool get _isBusy => _isSubmitting || _isWiping;
  bool get _isBackoffActive => _remainingBackoff > Duration.zero;

  String get _passphrase => _passphraseController.text;
  String get _confirmPassphrase => _confirmController.text;

  bool get _hasMinLength =>
      _passphrase.length >= VaultKeyDerivation.minPassphraseLength;

  bool get _hasConfirmMismatch =>
      _isCreateMode &&
      _confirmPassphrase.isNotEmpty &&
      _confirmPassphrase != _passphrase;

  bool get _canSubmit {
    if (_isBusy || _isOrphanedMode || _isBackoffActive) return false;
    if (widget.onSubmit == null) return false;
    if (_isCreateMode) {
      return VaultKeyDerivation.isValidPassphrase(_passphrase) &&
          _confirmPassphrase == _passphrase &&
          _acknowledgedNoRecovery;
    }
    return _passphrase.isNotEmpty;
  }

  int get _remainingBackoffSeconds =>
      (_remainingBackoff.inMilliseconds / 1000).ceil().clamp(1, 3600);

  @override
  void initState() {
    super.initState();
    _syncBackoffFromSource();
  }

  @override
  void didUpdateWidget(covariant VaultLockScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.mode != widget.mode) {
      _passphraseController.clear();
      _confirmController.clear();
      _acknowledgedNoRecovery = false;
      _obscurePassphrase = true;
      _obscureConfirm = true;
      _errorMessage = null;
      _cancelBackoffTimer();
      _remainingBackoff = Duration.zero;
      _syncBackoffFromSource();
    } else if (oldWidget.getRemainingBackoff != widget.getRemainingBackoff) {
      _syncBackoffFromSource();
    }
  }

  @override
  void dispose() {
    _cancelBackoffTimer();
    _passphraseController.clear();
    _confirmController.clear();
    _passphraseController.dispose();
    _confirmController.dispose();
    _confirmFocusNode.dispose();
    super.dispose();
  }

  void _cancelBackoffTimer() {
    _backoffTimer?.cancel();
    _backoffTimer = null;
  }

  void _syncBackoffFromSource({Duration? floorRemaining}) {
    if (widget.mode != VaultLockMode.unlock) {
      _cancelBackoffTimer();
      _remainingBackoff = Duration.zero;
      return;
    }

    final queried = widget.getRemainingBackoff?.call() ?? Duration.zero;
    var next = queried;
    if (floorRemaining != null && floorRemaining > next) {
      next = floorRemaining;
    }
    if (next <= Duration.zero) {
      _cancelBackoffTimer();
      _remainingBackoff = Duration.zero;
      return;
    }

    _remainingBackoff = next;
    _scheduleBackoffTick();
  }

  void _scheduleBackoffTick() {
    _cancelBackoffTimer();
    if (_remainingBackoff <= Duration.zero) {
      return;
    }
    const maxTick = Duration(milliseconds: 250);
    final step = _remainingBackoff < maxTick ? _remainingBackoff : maxTick;
    _backoffTimer = Timer(step, () {
      if (!mounted) return;
      final Duration updated;
      if (widget.getRemainingBackoff != null) {
        updated = widget.getRemainingBackoff!();
      } else {
        final decremented = _remainingBackoff - step;
        updated = decremented.isNegative ? Duration.zero : decremented;
      }

      setState(() {
        _remainingBackoff = updated;
      });
      if (updated > Duration.zero) {
        _scheduleBackoffTick();
      } else {
        _cancelBackoffTimer();
      }
    });
  }

  void _onInputChanged(String _) {
    setState(() {
      if (_errorMessage != null) {
        _errorMessage = null;
      }
    });
  }

  String _formatError(Object error) {
    final raw = error.toString().trim();
    const prefixes = <String>['Exception: ', 'FormatException: ', 'StateError: '];
    var cleaned = raw;
    for (final prefix in prefixes) {
      if (cleaned.startsWith(prefix)) {
        cleaned = cleaned.substring(prefix.length).trim();
        break;
      }
    }
    if (cleaned.isNotEmpty) {
      return cleaned;
    }
    return _isCreateMode
        ? 'Failed to create vault. Please try again.'
        : 'Incorrect passphrase. Please try again.';
  }

  Future<void> _handleSubmit() async {
    if (!_canSubmit) return;

    final passphrase = _passphrase;
    setState(() {
      _isSubmitting = true;
      _obscurePassphrase = true;
      _obscureConfirm = true;
      _errorMessage = null;
    });

    try {
      await widget.onSubmit!(passphrase);
    } on VaultLockedOutException catch (error) {
      if (!mounted) return;
      setState(() {
        _errorMessage = error.message;
        _syncBackoffFromSource(floorRemaining: error.remaining);
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _errorMessage = _formatError(error);
        _syncBackoffFromSource();
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  Future<void> _showWipeConfirmationDialog() async {
    if (widget.onWipeVault == null || _isBusy) return;

    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: true,
      builder: (BuildContext dialogContext) {
        return _WipeVaultConfirmationDialog(
          countdownDuration: widget.wipeCountdownDuration,
        );
      },
    );

    if (confirmed != true || !mounted) return;

    setState(() {
      _isWiping = true;
      _errorMessage = null;
    });

    try {
      await widget.onWipeVault!();
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _errorMessage = _formatError(error);
      });
    } finally {
      if (mounted) {
        setState(() {
          _isWiping = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final strength = VaultKeyDerivation.evaluateStrength(_passphrase);

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 32),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 440),
              child: Card(
                elevation: 4,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(20),
                  side: BorderSide(
                    color: colorScheme.outlineVariant.withValues(alpha: 0.4),
                  ),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      _buildHeader(theme, colorScheme),
                      if (_isOrphanedMode) ...<Widget>[
                        const SizedBox(height: 20),
                        _buildOrphanedWarningCard(theme, colorScheme),
                        if (_errorMessage != null) ...<Widget>[
                          const SizedBox(height: 16),
                          _buildErrorBanner(theme, colorScheme, _errorMessage!),
                        ],
                        if (widget.canRetryLegacyMigration &&
                            widget.onRetryLegacyMigration != null) ...<Widget>[
                          const SizedBox(height: 24),
                          SizedBox(
                            height: 50,
                            child: FilledButton(
                              key: const Key('vault-retry-setup-button'),
                              onPressed: _isBusy
                                  ? null
                                  : widget.onRetryLegacyMigration,
                              child: const Text('Retry Vault Setup'),
                            ),
                          ),
                        ],
                        if (widget.onWipeVault != null) ...<Widget>[
                          SizedBox(
                            height: widget.canRetryLegacyMigration &&
                                    widget.onRetryLegacyMigration != null
                                ? 12
                                : 24,
                          ),
                          SizedBox(
                            height: 50,
                            child: widget.canRetryLegacyMigration &&
                                    widget.onRetryLegacyMigration != null
                                ? OutlinedButton(
                                    key: const Key('vault-wipe-button'),
                                    onPressed: _isBusy
                                        ? null
                                        : _showWipeConfirmationDialog,
                                    style: OutlinedButton.styleFrom(
                                      foregroundColor: colorScheme.error,
                                      side: BorderSide(
                                        color: colorScheme.error
                                            .withValues(alpha: 0.6),
                                      ),
                                    ),
                                    child: _isWiping
                                        ? const Text('Wiping Vault...')
                                        : const Text('Wipe & Reset Vault'),
                                  )
                                : FilledButton(
                                    key: const Key('vault-wipe-button'),
                                    onPressed: _isBusy
                                        ? null
                                        : _showWipeConfirmationDialog,
                                    style: FilledButton.styleFrom(
                                      backgroundColor: colorScheme.error,
                                      foregroundColor: colorScheme.onError,
                                    ),
                                    child: _isWiping
                                        ? const Text('Wiping Vault...')
                                        : const Text('Wipe & Reset Vault'),
                                  ),
                          ),
                        ],
                      ] else ...<Widget>[
                        if (_isCreateMode &&
                            widget.hasLegacyUnencryptedDb) ...<Widget>[
                          const SizedBox(height: 20),
                          _buildLegacyWarningCard(theme, colorScheme),
                        ],
                        const SizedBox(height: 24),
                        _buildPassphraseField(),
                        if (_isCreateMode) ...<Widget>[
                          const SizedBox(height: 12),
                          _buildStrengthSection(theme, colorScheme, strength),
                          const SizedBox(height: 16),
                          _buildConfirmPassphraseField(),
                          const SizedBox(height: 16),
                          _buildNoRecoveryAck(theme, colorScheme),
                        ],
                        if (_isBackoffActive) ...<Widget>[
                          const SizedBox(height: 16),
                          _buildBackoffBanner(theme, colorScheme),
                        ],
                        if (_errorMessage != null) ...<Widget>[
                          const SizedBox(height: 16),
                          _buildErrorBanner(theme, colorScheme, _errorMessage!),
                        ],
                        const SizedBox(height: 24),
                        _buildSubmitButton(colorScheme),
                        if (_isCreateMode &&
                            widget.onBackToOrphanedRecovery != null) ...<Widget>[
                          const SizedBox(height: 12),
                          TextButton(
                            key: const Key('vault-cancel-retry-button'),
                            onPressed: _isBusy
                                ? null
                                : widget.onBackToOrphanedRecovery,
                            child: const Text('Back to Recovery Options'),
                          ),
                        ],
                        if (!_isCreateMode &&
                            widget.onWipeVault != null) ...<Widget>[
                          const SizedBox(height: 12),
                          TextButton(
                            key: const Key('vault-wipe-button'),
                            onPressed:
                                _isBusy ? null : _showWipeConfirmationDialog,
                            style: TextButton.styleFrom(
                              foregroundColor: colorScheme.error,
                            ),
                            child: const Text(
                              'Forgot Passphrase? Wipe & Reset Vault',
                            ),
                          ),
                        ],
                      ],
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildHeader(ThemeData theme, ColorScheme colorScheme) {
    final String title;
    final String subtitle;
    final IconData icon;
    final Color accentColor;

    switch (widget.mode) {
      case VaultLockMode.create:
        title = 'Create Encrypted Vault';
        subtitle =
            'SQLCipher encrypts your local database (chats, messages, '
            'character cards, personas, world info, memory records, presets, '
            'and all API keys), and Sanctum also encrypts saved image media '
            '(avatars, chat images, attachments, backgrounds, sprites, moments) '
            'and rotated audit logs with a vault-wrapped key. Live2D model '
            'assets and MCP server addresses stay unencrypted in the app '
            'sandbox. On Android, the vault is also bound to the device '
            'hardware Keystore.';
        icon = Icons.lock_outline_rounded;
        accentColor = colorScheme.primary;
        break;
      case VaultLockMode.unlock:
        title = 'Unlock Sanctum Vault';
        subtitle =
            'Enter your passphrase to unlock your encrypted local database.';
        icon = Icons.lock_rounded;
        accentColor = colorScheme.primary;
        break;
      case VaultLockMode.orphanedRecovery:
        title = 'Vault Metadata Missing';
        subtitle = widget.canRetryLegacyMigration
            ? 'An incomplete vault database (vault.sqlite) exists without its '
                'metadata file (vault_meta.json), while your original '
                'database.sqlite is still intact.'
            : 'An encrypted vault database (vault.sqlite) exists without its '
                'metadata file (vault_meta.json).';
        icon = Icons.warning_amber_rounded;
        accentColor = widget.canRetryLegacyMigration
            ? const Color(0xFFF59E0B)
            : colorScheme.error;
        break;
    }

    return Column(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Container(
          width: 64,
          height: 64,
          decoration: BoxDecoration(
            color: accentColor.withValues(alpha: 0.16),
            shape: BoxShape.circle,
            border: Border.all(
              color: accentColor.withValues(alpha: 0.4),
            ),
          ),
          child: Icon(
            icon,
            size: 32,
            color: accentColor,
          ),
        ),
        const SizedBox(height: 16),
        Text(
          title,
          style: theme.textTheme.headlineSmall?.copyWith(
            fontWeight: FontWeight.bold,
          ),
          textAlign: TextAlign.center,
        ),
        const SizedBox(height: 8),
        Text(
          subtitle,
          style: theme.textTheme.bodyMedium?.copyWith(
            color: colorScheme.onSurfaceVariant,
          ),
          textAlign: TextAlign.center,
        ),
      ],
    );
  }

  Widget _buildOrphanedWarningCard(ThemeData theme, ColorScheme colorScheme) {
    final canRetry = widget.canRetryLegacyMigration;
    final cardBorderColor = canRetry
        ? const Color(0xFFF59E0B).withValues(alpha: 0.6)
        : colorScheme.error.withValues(alpha: 0.5);
    final cardBgColor = canRetry
        ? const Color(0xFFF59E0B).withValues(alpha: 0.12)
        : colorScheme.errorContainer.withValues(alpha: 0.35);
    final accentColor = canRetry ? const Color(0xFFF59E0B) : colorScheme.error;

    return Container(
      key: const Key('vault-orphaned-warning-card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: cardBgColor,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: cardBorderColor,
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(
            canRetry ? Icons.restore_rounded : Icons.shield_outlined,
            color: accentColor,
            size: 22,
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  canRetry
                      ? 'Original Database Still Intact'
                      : 'Automatic Deletion Blocked',
                  style: theme.textTheme.titleSmall?.copyWith(
                    color: accentColor,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  canRetry
                      ? 'Your original unencrypted database (database.sqlite) '
                          'is still intact. You do not need to wipe your data: '
                          'tap "Retry Vault Setup" below to choose a passphrase '
                          'and migrate your existing chats, characters, and '
                          'settings into a new encrypted vault, or explicitly '
                          'wipe and reset below to start fresh.'
                      : 'Sanctum will not automatically delete your existing '
                          'vault.sqlite file. Without vault_meta.json, the '
                          'encrypted database cannot be opened. Restore a backup '
                          'containing both files, or explicitly wipe and reset '
                          'below to create a fresh vault.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: colorScheme.onSurface,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBackoffBanner(ThemeData theme, ColorScheme colorScheme) {
    return Container(
      key: const Key('vault-backoff-banner'),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: colorScheme.secondaryContainer.withValues(alpha: 0.45),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: colorScheme.secondary.withValues(alpha: 0.5),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: <Widget>[
          Icon(
            Icons.timer_outlined,
            size: 18,
            color: colorScheme.secondary,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'Too many failed attempts. Please wait ${_remainingBackoffSeconds}s before trying again.',
              key: const Key('vault-backoff-text'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: colorScheme.onSecondaryContainer,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLegacyWarningCard(ThemeData theme, ColorScheme colorScheme) {
    return Container(
      key: const Key('vault-legacy-warning-card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: colorScheme.errorContainer.withValues(alpha: 0.35),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: colorScheme.error.withValues(alpha: 0.5),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(
            Icons.warning_amber_rounded,
            color: colorScheme.error,
            size: 22,
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'Existing Unencrypted Database Will Be Migrated',
                  style: theme.textTheme.titleSmall?.copyWith(
                    color: colorScheme.primary,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  'An unencrypted database.sqlite file was detected. Creating '
                  'your vault will encrypt and migrate your existing chats, '
                  'characters, and settings into the SQLCipher vault, verify '
                  'all table row counts, and then securely delete the legacy '
                  'unencrypted file. If migration fails, your existing '
                  'database is kept intact.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: colorScheme.onSurface,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildPassphraseField() {
    return TextField(
      key: const Key('vault-passphrase-field'),
      controller: _passphraseController,
      enabled: !_isBusy,
      obscureText: _obscurePassphrase,
      enableSuggestions: false,
      autocorrect: false,
      autofillHints: const <String>[],
      textInputAction:
          _isCreateMode ? TextInputAction.next : TextInputAction.done,
      onChanged: _onInputChanged,
      onSubmitted: (_) {
        if (_isCreateMode) {
          _confirmFocusNode.requestFocus();
        } else {
          _handleSubmit();
        }
      },
      decoration: InputDecoration(
        labelText: 'Passphrase',
        hintText: _isCreateMode
            ? 'Enter at least ${VaultKeyDerivation.minPassphraseLength} characters'
            : 'Enter your vault passphrase',
        prefixIcon: const Icon(Icons.key_rounded),
        suffixIcon: IconButton(
          key: const Key('vault-passphrase-visibility-toggle'),
          tooltip: _obscurePassphrase ? 'Show passphrase' : 'Hide passphrase',
          onPressed: _isBusy
              ? null
              : () {
                  setState(() {
                    _obscurePassphrase = !_obscurePassphrase;
                  });
                },
          icon: Icon(
            _obscurePassphrase
                ? Icons.visibility_outlined
                : Icons.visibility_off_outlined,
          ),
        ),
      ),
    );
  }

  Widget _buildStrengthSection(
    ThemeData theme,
    ColorScheme colorScheme,
    PassphraseStrength strength,
  ) {
    final hasInput = _passphrase.isNotEmpty;
    final (int activeSegments, Color activeColor, String label) =
        switch (strength) {
      PassphraseStrength.weak => (1, colorScheme.error, 'Weak'),
      PassphraseStrength.fair => (2, const Color(0xFFF59E0B), 'Fair'),
      PassphraseStrength.strong => (3, const Color(0xFF10B981), 'Strong'),
    };

    return Column(
      key: const Key('vault-strength-indicator'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Row(
          children: List<Widget>.generate(3, (int index) {
            final isFilled = hasInput && index < activeSegments;
            return Expanded(
              child: Container(
                height: 6,
                margin: EdgeInsets.only(right: index < 2 ? 6 : 0),
                decoration: BoxDecoration(
                  color: isFilled
                      ? activeColor
                      : colorScheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(999),
                ),
              ),
            );
          }),
        ),
        const SizedBox(height: 8),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: <Widget>[
            Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Icon(
                  _hasMinLength
                      ? Icons.check_circle_outline_rounded
                      : Icons.info_outline_rounded,
                  size: 16,
                  color: _hasMinLength
                      ? const Color(0xFF10B981)
                      : colorScheme.onSurfaceVariant,
                ),
                const SizedBox(width: 6),
                Text(
                  'At least ${VaultKeyDerivation.minPassphraseLength} characters',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: _hasMinLength
                        ? const Color(0xFF10B981)
                        : colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
            if (hasInput)
              Text(
                label,
                style: theme.textTheme.labelMedium?.copyWith(
                  color: activeColor,
                  fontWeight: FontWeight.w600,
                ),
              ),
          ],
        ),
        if (hasInput && _hasMinLength && strength == PassphraseStrength.weak) ...<Widget>[
          const SizedBox(height: 4),
          Text(
            'Use a mix of character types or a longer passphrase.',
            key: const Key('vault-weak-hint-text'),
            style: theme.textTheme.bodySmall?.copyWith(
              color: colorScheme.error,
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildConfirmPassphraseField() {
    return TextField(
      key: const Key('vault-confirm-field'),
      controller: _confirmController,
      focusNode: _confirmFocusNode,
      enabled: !_isBusy,
      obscureText: _obscureConfirm,
      enableSuggestions: false,
      autocorrect: false,
      autofillHints: const <String>[],
      textInputAction: TextInputAction.done,
      onChanged: _onInputChanged,
      onSubmitted: (_) => _handleSubmit(),
      decoration: InputDecoration(
        labelText: 'Confirm Passphrase',
        hintText: 'Re-enter your passphrase',
        errorText: _hasConfirmMismatch ? 'Passphrases do not match.' : null,
        prefixIcon: const Icon(Icons.verified_user_outlined),
        suffixIcon: IconButton(
          key: const Key('vault-confirm-visibility-toggle'),
          tooltip: _obscureConfirm
              ? 'Show confirm passphrase'
              : 'Hide confirm passphrase',
          onPressed: _isBusy
              ? null
              : () {
                  setState(() {
                    _obscureConfirm = !_obscureConfirm;
                  });
                },
          icon: Icon(
            _obscureConfirm
                ? Icons.visibility_outlined
                : Icons.visibility_off_outlined,
          ),
        ),
      ),
    );
  }

  Widget _buildNoRecoveryAck(ThemeData theme, ColorScheme colorScheme) {
    return InkWell(
      borderRadius: BorderRadius.circular(12),
      onTap: _isBusy
          ? null
          : () {
              setState(() {
                _acknowledgedNoRecovery = !_acknowledgedNoRecovery;
              });
            },
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Checkbox(
              key: const Key('vault-ack-checkbox'),
              value: _acknowledgedNoRecovery,
              onChanged: _isBusy
                  ? null
                  : (bool? value) {
                      setState(() {
                        _acknowledgedNoRecovery = value ?? false;
                      });
                    },
            ),
            const SizedBox(width: 4),
            Expanded(
              child: Padding(
                padding: const EdgeInsets.only(top: 10),
                child: Text(
                  'I understand there is no recovery. If I forget this '
                  'passphrase, or lose this device\'s Android Keystore '
                  '(e.g. reinstall or factory reset without an encrypted '
                  'backup), my local vault cannot be decrypted.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: colorScheme.onSurface,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildErrorBanner(
    ThemeData theme,
    ColorScheme colorScheme,
    String message,
  ) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: colorScheme.errorContainer.withValues(alpha: 0.4),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: colorScheme.error.withValues(alpha: 0.5),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(
            Icons.error_outline_rounded,
            size: 18,
            color: colorScheme.error,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              message,
              key: const Key('vault-error-text'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: colorScheme.error,
                fontWeight: FontWeight.w500,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSubmitButton(ColorScheme colorScheme) {
    final idleLabel = _isCreateMode
        ? 'Create Vault'
        : (_isBackoffActive
            ? 'Locked (${_remainingBackoffSeconds}s)'
            : 'Unlock Vault');
    final busyLabel = _isWiping
        ? 'Wiping Vault...'
        : (_isCreateMode ? 'Creating Vault...' : 'Unlocking Vault...');

    return SizedBox(
      height: 50,
      child: FilledButton(
        key: const Key('vault-submit-button'),
        onPressed: _canSubmit ? _handleSubmit : null,
        child: _isBusy
            ? Row(
                mainAxisAlignment: MainAxisAlignment.center,
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                      strokeWidth: 2.2,
                      color: colorScheme.onSurface.withValues(alpha: 0.7),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Text(busyLabel),
                ],
              )
            : Text(idleLabel),
      ),
    );
  }
}

class _WipeVaultConfirmationDialog extends StatefulWidget {
  final Duration countdownDuration;

  const _WipeVaultConfirmationDialog({
    required this.countdownDuration,
  });

  @override
  State<_WipeVaultConfirmationDialog> createState() =>
      _WipeVaultConfirmationDialogState();
}

class _WipeVaultConfirmationDialogState
    extends State<_WipeVaultConfirmationDialog> {
  static const String _requiredPhrase = 'DELETE';
  final TextEditingController _controller = TextEditingController();

  late Duration _remaining;
  Timer? _countdownTimer;

  bool get _countdownDone => _remaining <= Duration.zero;
  bool get _isConfirmed => _countdownDone && _controller.text == _requiredPhrase;

  int get _remainingSeconds =>
      (_remaining.inMilliseconds / 1000).ceil().clamp(1, 3600);

  @override
  void initState() {
    super.initState();
    _remaining = widget.countdownDuration.isNegative
        ? Duration.zero
        : widget.countdownDuration;
    _scheduleNextTick();
  }

  void _scheduleNextTick() {
    _countdownTimer?.cancel();
    _countdownTimer = null;
    if (_remaining <= Duration.zero) {
      return;
    }
    const maxStep = Duration(seconds: 1);
    final step = _remaining < maxStep ? _remaining : maxStep;
    _countdownTimer = Timer(step, () {
      if (!mounted) return;
      setState(() {
        final next = _remaining - step;
        _remaining = next.isNegative ? Duration.zero : next;
      });
      _scheduleNextTick();
    });
  }

  @override
  void dispose() {
    _countdownTimer?.cancel();
    _countdownTimer = null;
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;

    return AlertDialog(
      icon: Icon(
        Icons.delete_forever_rounded,
        color: colorScheme.error,
        size: 32,
      ),
      title: const Text('Wipe & Reset Vault?'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            'This will permanently delete the encrypted local database, chats, '
            'characters, personas, worlds, imported media & Live2D assets, '
            'local audit logs, caches, device keystore secret, and app '
            'preferences. External backups stored in cloud drives or other '
            'folders are not affected. This action cannot be undone.',
            style: theme.textTheme.bodyMedium,
          ),
          if (!_countdownDone) ...<Widget>[
            const SizedBox(height: 12),
            Text(
              'Please wait ${_remainingSeconds}s before wiping the vault.',
              key: const Key('vault-wipe-countdown-text'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: colorScheme.error,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
          const SizedBox(height: 16),
          Text(
            'Type $_requiredPhrase below to confirm:',
            style: theme.textTheme.labelLarge?.copyWith(
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            key: const Key('vault-wipe-confirm-field'),
            controller: _controller,
            autofocus: true,
            autocorrect: false,
            enableSuggestions: false,
            textCapitalization: TextCapitalization.characters,
            onChanged: (_) => setState(() {}),
            decoration: const InputDecoration(
              hintText: _requiredPhrase,
            ),
          ),
        ],
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('vault-wipe-confirm-button'),
          style: FilledButton.styleFrom(
            backgroundColor: colorScheme.error,
            foregroundColor: colorScheme.onError,
          ),
          onPressed: _isConfirmed ? () => Navigator.of(context).pop(true) : null,
          child: Text(
            _countdownDone
                ? 'Wipe Vault'
                : 'Wipe Vault (${_remainingSeconds}s)',
          ),
        ),
      ],
    );
  }
}
