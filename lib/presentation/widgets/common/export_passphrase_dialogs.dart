import 'package:flutter/material.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';

/// Checks whether [passphrase] matches the local vault passphrase via
/// [vaultController]. When it matches, shows a warning dialog allowing the user
/// to pick a different passphrase (`false`) or proceed anyway (`true`) (R24).
Future<bool> confirmBackupPassphraseReuseIfNeeded(
  BuildContext context, {
  required String passphrase,
  required VaultController? vaultController,
  VoidCallback? onProbeComplete,
}) async {
  if (vaultController == null || passphrase.isEmpty) {
    onProbeComplete?.call();
    return true;
  }
  bool matches = false;
  try {
    matches = await vaultController.matchesVaultPassphrase(passphrase);
  } catch (_) {
    onProbeComplete?.call();
    return true;
  }
  onProbeComplete?.call();
  if (!matches || !context.mounted) {
    return !matches;
  }

  final proceed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => AlertDialog(
      key: const Key('backup-passphrase-vault-match-warning-dialog'),
      icon: const Icon(
        Icons.warning_amber_rounded,
        color: Colors.amber,
        size: 32,
      ),
      title: const Text('Same as Vault Passphrase'),
      content: const Text(
        'This passphrase is the same as your local vault passphrase.\n\n'
        'Using a separate passphrase for backups limits the impact if either '
        'passphrase is compromised. Would you like to choose a different '
        'passphrase, or continue anyway?',
      ),
      actions: [
        TextButton(
          key: const Key('backup-passphrase-reuse-continue'),
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: const Text('Continue Anyway'),
        ),
        FilledButton(
          key: const Key('backup-passphrase-reuse-change'),
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: const Text('Choose Different'),
        ),
      ],
    ),
  );
  return proceed == true;
}

/// Asks for a new passphrase (entered twice) used to encrypt an export.
/// Pops with the passphrase, or null when cancelled.
class ExportPassphraseCreateDialog extends StatefulWidget {
  final String title;
  final String description;
  final String confirmLabel;
  final VaultController? vaultController;

  const ExportPassphraseCreateDialog({
    super.key,
    required this.title,
    required this.description,
    required this.confirmLabel,
    this.vaultController,
  });

  @override
  State<ExportPassphraseCreateDialog> createState() =>
      _ExportPassphraseCreateDialogState();
}

class _ExportPassphraseCreateDialogState
    extends State<ExportPassphraseCreateDialog> {
  final TextEditingController _passphraseController = TextEditingController();
  final TextEditingController _confirmController = TextEditingController();
  bool _obscurePassphrase = true;
  bool _obscureConfirm = true;
  bool _isChecking = false;

  String get _passphrase => _passphraseController.text;
  String get _confirm => _confirmController.text;

  String? get _validationError {
    if (_passphrase.isEmpty) return null;
    final error = VaultKeyDerivation.validatePassphrase(_passphrase);
    if (error != null) return error;
    if (VaultKeyDerivation.evaluateStrength(_passphrase) ==
        PassphraseStrength.weak) {
      return AppLocalizations.of(context).exportPassphraseTooWeak;
    }
    return null;
  }

  bool get _hasMismatch => _confirm.isNotEmpty && _confirm != _passphrase;

  bool get _canSubmit =>
      !_isChecking &&
      _passphrase.isNotEmpty &&
      _validationError == null &&
      _confirm == _passphrase;

  Future<void> _handleSubmit() async {
    if (!_canSubmit) return;
    final candidate = _passphrase;
    setState(() => _isChecking = true);
    try {
      final proceed = await confirmBackupPassphraseReuseIfNeeded(
        context,
        passphrase: candidate,
        vaultController: widget.vaultController,
        onProbeComplete: () {
          if (mounted) setState(() => _isChecking = false);
        },
      );
      if (!mounted) return;
      if (proceed) {
        Navigator.pop(context, candidate);
      }
    } finally {
      if (mounted) {
        setState(() => _isChecking = false);
      }
    }
  }

  @override
  void dispose() {
    _passphraseController.clear();
    _confirmController.clear();
    _passphraseController.dispose();
    _confirmController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(widget.title),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              widget.description,
              style: const TextStyle(fontSize: 12, color: AppTheme.textMuted),
            ),
            const SizedBox(height: 14),
            TextField(
              key: const Key('export-passphrase-field'),
              controller: _passphraseController,
              enabled: !_isChecking,
              obscureText: _obscurePassphrase,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: l10n.exportPassphraseLabel,
                hintText: l10n.exportPassphraseHint(
                  VaultKeyDerivation.minPassphraseLength,
                ),
                errorText: _validationError,
                suffixIcon: IconButton(
                  icon: Icon(
                    _obscurePassphrase
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                  ),
                  onPressed: () =>
                      setState(() => _obscurePassphrase = !_obscurePassphrase),
                ),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('export-passphrase-confirm-field'),
              controller: _confirmController,
              enabled: !_isChecking,
              obscureText: _obscureConfirm,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: l10n.exportPassphraseConfirmLabel,
                errorText:
                    _hasMismatch ? l10n.exportPassphraseMismatch : null,
                suffixIcon: IconButton(
                  icon: Icon(
                    _obscureConfirm
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                  ),
                  onPressed: () =>
                      setState(() => _obscureConfirm = !_obscureConfirm),
                ),
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _isChecking ? null : () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        ElevatedButton(
          key: const Key('export-passphrase-submit'),
          onPressed: _canSubmit ? _handleSubmit : null,
          child: _isChecking
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : Text(widget.confirmLabel),
        ),
      ],
    );
  }
}

/// Asks for an existing passphrase to decrypt an import.
/// Pops with the passphrase, or null when cancelled.
class ImportPassphraseDialog extends StatefulWidget {
  final String title;

  const ImportPassphraseDialog({super.key, required this.title});

  @override
  State<ImportPassphraseDialog> createState() => _ImportPassphraseDialogState();
}

class _ImportPassphraseDialogState extends State<ImportPassphraseDialog> {
  final TextEditingController _controller = TextEditingController();
  bool _obscure = true;

  @override
  void dispose() {
    _controller.clear();
    _controller.dispose();
    super.dispose();
  }

  void _submit() {
    if (_controller.text.isEmpty) return;
    Navigator.pop(context, _controller.text);
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(widget.title),
      content: TextField(
        key: const Key('import-passphrase-field'),
        controller: _controller,
        obscureText: _obscure,
        autocorrect: false,
        enableSuggestions: false,
        autofocus: true,
        onChanged: (_) => setState(() {}),
        onSubmitted: (_) => _submit(),
        decoration: InputDecoration(
          labelText: l10n.exportPassphraseLabel,
          suffixIcon: IconButton(
            icon: Icon(
              _obscure
                  ? Icons.visibility_outlined
                  : Icons.visibility_off_outlined,
            ),
            onPressed: () => setState(() => _obscure = !_obscure),
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        ElevatedButton(
          key: const Key('import-passphrase-submit'),
          onPressed: _controller.text.isEmpty ? null : _submit,
          child: Text(l10n.import),
        ),
      ],
    );
  }
}
