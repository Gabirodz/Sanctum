import 'package:flutter/material.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';

/// Asks for a new passphrase (entered twice) used to encrypt an export.
/// Pops with the passphrase, or null when cancelled.
class ExportPassphraseCreateDialog extends StatefulWidget {
  final String title;
  final String description;
  final String confirmLabel;

  const ExportPassphraseCreateDialog({
    super.key,
    required this.title,
    required this.description,
    required this.confirmLabel,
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
      _passphrase.isNotEmpty &&
      _validationError == null &&
      _confirm == _passphrase;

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
          onPressed: () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        ElevatedButton(
          key: const Key('export-passphrase-submit'),
          onPressed:
              _canSubmit ? () => Navigator.pop(context, _passphrase) : null,
          child: Text(widget.confirmLabel),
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
