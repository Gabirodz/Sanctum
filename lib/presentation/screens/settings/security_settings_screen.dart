import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/presentation/widgets/common/export_passphrase_dialogs.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';

export 'package:native_tavern/core/security/vault_service.dart'
    show
        CallbackVaultController,
        VaultAutoLockTimeout,
        VaultController,
        VaultSecurityState,
        vaultControllerProvider;

/// Material 3 settings screen for managing NativeTavern's local SQLCipher
/// vault, auto-lock timeout, passphrase rotation, Android `FLAG_SECURE`, and
/// local vault wipe.
class SecuritySettingsScreen extends ConsumerStatefulWidget {
  /// Optional explicit controller override. When omitted, the screen reads
  /// [vaultControllerProvider] from Riverpod.
  final VaultController? controller;

  /// Platform channel used to toggle Android `FLAG_SECURE`.
  final AndroidSecurityChannel securityChannel;

  /// Optional override for encrypted backup export/import operations (for tests).
  final DatabaseBackupService? backupService;

  /// Optional file-save hook for encrypted backups (for tests).
  final Future<String?> Function(String fileName, String encryptedEnvelope)?
      onSaveEncryptedBackup;

  /// Optional file-pick hook for encrypted backups (for tests).
  final Future<String?> Function()? onPickEncryptedBackup;

  /// Optional store override for explicitly opted-in LAN `http://` hosts
  /// (defaults to [LanHttpAllowlistStore.instance]).
  final LanHttpAllowlistStore? lanAllowlistStore;

  const SecuritySettingsScreen({
    super.key,
    this.controller,
    this.securityChannel = AndroidSecurityChannel.instance,
    this.backupService,
    this.onSaveEncryptedBackup,
    this.onPickEncryptedBackup,
    this.lanAllowlistStore,
  });

  @override
  ConsumerState<SecuritySettingsScreen> createState() =>
      _SecuritySettingsScreenState();
}

class _SecuritySettingsScreenState
    extends ConsumerState<SecuritySettingsScreen> {
  VaultAutoLockTimeout? _autoLockOverride;
  bool? _flagSecureOverride;
  bool _isBusy = false;

  @override
  void didUpdateWidget(covariant SecuritySettingsScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      _autoLockOverride = null;
      _flagSecureOverride = null;
    }
  }

  String _cleanErrorMessage(Object error, String fallback) {
    final raw = error.toString().trim();
    const prefixes = <String>[
      'Exception: ',
      'FormatException: ',
      'StateError: ',
      'Invalid argument(s): ',
    ];
    var cleaned = raw;
    for (final prefix in prefixes) {
      if (cleaned.startsWith(prefix)) {
        cleaned = cleaned.substring(prefix.length).trim();
        break;
      }
    }
    return cleaned.isNotEmpty ? cleaned : fallback;
  }

  void _showSnackBar(String message, {bool isError = false}) {
    if (!mounted) return;
    final colorScheme = Theme.of(context).colorScheme;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(message),
          backgroundColor: isError ? colorScheme.error : null,
        ),
      );
  }

  Future<void> _handleLockNow(VaultController controller) async {
    if (_isBusy) return;
    setState(() => _isBusy = true);
    try {
      await controller.lockVault();
    } catch (error) {
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to lock vault.'),
        isError: true,
      );
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  Future<void> _showAutoLockDialog(
    VaultController? controller,
    VaultAutoLockTimeout currentTimeout,
  ) async {
    if (_isBusy) return;
    final selected = await showDialog<VaultAutoLockTimeout>(
      context: context,
      builder: (BuildContext dialogContext) {
        return AlertDialog(
          title: const Text('Auto-Lock Timeout'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: VaultAutoLockTimeout.values.map((timeout) {
              final isSelected = timeout == currentTimeout;
              return ListTile(
                key: Key('auto-lock-option-${timeout.storageValue}'),
                contentPadding: const EdgeInsets.symmetric(horizontal: 4),
                leading: Icon(
                  isSelected
                      ? Icons.radio_button_checked_rounded
                      : Icons.radio_button_unchecked_rounded,
                  color: isSelected
                      ? Theme.of(dialogContext).colorScheme.primary
                      : Theme.of(dialogContext).colorScheme.onSurfaceVariant,
                ),
                title: Text(timeout.label),
                onTap: () => Navigator.of(dialogContext).pop(timeout),
              );
            }).toList(growable: false),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: const Text('Cancel'),
            ),
          ],
        );
      },
    );

    if (selected == null || selected == currentTimeout || !mounted) {
      return;
    }

    final previousOverride = _autoLockOverride;
    setState(() {
      _autoLockOverride = selected;
      _isBusy = true;
    });

    try {
      await controller?.setAutoLockTimeout(selected);
    } catch (error) {
      if (mounted) {
        setState(() => _autoLockOverride = previousOverride);
      }
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to update auto-lock timeout.'),
        isError: true,
      );
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  Future<void> _showChangePassphraseDialog(VaultController controller) async {
    if (_isBusy) return;
    final updated = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (BuildContext dialogContext) {
        return _ChangePassphraseDialog(
          onSubmit: ({
            required String currentPassphrase,
            required String newPassphrase,
          }) {
            return controller.changePassphrase(
              currentPassphrase: currentPassphrase,
              newPassphrase: newPassphrase,
            );
          },
          formatError: (error) => _cleanErrorMessage(
            error,
            'Failed to update vault passphrase.',
          ),
        );
      },
    );

    if (updated == true && mounted) {
      _showSnackBar('Vault passphrase updated.');
    }
  }

  Future<void> _handleToggleFlagSecure(
    VaultController? controller,
    bool enabled,
  ) async {
    if (_isBusy) return;
    final previousOverride = _flagSecureOverride;
    setState(() {
      _flagSecureOverride = enabled;
      _isBusy = true;
    });

    try {
      await widget.securityChannel.setFlagSecure(enabled);
      await controller?.setFlagSecureEnabled(enabled);
    } catch (error) {
      if (mounted) {
        setState(() => _flagSecureOverride = previousOverride);
      }
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to update screenshot protection.'),
        isError: true,
      );
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  DatabaseBackupService _resolveBackupService() {
    if (widget.backupService != null) {
      return widget.backupService!;
    }
    return DatabaseBackupService(ref.read(databaseProvider));
  }

  Future<void> _handleExportEncryptedBackup() async {
    if (_isBusy) return;
    final vaultController =
        widget.controller ?? ref.read(vaultControllerProvider);
    final passphrase = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (BuildContext dialogContext) {
        return _EncryptedBackupPassphraseSetupDialog(
          vaultController: vaultController,
        );
      },
    );
    if (passphrase == null || passphrase.isEmpty || !mounted) {
      return;
    }

    setState(() => _isBusy = true);
    try {
      final service = _resolveBackupService();
      final envelope = await service.exportEncryptedBackup(passphrase);
      final stamp = DateFormat('yyyy-MM-dd_HH-mm-ss').format(DateTime.now());
      final fileName = 'Sanctum_backup_$stamp.ntb.enc';

      String? savedLocation;
      if (widget.onSaveEncryptedBackup != null) {
        savedLocation = await widget.onSaveEncryptedBackup!(fileName, envelope);
      } else {
        final bytes = Uint8List.fromList(utf8.encode(envelope));
        savedLocation = await FilePicker.platform.saveFile(
          dialogTitle: 'Save Encrypted Backup (.ntb.enc)',
          fileName: fileName,
          type: FileType.any,
          bytes: bytes,
        );
        if (savedLocation != null && !Platform.isAndroid && !Platform.isIOS) {
          await File(savedLocation).writeAsString(envelope, flush: true);
        }
      }

      if (!mounted) return;
      if (savedLocation == null) {
        _showSnackBar('Encrypted backup export cancelled.');
      } else {
        _showSnackBar('Encrypted backup saved successfully.');
      }
    } catch (error) {
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to export encrypted backup.'),
        isError: true,
      );
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  Future<void> _handleImportEncryptedBackup() async {
    if (_isBusy) return;

    String? payload;
    try {
      if (widget.onPickEncryptedBackup != null) {
        payload = await widget.onPickEncryptedBackup!();
      } else {
        final picked = await FilePicker.platform.pickFiles(
          type: FileType.any,
          allowMultiple: false,
          withData: true,
          dialogTitle: 'Select Encrypted Backup (.ntb.enc)',
        );
        if (picked == null || picked.files.isEmpty) {
          return;
        }
        final selected = picked.files.single;
        if (selected.path != null) {
          final bytes = await BoundedZipReader.readFileWithCap(
            File(selected.path!),
            maxBytes: EncryptedBackupCrypto.maxJsonEnvelopeBytes,
            label: 'encrypted backup',
          );
          payload = utf8.decode(bytes);
        } else if (selected.bytes != null) {
          if (selected.bytes!.length >
              EncryptedBackupCrypto.maxJsonEnvelopeBytes) {
            throw const FormatException('Backup file exceeds maximum size.');
          }
          payload = utf8.decode(selected.bytes!);
        }
      }
    } catch (error) {
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to read selected backup file.'),
        isError: true,
      );
      return;
    }

    if (payload == null || payload.isEmpty || !mounted) {
      return;
    }
    if (!EncryptedBackupCrypto.isEncryptedBackupEnvelope(payload)) {
      _showSnackBar(
        'Selected file is not a valid Sanctum encrypted backup (.ntb.enc).',
        isError: true,
      );
      return;
    }

    final importRequest = await showDialog<_EncryptedImportRequest>(
      context: context,
      barrierDismissible: false,
      builder: (BuildContext dialogContext) {
        return const _EncryptedBackupImportDialog();
      },
    );
    if (importRequest == null || !mounted) {
      return;
    }

    setState(() => _isBusy = true);
    try {
      final service = _resolveBackupService();
      final decrypted = await EncryptedBackupCrypto.decryptJsonPayload(
        payload,
        importRequest.passphrase,
      );
      final preview = await service.previewImportSecurityDiff(decrypted);
      if (preview.hasSecurityNotices) {
        if (!mounted) return;
        setState(() => _isBusy = false);
        final proceed = await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (dialogContext) => AlertDialog(
            key: const Key('backup-restore-security-preview-dialog'),
            icon: Icon(
              preview.isPotentialRollback
                  ? Icons.warning_amber_rounded
                  : Icons.shield_outlined,
              color: preview.isPotentialRollback
                  ? Colors.amber
                  : Theme.of(dialogContext).colorScheme.primary,
            ),
            title: Text(
              preview.isPotentialRollback
                  ? 'Backup Security & Rollback Notice'
                  : 'Backup Security Summary',
            ),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: preview.summaryLines
                    .map(
                      (line) => Padding(
                        padding: const EdgeInsets.only(bottom: 8),
                        child: Text('• $line'),
                      ),
                    )
                    .toList(),
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: () => Navigator.of(dialogContext).pop(true),
                child: const Text('Restore Anyway'),
              ),
            ],
          ),
        );
        if (proceed != true || !mounted) {
          return;
        }
        setState(() => _isBusy = true);
      }

      final result = await service.importData(
        data: decrypted,
        mode: importRequest.mode,
      );
      if (!mounted) return;
      _showSnackBar(
        'Encrypted backup imported: ${result.totalAdded} added, '
        '${result.totalUpdated} updated, ${result.totalSkipped} skipped.',
      );
    } catch (error) {
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to import encrypted backup.'),
        isError: true,
      );
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  Future<void> _handleRevokeLanHost(
    LanHttpAllowlistStore store,
    String host,
  ) async {
    if (_isBusy) return;
    setState(() => _isBusy = true);
    try {
      await store.removeHost(host);
      _showSnackBar('Revoked cleartext HTTP access for $host.');
    } catch (error) {
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to revoke LAN host.'),
        isError: true,
      );
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  Future<void> _showWipeVaultDialog(VaultController controller) async {
    if (_isBusy) return;
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: true,
      builder: (BuildContext dialogContext) {
        return const _WipeLocalVaultDialog();
      },
    );

    if (confirmed != true || !mounted) return;

    setState(() => _isBusy = true);
    try {
      await controller.wipeVault();
    } catch (error) {
      _showSnackBar(
        _cleanErrorMessage(error, 'Failed to wipe local vault data.'),
        isError: true,
      );
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller ?? ref.watch(vaultControllerProvider);
    final state = controller?.securityState ?? const VaultSecurityState();
    final effectiveAutoLock = _autoLockOverride ?? state.autoLockTimeout;
    final effectiveFlagSecure = _flagSecureOverride ?? state.flagSecureEnabled;

    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;

    return Scaffold(
      appBar: AppBar(
        title: const Text('Security & Vault'),
      ),
      body: ListView(
        padding: const EdgeInsets.only(bottom: 32),
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
            child: _buildEncryptionStatusCard(theme, colorScheme, state),
          ),
          _buildSectionHeader(theme, colorScheme, 'Vault Access'),
          ListTile(
            key: const Key('security-lock-now-tile'),
            enabled: !_isBusy && controller != null,
            leading: const Icon(Icons.lock_rounded),
            title: const Text('Lock Vault Now'),
            subtitle: const Text(
              'Immediately lock the vault and require your passphrase',
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: controller == null
                ? null
                : () => _handleLockNow(controller),
          ),
          ListTile(
            key: const Key('security-auto-lock-tile'),
            enabled: !_isBusy,
            leading: const Icon(Icons.timer_outlined),
            title: const Text('Auto-Lock Timeout'),
            subtitle: Text(effectiveAutoLock.label),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => _showAutoLockDialog(controller, effectiveAutoLock),
          ),
          ListTile(
            key: const Key('security-change-passphrase-tile'),
            enabled: !_isBusy && controller != null,
            leading: const Icon(Icons.password_rounded),
            title: const Text('Change Vault Passphrase'),
            subtitle: const Text(
              'Re-encrypt your local database with a new passphrase',
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: controller == null
                ? null
                : () => _showChangePassphraseDialog(controller),
          ),
          const Divider(height: 24),
          _buildSectionHeader(
            theme,
            colorScheme,
            'Encrypted Backup & Restore',
          ),
          ListTile(
            key: const Key('security-export-encrypted-backup-tile'),
            enabled: !_isBusy,
            leading: const Icon(Icons.enhanced_encryption_rounded),
            title: const Text('Export Encrypted Backup (.ntb.enc)'),
            subtitle: const Text(
              'Create a passphrase-protected AES-256-GCM backup file of your '
              'local database',
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: _handleExportEncryptedBackup,
          ),
          ListTile(
            key: const Key('security-import-encrypted-backup-tile'),
            enabled: !_isBusy,
            leading: const Icon(Icons.restore_page_rounded),
            title: const Text('Import Encrypted Backup (.ntb.enc)'),
            subtitle: const Text(
              'Decrypt and restore chats, characters, and world info from an '
              'encrypted backup file',
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: _handleImportEncryptedBackup,
          ),
          const Divider(height: 24),
          _buildSectionHeader(theme, colorScheme, 'Device Protection'),
          SwitchListTile(
            key: const Key('security-flag-secure-switch'),
            secondary: const Icon(Icons.phonelink_lock_rounded),
            title: const Text('Block Screenshots & Recents Preview'),
            subtitle: const Text(
              'Enable Android FLAG_SECURE to prevent screenshots, screen '
              'recordings, and recent-apps thumbnail previews',
            ),
            value: effectiveFlagSecure,
            onChanged: _isBusy
                ? null
                : (bool value) => _handleToggleFlagSecure(controller, value),
          ),
          const Divider(height: 24),
          _buildSectionHeader(
            theme,
            colorScheme,
            'Allowed LAN HTTP Hosts',
          ),
          _buildLanAllowlistSection(
            theme,
            colorScheme,
            widget.lanAllowlistStore ?? LanHttpAllowlistStore.instance,
          ),
          const Divider(height: 24),
          _buildSectionHeader(
            theme,
            colorScheme,
            'Danger Zone',
            isDanger: true,
          ),
          ListTile(
            key: const Key('security-wipe-vault-tile'),
            enabled: !_isBusy && controller != null,
            leading: Icon(
              Icons.delete_forever_rounded,
              color: colorScheme.error,
            ),
            title: Text(
              'Wipe All Local Vault Data',
              style: TextStyle(
                color: colorScheme.error,
                fontWeight: FontWeight.w600,
              ),
            ),
            subtitle: const Text(
              'Permanently delete the encrypted database, chats, characters, '
              'imported media & Live2D files, drafts, MCP tokens, audit logs, '
              'caches, keystore secret, and local settings',
            ),
            onTap: controller == null
                ? null
                : () => _showWipeVaultDialog(controller),
          ),
        ],
      ),
    );
  }

  Widget _buildLanAllowlistSection(
    ThemeData theme,
    ColorScheme colorScheme,
    LanHttpAllowlistStore store,
  ) {
    return ListenableBuilder(
      listenable: store,
      builder: (BuildContext context, Widget? _) {
        final hosts = store.allowedHosts.toList()..sort();
        if (hosts.isEmpty) {
          return const ListTile(
            key: Key('security-lan-allowlist-empty'),
            leading: Icon(Icons.https_outlined),
            title: Text('No Cleartext LAN Hosts Allowed'),
            subtitle: Text(
              'All non-loopback API endpoints currently require HTTPS.',
            ),
          );
        }
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: hosts.map((String host) {
            return ListTile(
              key: Key('security-lan-host-$host'),
              leading: Icon(
                Icons.lan_rounded,
                color: colorScheme.tertiary,
              ),
              title: Text(host),
              subtitle: const Text(
                'Explicitly opted-in for cleartext http:// on your local network',
              ),
              trailing: TextButton(
                key: Key('security-lan-revoke-$host'),
                onPressed: _isBusy
                    ? null
                    : () => _handleRevokeLanHost(store, host),
                style: TextButton.styleFrom(
                  foregroundColor: colorScheme.error,
                ),
                child: const Text('Revoke'),
              ),
            );
          }).toList(growable: false),
        );
      },
    );
  }

  Widget _buildSectionHeader(
    ThemeData theme,
    ColorScheme colorScheme,
    String title, {
    bool isDanger = false,
  }) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 4),
      child: Text(
        title,
        style: theme.textTheme.titleSmall?.copyWith(
          color: isDanger ? colorScheme.error : colorScheme.primary,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }

  Widget _buildEncryptionStatusCard(
    ThemeData theme,
    ColorScheme colorScheme,
    VaultSecurityState state,
  ) {
    final cipherVersion = state.cipherVersion?.trim();
    final hasNativeCipher = cipherVersion != null && cipherVersion.isNotEmpty;
    final isActive = hasNativeCipher || state.isEncrypted;
    final accentColor = isActive
        ? const Color(0xFF10B981)
        : const Color(0xFFF59E0B);

    final statusTitle = hasNativeCipher
        ? 'SQLCipher $cipherVersion'
        : (state.isEncrypted
            ? 'Encrypted Vault Active (Test Mode)'
            : 'Unencrypted Test Database');
    final badgeLabel = hasNativeCipher
        ? 'Active'
        : (state.isEncrypted ? 'Active' : 'Test');

    return Card(
      key: const Key('security-encryption-status-card'),
      elevation: 0,
      color: colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(
          color: accentColor.withValues(alpha: 0.45),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 44,
                  height: 44,
                  decoration: BoxDecoration(
                    color: accentColor.withValues(alpha: 0.16),
                    shape: BoxShape.circle,
                  ),
                  child: Icon(
                    isActive
                        ? Icons.verified_user_rounded
                        : Icons.shield_outlined,
                    color: accentColor,
                    size: 24,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Database Encryption',
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        statusTitle,
                        key: const Key('security-cipher-status-text'),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: accentColor.withValues(alpha: 0.16),
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Text(
                    badgeLabel,
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: accentColor,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: colorScheme.surfaceContainerHighest.withValues(
                  alpha: 0.5,
                ),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Icon(
                    Icons.info_outline_rounded,
                    size: 18,
                    color: colorScheme.onSurfaceVariant,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Encrypted in SQLCipher vault & vault-wrapped media storage: '
                      'chats, messages, character cards, personas, world info, '
                      'memory records, AI presets, prompt manager presets, global '
                      'variables, quick replies, regex scripts, per-chat stats, '
                      'themes/backgrounds, all API keys (LLM, TTS, STT, image '
                      'generation, translation, embeddings), saved media & files '
                      '(avatars, chat images, all attachments, backgrounds, '
                      'sprites, moments, worlds, Data Bank sources, vector '
                      'collections, world_runtime.json), and the rotated '
                      'external-call, tool, and MCP audit logs '
                      '(audit/external_calls.jsonl, audit/tool_executions.jsonl, '
                      'audit/mcp_activity.jsonl).\n\n'
                      'Stored unencrypted in app sandbox: Live2D model assets '
                      '(required on disk by the native renderer), MCP server '
                      'configuration (mcp/settings.json — bearer tokens are '
                      'stored in device secure storage), local backups '
                      '(backups/ — encrypted separately with your backup '
                      'passphrase), drafts (e.g. RPG drafts in app support '
                      'storage), and temporary exports or TTS/STT audio files '
                      'in temp/cache directories.\n\n'
                      'Zero-recovery & device binding: your passphrase is '
                      'never stored on disk or sent to any server, and on '
                      'Android the vault key is bound to the device Keystore. '
                      'Losing the passphrase or device Keystore without an '
                      'encrypted backup makes local vault data unrecoverable.',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ChangePassphraseDialog extends StatefulWidget {
  final Future<void> Function({
    required String currentPassphrase,
    required String newPassphrase,
  }) onSubmit;
  final String Function(Object error) formatError;

  const _ChangePassphraseDialog({
    required this.onSubmit,
    required this.formatError,
  });

  @override
  State<_ChangePassphraseDialog> createState() =>
      _ChangePassphraseDialogState();
}

class _ChangePassphraseDialogState extends State<_ChangePassphraseDialog> {
  final TextEditingController _currentController = TextEditingController();
  final TextEditingController _newController = TextEditingController();
  final TextEditingController _confirmController = TextEditingController();

  bool _obscureCurrent = true;
  bool _obscureNew = true;
  bool _obscureConfirm = true;
  bool _isSubmitting = false;
  String? _errorMessage;

  String get _currentPassphrase => _currentController.text;
  String get _newPassphrase => _newController.text;
  String get _confirmPassphrase => _confirmController.text;

  bool get _hasMinLength =>
      _newPassphrase.length >= VaultKeyDerivation.minPassphraseLength;

  String? get _newPassphraseValidationError => _newPassphrase.isEmpty
      ? null
      : VaultKeyDerivation.validatePassphrase(_newPassphrase);

  bool get _hasConfirmMismatch =>
      _confirmPassphrase.isNotEmpty && _confirmPassphrase != _newPassphrase;

  bool get _canSubmit {
    if (_isSubmitting) return false;
    return _currentPassphrase.isNotEmpty &&
        VaultKeyDerivation.validatePassphrase(_newPassphrase) == null &&
        _confirmPassphrase == _newPassphrase;
  }

  @override
  void dispose() {
    _currentController.clear();
    _newController.clear();
    _confirmController.clear();
    _currentController.dispose();
    _newController.dispose();
    _confirmController.dispose();
    super.dispose();
  }

  void _onFieldChanged(String _) {
    setState(() {
      if (_errorMessage != null) {
        _errorMessage = null;
      }
    });
  }

  Future<void> _handleSubmit() async {
    if (!_canSubmit) return;
    setState(() {
      _isSubmitting = true;
      _errorMessage = null;
    });

    try {
      await widget.onSubmit(
        currentPassphrase: _currentPassphrase,
        newPassphrase: _newPassphrase,
      );
      if (mounted) {
        Navigator.of(context).pop(true);
      }
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _errorMessage = widget.formatError(error);
        _isSubmitting = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final strength = VaultKeyDerivation.evaluateStrength(_newPassphrase);

    return AlertDialog(
      title: const Text('Change Vault Passphrase'),
      content: SingleChildScrollView(
        child: SizedBox(
          width: 400,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              TextField(
                key: const Key('change-passphrase-current-field'),
                controller: _currentController,
                enabled: !_isSubmitting,
                obscureText: _obscureCurrent,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const <String>[],
                textInputAction: TextInputAction.next,
                onChanged: _onFieldChanged,
                decoration: InputDecoration(
                  labelText: 'Current Passphrase',
                  prefixIcon: const Icon(Icons.lock_outline_rounded),
                  suffixIcon: IconButton(
                    onPressed: _isSubmitting
                        ? null
                        : () => setState(
                              () => _obscureCurrent = !_obscureCurrent,
                            ),
                    icon: Icon(
                      _obscureCurrent
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              TextField(
                key: const Key('change-passphrase-new-field'),
                controller: _newController,
                enabled: !_isSubmitting,
                obscureText: _obscureNew,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const <String>[],
                textInputAction: TextInputAction.next,
                onChanged: _onFieldChanged,
                decoration: InputDecoration(
                  labelText: 'New Passphrase',
                  hintText:
                      'At least ${VaultKeyDerivation.minPassphraseLength} characters',
                  errorText: _newPassphraseValidationError,
                  prefixIcon: const Icon(Icons.key_rounded),
                  suffixIcon: IconButton(
                    onPressed: _isSubmitting
                        ? null
                        : () => setState(() => _obscureNew = !_obscureNew),
                    icon: Icon(
                      _obscureNew
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 10),
              _buildStrengthMeter(theme, colorScheme, strength),
              const SizedBox(height: 16),
              TextField(
                key: const Key('change-passphrase-confirm-field'),
                controller: _confirmController,
                enabled: !_isSubmitting,
                obscureText: _obscureConfirm,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const <String>[],
                textInputAction: TextInputAction.done,
                onChanged: _onFieldChanged,
                onSubmitted: (_) => _handleSubmit(),
                decoration: InputDecoration(
                  labelText: 'Confirm New Passphrase',
                  errorText:
                      _hasConfirmMismatch ? 'Passphrases do not match.' : null,
                  prefixIcon: const Icon(Icons.verified_user_outlined),
                  suffixIcon: IconButton(
                    onPressed: _isSubmitting
                        ? null
                        : () => setState(
                              () => _obscureConfirm = !_obscureConfirm,
                            ),
                    icon: Icon(
                      _obscureConfirm
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                    ),
                  ),
                ),
              ),
              if (_errorMessage != null) ...<Widget>[
                const SizedBox(height: 14),
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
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
                          _errorMessage!,
                          key: const Key('change-passphrase-error-text'),
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: colorScheme.error,
                            fontWeight: FontWeight.w500,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed:
              _isSubmitting ? null : () => Navigator.of(context).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('change-passphrase-submit-button'),
          onPressed: _canSubmit ? _handleSubmit : null,
          child: _isSubmitting
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2.2),
                )
              : const Text('Update Passphrase'),
        ),
      ],
    );
  }

  Widget _buildStrengthMeter(
    ThemeData theme,
    ColorScheme colorScheme,
    PassphraseStrength strength,
  ) {
    final hasInput = _newPassphrase.isNotEmpty;
    final (int activeSegments, Color activeColor, String label) =
        switch (strength) {
      PassphraseStrength.weak => (1, colorScheme.error, 'Weak'),
      PassphraseStrength.fair => (2, const Color(0xFFF59E0B), 'Fair'),
      PassphraseStrength.strong => (3, const Color(0xFF10B981), 'Strong'),
    };

    return Column(
      key: const Key('change-passphrase-strength-indicator'),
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
        const SizedBox(height: 6),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: <Widget>[
            Text(
              'At least ${VaultKeyDerivation.minPassphraseLength} characters',
              style: theme.textTheme.bodySmall?.copyWith(
                color: _hasMinLength
                    ? const Color(0xFF10B981)
                    : colorScheme.onSurfaceVariant,
              ),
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
      ],
    );
  }
}

class _WipeLocalVaultDialog extends StatefulWidget {
  const _WipeLocalVaultDialog();

  @override
  State<_WipeLocalVaultDialog> createState() => _WipeLocalVaultDialogState();
}

class _WipeLocalVaultDialogState extends State<_WipeLocalVaultDialog> {
  static const String _requiredPhrase = 'DELETE';
  final TextEditingController _controller = TextEditingController();

  bool get _isConfirmed => _controller.text == _requiredPhrase;

  @override
  void dispose() {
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
      title: const Text('Wipe All Local Vault Data?'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            'This will permanently delete your encrypted local database, '
            'chats, characters, personas, worlds, imported media & Live2D '
            'assets, audit logs, caches, device keystore secret, and local '
            'preferences. External cloud/exported backups are not affected. '
            'This action cannot be undone.',
            style: theme.textTheme.bodyMedium,
          ),
          const SizedBox(height: 16),
          Text(
            'Type $_requiredPhrase below to confirm:',
            style: theme.textTheme.labelLarge?.copyWith(
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            key: const Key('security-wipe-confirm-field'),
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
          key: const Key('security-wipe-confirm-button'),
          style: FilledButton.styleFrom(
            backgroundColor: colorScheme.error,
            foregroundColor: colorScheme.onError,
          ),
          onPressed: _isConfirmed ? () => Navigator.of(context).pop(true) : null,
          child: const Text('Wipe Vault'),
        ),
      ],
    );
  }
}

class _EncryptedBackupPassphraseSetupDialog extends StatefulWidget {
  final VaultController? vaultController;

  const _EncryptedBackupPassphraseSetupDialog({this.vaultController});

  @override
  State<_EncryptedBackupPassphraseSetupDialog> createState() =>
      _EncryptedBackupPassphraseSetupDialogState();
}

class _EncryptedBackupPassphraseSetupDialogState
    extends State<_EncryptedBackupPassphraseSetupDialog> {
  static const int _minBackupPassphraseLength = 12;

  final TextEditingController _passphraseController = TextEditingController();
  final TextEditingController _confirmController = TextEditingController();
  bool _obscurePassphrase = true;
  bool _obscureConfirm = true;
  bool _isChecking = false;

  String get _passphrase => _passphraseController.text;
  String get _confirm => _confirmController.text;

  int get _effectiveMinLength =>
      VaultKeyDerivation.minPassphraseLength > _minBackupPassphraseLength
          ? VaultKeyDerivation.minPassphraseLength
          : _minBackupPassphraseLength;

  String? get _validationError {
    if (_passphrase.isEmpty) return null;
    final vaultError = VaultKeyDerivation.validatePassphrase(_passphrase);
    if (vaultError != null) return vaultError;
    if (_passphrase.length < _effectiveMinLength) {
      return 'Backup passphrase must be at least $_effectiveMinLength characters.';
    }
    if (VaultKeyDerivation.evaluateStrength(_passphrase) ==
        PassphraseStrength.weak) {
      return 'Choose a stronger passphrase with mixed character types.';
    }
    return null;
  }

  bool get _hasConfirmMismatch =>
      _confirm.isNotEmpty && _confirm != _passphrase;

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
        Navigator.of(context).pop(candidate);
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
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final strength = VaultKeyDerivation.evaluateStrength(_passphrase);
    final (int activeSegments, Color activeColor, String label) =
        switch (strength) {
      PassphraseStrength.weak => (1, colorScheme.error, 'Weak'),
      PassphraseStrength.fair => (2, const Color(0xFFF59E0B), 'Fair'),
      PassphraseStrength.strong => (3, const Color(0xFF10B981), 'Strong'),
    };

    return AlertDialog(
      title: const Text('Encrypt Backup'),
      content: SingleChildScrollView(
        child: SizedBox(
          width: 400,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                'Enter a passphrase to encrypt this backup with AES-256-GCM. '
                'You will need this passphrase to restore the file later.',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 16),
              TextField(
                key: const Key('encrypted-backup-passphrase-field'),
                controller: _passphraseController,
                obscureText: _obscurePassphrase,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const <String>[],
                textInputAction: TextInputAction.next,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  labelText: 'Backup Passphrase',
                  hintText: 'At least $_effectiveMinLength characters',
                  errorText: _validationError,
                  prefixIcon: const Icon(Icons.key_rounded),
                  suffixIcon: IconButton(
                    onPressed: () => setState(
                      () => _obscurePassphrase = !_obscurePassphrase,
                    ),
                    icon: Icon(
                      _obscurePassphrase
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 8),
              Row(
                children: List<Widget>.generate(3, (int index) {
                  final filled = _passphrase.isNotEmpty && index < activeSegments;
                  return Expanded(
                    child: Container(
                      height: 5,
                      margin: EdgeInsets.only(right: index < 2 ? 6 : 0),
                      decoration: BoxDecoration(
                        color: filled
                            ? activeColor
                            : colorScheme.surfaceContainerHighest,
                        borderRadius: BorderRadius.circular(999),
                      ),
                    ),
                  );
                }),
              ),
              if (_passphrase.isNotEmpty) ...<Widget>[
                const SizedBox(height: 4),
                Align(
                  alignment: Alignment.centerRight,
                  child: Text(
                    label,
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: activeColor,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 14),
              TextField(
                key: const Key('encrypted-backup-confirm-field'),
                controller: _confirmController,
                obscureText: _obscureConfirm,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const <String>[],
                textInputAction: TextInputAction.done,
                onChanged: (_) => setState(() {}),
                onSubmitted: (_) => _handleSubmit(),
                decoration: InputDecoration(
                  labelText: 'Confirm Backup Passphrase',
                  errorText:
                      _hasConfirmMismatch ? 'Passphrases do not match.' : null,
                  prefixIcon: const Icon(Icons.verified_user_outlined),
                  suffixIcon: IconButton(
                    onPressed: () => setState(
                      () => _obscureConfirm = !_obscureConfirm,
                    ),
                    icon: Icon(
                      _obscureConfirm
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _isChecking ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('encrypted-backup-export-submit-button'),
          onPressed: _canSubmit ? _handleSubmit : null,
          child: _isChecking
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Export'),
        ),
      ],
    );
  }
}

class _EncryptedImportRequest {
  final String passphrase;
  final ImportMode mode;

  const _EncryptedImportRequest({
    required this.passphrase,
    required this.mode,
  });
}

class _EncryptedBackupImportDialog extends StatefulWidget {
  const _EncryptedBackupImportDialog();

  @override
  State<_EncryptedBackupImportDialog> createState() =>
      _EncryptedBackupImportDialogState();
}

class _EncryptedBackupImportDialogState
    extends State<_EncryptedBackupImportDialog> {
  final TextEditingController _passphraseController = TextEditingController();
  bool _obscurePassphrase = true;
  ImportMode _selectedMode = ImportMode.merge;

  @override
  void dispose() {
    _passphraseController.clear();
    _passphraseController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final canSubmit = _passphraseController.text.isNotEmpty;

    return AlertDialog(
      title: const Text('Decrypt & Import Backup'),
      content: SingleChildScrollView(
        child: SizedBox(
          width: 400,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              TextField(
                key: const Key('encrypted-backup-import-passphrase-field'),
                controller: _passphraseController,
                obscureText: _obscurePassphrase,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const <String>[],
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  labelText: 'Backup Passphrase',
                  prefixIcon: const Icon(Icons.lock_open_rounded),
                  suffixIcon: IconButton(
                    onPressed: () => setState(
                      () => _obscurePassphrase = !_obscurePassphrase,
                    ),
                    icon: Icon(
                      _obscurePassphrase
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              const Text(
                'Import Mode',
                style: TextStyle(fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 4),
              RadioListTile<ImportMode>(
                contentPadding: EdgeInsets.zero,
                title: const Text('Merge (newer wins)'),
                value: ImportMode.merge,
                groupValue: _selectedMode,
                onChanged: (ImportMode? mode) {
                  if (mode != null) setState(() => _selectedMode = mode);
                },
              ),
              RadioListTile<ImportMode>(
                contentPadding: EdgeInsets.zero,
                title: const Text('Add new items only'),
                value: ImportMode.addNewOnly,
                groupValue: _selectedMode,
                onChanged: (ImportMode? mode) {
                  if (mode != null) setState(() => _selectedMode = mode);
                },
              ),
              RadioListTile<ImportMode>(
                contentPadding: EdgeInsets.zero,
                title: const Text('Replace existing items'),
                value: ImportMode.replace,
                groupValue: _selectedMode,
                onChanged: (ImportMode? mode) {
                  if (mode != null) setState(() => _selectedMode = mode);
                },
              ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('encrypted-backup-import-submit-button'),
          onPressed: canSubmit
              ? () => Navigator.of(context).pop(
                    _EncryptedImportRequest(
                      passphrase: _passphraseController.text,
                      mode: _selectedMode,
                    ),
                  )
              : null,
          child: const Text('Import'),
        ),
      ],
    );
  }
}
