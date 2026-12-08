import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';
import 'package:native_tavern/core/security/safe_network_image_provider.dart';
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/domain/services/backup_service.dart';
import 'package:native_tavern/domain/services/cloud_backup_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:native_tavern/domain/services/google_drive_service.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:native_tavern/presentation/providers/backup_providers.dart';
import 'package:native_tavern/presentation/providers/cloud_backup_providers.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/presentation/widgets/common/export_passphrase_dialogs.dart';

/// Screen for managing backups (local + cloud)
class BackupSettingsScreen extends ConsumerStatefulWidget {
  const BackupSettingsScreen({super.key});

  @override
  ConsumerState<BackupSettingsScreen> createState() =>
      _BackupSettingsScreenState();
}

String _autoBackupIntervalName(
  AutoBackupInterval interval,
  AppLocalizations l10n,
) =>
    switch (interval) {
      AutoBackupInterval.never => l10n.backupIntervalNever,
      AutoBackupInterval.hourly => l10n.backupIntervalHourly,
      AutoBackupInterval.daily => l10n.backupIntervalDaily,
      AutoBackupInterval.weekly => l10n.backupIntervalWeekly,
      AutoBackupInterval.monthly => l10n.backupIntervalMonthly,
    };

String _restoreModeName(RestoreMode mode, AppLocalizations l10n) =>
    switch (mode) {
      RestoreMode.replace => l10n.restoreModeReplace,
      RestoreMode.merge => l10n.restoreModeMerge,
      RestoreMode.addNewOnly => l10n.restoreModeAddNewOnly,
    };

String _restoreModeDescription(RestoreMode mode, AppLocalizations l10n) =>
    switch (mode) {
      RestoreMode.replace => l10n.restoreModeReplaceDescription,
      RestoreMode.merge => l10n.restoreModeMergeDescription,
      RestoreMode.addNewOnly => l10n.restoreModeAddNewOnlyDescription,
    };

class _BackupSettingsScreenState extends ConsumerState<BackupSettingsScreen> {
  bool _isAutoLoggingIn = false;
  bool _isEncryptedBackupBusy = false;
  String? _encryptedOperationStatus;
  String? _encryptedOperationError;

  @override
  void initState() {
    super.initState();
    // Try to auto-login to Google Drive if previously signed in
    _tryAutoLoginGoogleDrive();
  }

  Future<void> _tryAutoLoginGoogleDrive() async {
    // If already signed in, no need to do anything
    if (ref.read(googleDriveSignedInProvider)) return;

    setState(() => _isAutoLoggingIn = true);

    try {
      // Try silent sign-in only (won't show UI if no cached credentials)
      final service = GoogleDriveService.instance;
      final success = await service.trySilentSignIn();

      if (success && mounted) {
        ref.read(googleDriveSignedInProvider.notifier).state = true;
        ref.invalidate(googleDriveUserProvider);
        ref.invalidate(googleDriveBackupsProvider);
      }
    } catch (e) {
      debugPrint('Auto login to Google Drive failed: $e');
    } finally {
      if (mounted) {
        setState(() => _isAutoLoggingIn = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final localSettings = ref.watch(backupSettingsProvider);
    final cloudSettings = ref.watch(cloudBackupSettingsProvider);
    final localOperationState = ref.watch(backupOperationProvider);
    final cloudOperationState = ref.watch(cloudBackupOperationProvider);
    final chatBackupsAsync = ref.watch(chatBackupsProvider);
    final fullBackupsAsync = ref.watch(fullBackupsProvider);
    final totalSizeAsync = ref.watch(totalBackupSizeProvider);
    final iCloudAvailable = ref.watch(iCloudAvailableProvider);
    final iCloudBackupsAsync = ref.watch(iCloudBackupsProvider);
    final isGoogleDriveSignedIn = ref.watch(googleDriveSignedInProvider);
    final googleDriveBackupsAsync = ref.watch(googleDriveBackupsProvider);

    final isLoading = localOperationState.isLoading ||
        cloudOperationState.isLoading ||
        _isEncryptedBackupBusy;
    final currentOperation = _encryptedOperationStatus ??
        localOperationState.currentOperation ??
        cloudOperationState.currentOperation;

    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.backupAndRestore),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: l10n.refresh,
            onPressed: () {
              ref.invalidate(chatBackupsProvider);
              ref.invalidate(fullBackupsProvider);
              ref.invalidate(totalBackupSizeProvider);
              ref.invalidate(iCloudBackupsProvider);
              ref.invalidate(iCloudAvailableProvider);
              ref.invalidate(googleDriveBackupsProvider);
            },
          ),
        ],
      ),
      body: isLoading
          ? Center(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  const CircularProgressIndicator(),
                  const SizedBox(height: 16),
                  Text(currentOperation ?? l10n.processing),
                  if (cloudOperationState.progress != null) ...[
                    const SizedBox(height: 8),
                    SizedBox(
                      width: 200,
                      child: LinearProgressIndicator(
                        value: cloudOperationState.progress,
                        backgroundColor: AppTheme.darkCard,
                        valueColor: const AlwaysStoppedAnimation<Color>(
                            AppTheme.accentColor),
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      '${(cloudOperationState.progress! * 100).toInt()}%',
                      style: const TextStyle(
                          color: AppTheme.textMuted, fontSize: 12),
                    ),
                  ],
                ],
              ),
            )
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                // Auto-backup settings (affects both local and cloud)
                _buildSection(
                  context: context,
                  title: l10n.autoBackup,
                  children: [
                    SwitchListTile(
                      secondary: const Icon(Icons.backup_outlined),
                      title: Text(l10n.enableAutoBackup),
                      subtitle: Text(l10n.automaticallyBackupChats),
                      value: localSettings.autoBackupEnabled,
                      onChanged: (value) {
                        ref
                            .read(backupSettingsProvider.notifier)
                            .setAutoBackupEnabled(value);
                        // Also sync to cloud settings
                        ref
                            .read(cloudBackupSettingsProvider.notifier)
                            .setAutoSyncEnabled(value);
                      },
                    ),
                    ListTile(
                      leading: const Icon(Icons.schedule),
                      title: Text(l10n.backupInterval),
                      subtitle: Text(_autoBackupIntervalName(
                        localSettings.autoBackupInterval,
                        l10n,
                      )),
                      trailing: DropdownButton<AutoBackupInterval>(
                        value: localSettings.autoBackupInterval,
                        onChanged: localSettings.autoBackupEnabled
                            ? (value) {
                                if (value != null) {
                                  ref
                                      .read(backupSettingsProvider.notifier)
                                      .setAutoBackupInterval(value);
                                }
                              }
                            : null,
                        items: AutoBackupInterval.values.map((interval) {
                          return DropdownMenuItem(
                            value: interval,
                            child:
                                Text(_autoBackupIntervalName(interval, l10n)),
                          );
                        }).toList(),
                      ),
                    ),
                    SwitchListTile(
                      secondary: const Icon(Icons.exit_to_app),
                      title: Text(l10n.backupOnExit),
                      subtitle: Text(l10n.createBackupWhenClosingApp),
                      value: localSettings.backupOnExit,
                      onChanged: (value) {
                        ref
                            .read(backupSettingsProvider.notifier)
                            .setBackupOnExit(value);
                      },
                    ),
                    if (localSettings.lastAutoBackup != null)
                      ListTile(
                        leading: const Icon(Icons.access_time,
                            color: AppTheme.textMuted),
                        title: Text(l10n.lastAutoBackup),
                        subtitle: Text(_formatDateTime(
                            context, localSettings.lastAutoBackup!)),
                      ),
                  ],
                ),

                const SizedBox(height: 16),

                // Encrypted local backup section
                _buildSection(
                  context: context,
                  title: 'Encrypted File Backup (.ntb.enc)',
                  children: [
                    ListTile(
                      leading: const Icon(
                        Icons.enhanced_encryption_rounded,
                        color: AppTheme.accentColor,
                      ),
                      title: const Text('Export Encrypted Backup (.ntb.enc)'),
                      subtitle: const Text(
                        'Passphrase-encrypted AES-256-GCM database backup file',
                      ),
                      trailing: ElevatedButton.icon(
                        icon: const Icon(Icons.lock_outline, size: 18),
                        label: const Text('Export'),
                        onPressed: () =>
                            _exportEncryptedLocalBackup(context, ref),
                      ),
                    ),
                    ListTile(
                      leading: const Icon(
                        Icons.restore_page_rounded,
                        color: AppTheme.accentColor,
                      ),
                      title: const Text('Import Encrypted Backup (.ntb.enc)'),
                      subtitle: const Text(
                        'Decrypt and restore a passphrase-protected backup file',
                      ),
                      trailing: ElevatedButton.icon(
                        icon: const Icon(Icons.lock_open, size: 18),
                        label: const Text('Import'),
                        onPressed: () =>
                            _importEncryptedLocalBackup(context, ref),
                      ),
                    ),
                  ],
                ),

                const SizedBox(height: 16),

                // Google Drive section
                _buildSection(
                  context: context,
                  title: 'Google Drive',
                  children: [
                    if (_isAutoLoggingIn)
                      ListTile(
                        leading: const SizedBox(
                          width: 24,
                          height: 24,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        ),
                        title: Text(l10n.connectingGoogleDrive),
                      )
                    else if (!isGoogleDriveSignedIn) ...[
                      ListTile(
                        leading: const Icon(Icons.login, color: Colors.blue),
                        title: Text(l10n.signInToGoogleDrive),
                        subtitle: Text(l10n.signInToGoogleDriveDescription),
                        trailing: ElevatedButton.icon(
                          icon: const Icon(Icons.login, size: 18),
                          label: Text(l10n.signIn),
                          onPressed: () => _signInToGoogleDrive(context, ref),
                        ),
                      ),
                    ] else ...[
                      // User info
                      Builder(
                        builder: (context) {
                          final userInfo = ref.watch(googleDriveUserProvider);
                          return ListTile(
                            leading: userInfo['photoUrl'] != null
                                ? CircleAvatar(
                                    backgroundImage:
                                        SafeNetworkImageProvider(userInfo['photoUrl']!),
                                  )
                                : const CircleAvatar(child: Icon(Icons.person)),
                            title:
                                Text(userInfo['displayName'] ?? 'Google User'),
                            subtitle: Text(userInfo['email'] ?? ''),
                            trailing: TextButton(
                              onPressed: () => _signOutFromGoogleDrive(ref),
                              child: Text(l10n.signOut),
                            ),
                          );
                        },
                      ),
                      // Backup button
                      ListTile(
                        leading:
                            const Icon(Icons.cloud_upload, color: Colors.green),
                        title: Text(l10n.backupToGoogleDrive),
                        subtitle: cloudSettings.lastGoogleDriveSync != null
                            ? Text(l10n.lastSync(_formatDateTime(
                                context, cloudSettings.lastGoogleDriveSync!)))
                            : Text(l10n.neverSynced),
                        trailing: ElevatedButton.icon(
                          icon: const Icon(Icons.backup, size: 18),
                          label: Text(l10n.backup),
                          onPressed: () => _backupToGoogleDrive(context, ref),
                        ),
                      ),
                      // Google Drive backups list
                      googleDriveBackupsAsync.when(
                        loading: () => const Padding(
                          padding: EdgeInsets.all(16),
                          child: Center(child: CircularProgressIndicator()),
                        ),
                        error: (error, _) => Padding(
                          padding: const EdgeInsets.all(16),
                          child: Center(
                            child: Text('${l10n.error}: $error',
                                style: const TextStyle(color: Colors.red)),
                          ),
                        ),
                        data: (backups) {
                          if (backups.isEmpty) {
                            return Padding(
                              padding: const EdgeInsets.all(16),
                              child: Center(
                                child: Text(
                                  l10n.noCloudBackups,
                                  style: const TextStyle(
                                      color: AppTheme.textMuted),
                                ),
                              ),
                            );
                          }
                          return Column(
                            children: backups
                                .take(3)
                                .map((backup) => _GoogleDriveBackupTile(
                                      backup: backup,
                                      onRestore: () =>
                                          _showGoogleDriveRestoreDialog(
                                              context, ref, backup),
                                      onDelete: () =>
                                          _confirmDeleteGoogleDriveBackup(
                                              context, ref, backup),
                                    ))
                                .toList(),
                          );
                        },
                      ),
                    ],
                  ],
                ),

                const SizedBox(height: 16),

                // iCloud section (iOS/macOS only)
                if (Platform.isIOS || Platform.isMacOS)
                  _buildSection(
                    context: context,
                    title: 'iCloud',
                    children: [
                      iCloudAvailable.when(
                        loading: () => ListTile(
                          leading: const SizedBox(
                            width: 24,
                            height: 24,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          ),
                          title: Text(l10n.checkingICloud),
                        ),
                        error: (_, __) => ListTile(
                          leading: const Icon(Icons.error, color: Colors.red),
                          title: Text(l10n.iCloudNotAvailable),
                          subtitle: Text(l10n.iCloudNotAvailableDescription),
                        ),
                        data: (available) {
                          if (!available) {
                            return ListTile(
                              leading: const Icon(Icons.cloud_off,
                                  color: AppTheme.textMuted),
                              title: Text(l10n.iCloudNotAvailable),
                              subtitle:
                                  Text(l10n.iCloudNotAvailableDescription),
                            );
                          }

                          return Column(
                            children: [
                              SwitchListTile(
                                title: Text(l10n.enableICloudBackup),
                                subtitle:
                                    Text(l10n.enableICloudBackupDescription),
                                value: cloudSettings.iCloudEnabled,
                                onChanged: (value) {
                                  ref
                                      .read(
                                          cloudBackupSettingsProvider.notifier)
                                      .setICloudEnabled(value);
                                },
                              ),
                              ListTile(
                                leading: const Icon(Icons.cloud_upload,
                                    color: Colors.blue),
                                title: Text(l10n.backupToICloud),
                                subtitle: cloudSettings.lastICloudSync != null
                                    ? Text(l10n.lastSync(_formatDateTime(
                                        context,
                                        cloudSettings.lastICloudSync!)))
                                    : Text(l10n.neverSynced),
                                trailing: ElevatedButton.icon(
                                  icon: const Icon(Icons.backup, size: 18),
                                  label: Text(l10n.backup),
                                  onPressed: () =>
                                      _backupToICloud(context, ref),
                                ),
                              ),
                              // iCloud backups list
                              iCloudBackupsAsync.when(
                                loading: () => const Padding(
                                  padding: EdgeInsets.all(16),
                                  child: Center(
                                      child: CircularProgressIndicator()),
                                ),
                                error: (error, _) => Padding(
                                  padding: const EdgeInsets.all(16),
                                  child: Center(
                                    child: Text('${l10n.error}: $error',
                                        style:
                                            const TextStyle(color: Colors.red)),
                                  ),
                                ),
                                data: (backups) {
                                  if (backups.isEmpty) {
                                    return Padding(
                                      padding: const EdgeInsets.all(16),
                                      child: Center(
                                        child: Text(
                                          l10n.noCloudBackups,
                                          style: const TextStyle(
                                              color: AppTheme.textMuted),
                                        ),
                                      ),
                                    );
                                  }
                                  return Column(
                                    children: backups
                                        .take(3)
                                        .map((backup) => _CloudBackupTile(
                                              backup: backup,
                                              onRestore: () =>
                                                  _showRestoreDialog(
                                                      context, ref, backup),
                                              onDelete: () =>
                                                  _confirmDeleteCloudBackup(
                                                      context, ref, backup),
                                            ))
                                        .toList(),
                                  );
                                },
                              ),
                            ],
                          );
                        },
                      ),
                    ],
                  ),

                if (Platform.isIOS || Platform.isMacOS)
                  const SizedBox(height: 16),

                // Local backup storage info
                _buildSection(
                  context: context,
                  title: l10n.storage,
                  children: [
                    ListTile(
                      leading: const Icon(Icons.storage,
                          color: AppTheme.accentColor),
                      title: Text(l10n.totalBackupSize),
                      subtitle: totalSizeAsync.when(
                        loading: () => Text(l10n.calculating),
                        error: (_, __) => Text(l10n.error),
                        data: (size) =>
                            Text(BackupService.instance.formatFileSize(size)),
                      ),
                    ),
                  ],
                ),

                const SizedBox(height: 16),

                // Retention settings
                _buildSection(
                  context: context,
                  title: l10n.retention,
                  children: [
                    ListTile(
                      title: Text(l10n.maxChatBackups),
                      subtitle: Text(l10n
                          .keepUpToChatBackups(localSettings.maxChatBackups)),
                      trailing: SizedBox(
                        width: 80,
                        child: TextField(
                          controller: TextEditingController(
                              text: localSettings.maxChatBackups.toString()),
                          keyboardType: TextInputType.number,
                          textAlign: TextAlign.center,
                          decoration: const InputDecoration(
                            border: OutlineInputBorder(),
                            contentPadding: EdgeInsets.symmetric(
                                horizontal: 8, vertical: 8),
                          ),
                          onSubmitted: (value) {
                            final num = int.tryParse(value);
                            if (num != null && num > 0) {
                              ref
                                  .read(backupSettingsProvider.notifier)
                                  .setMaxChatBackups(num);
                            }
                          },
                        ),
                      ),
                    ),
                    ListTile(
                      title: Text(l10n.maxFullBackups),
                      subtitle: Text(l10n
                          .keepUpToFullBackups(localSettings.maxFullBackups)),
                      trailing: SizedBox(
                        width: 80,
                        child: TextField(
                          controller: TextEditingController(
                              text: localSettings.maxFullBackups.toString()),
                          keyboardType: TextInputType.number,
                          textAlign: TextAlign.center,
                          decoration: const InputDecoration(
                            border: OutlineInputBorder(),
                            contentPadding: EdgeInsets.symmetric(
                                horizontal: 8, vertical: 8),
                          ),
                          onSubmitted: (value) {
                            final num = int.tryParse(value);
                            if (num != null && num > 0) {
                              ref
                                  .read(backupSettingsProvider.notifier)
                                  .setMaxFullBackups(num);
                            }
                          },
                        ),
                      ),
                    ),
                    ListTile(
                      leading: const Icon(Icons.cleaning_services),
                      title: Text(l10n.cleanupOldBackups),
                      subtitle: Text(l10n.deleteBackupsExceedingLimits),
                      trailing: ElevatedButton(
                        onPressed: () async {
                          final deleted = await ref
                              .read(backupOperationProvider.notifier)
                              .cleanupOldBackups();
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              SnackBar(
                                  content:
                                      Text(l10n.deletedOldBackups(deleted))),
                            );
                          }
                        },
                        child: Text(l10n.cleanup),
                      ),
                    ),
                  ],
                ),

                const SizedBox(height: 16),

                // Local Chat backups
                _buildSection(
                  context: context,
                  title: l10n.chatBackups,
                  children: [
                    chatBackupsAsync.when(
                      loading: () => const Padding(
                        padding: EdgeInsets.all(32),
                        child: Center(child: CircularProgressIndicator()),
                      ),
                      error: (error, _) => Padding(
                        padding: const EdgeInsets.all(32),
                        child: Center(
                          child: Text('${l10n.error}: $error',
                              style: const TextStyle(color: Colors.red)),
                        ),
                      ),
                      data: (backups) {
                        if (backups.isEmpty) {
                          return Padding(
                            padding: const EdgeInsets.all(32),
                            child: Center(
                              child: Column(
                                children: [
                                  const Icon(Icons.backup,
                                      size: 48, color: AppTheme.textMuted),
                                  const SizedBox(height: 16),
                                  Text(
                                    l10n.noChatBackups,
                                    style: const TextStyle(
                                        color: AppTheme.textMuted),
                                  ),
                                ],
                              ),
                            ),
                          );
                        }
                        return Column(
                          children: backups
                              .take(10)
                              .map((backup) => _BackupTile(
                                    backup: backup,
                                    onView: () =>
                                        _viewBackup(context, ref, backup),
                                    onDelete: () => _confirmDeleteBackup(
                                        context, ref, backup),
                                  ))
                              .toList(),
                        );
                      },
                    ),
                    if (chatBackupsAsync.valueOrNull?.isNotEmpty == true &&
                        chatBackupsAsync.valueOrNull!.length > 10)
                      TextButton(
                        onPressed: () =>
                            _showAllBackups(context, ref, BackupType.chat),
                        child: Text(l10n.viewAllBackups(
                            chatBackupsAsync.valueOrNull!.length)),
                      ),
                  ],
                ),

                const SizedBox(height: 16),

                // Local Full backups
                _buildSection(
                  context: context,
                  title: l10n.fullBackups,
                  children: [
                    fullBackupsAsync.when(
                      loading: () => const Padding(
                        padding: EdgeInsets.all(32),
                        child: Center(child: CircularProgressIndicator()),
                      ),
                      error: (error, _) => Padding(
                        padding: const EdgeInsets.all(32),
                        child: Center(
                          child: Text('${l10n.error}: $error',
                              style: const TextStyle(color: Colors.red)),
                        ),
                      ),
                      data: (backups) {
                        if (backups.isEmpty) {
                          return Padding(
                            padding: const EdgeInsets.all(32),
                            child: Center(
                              child: Column(
                                children: [
                                  const Icon(Icons.backup,
                                      size: 48, color: AppTheme.textMuted),
                                  const SizedBox(height: 16),
                                  Text(
                                    l10n.noFullBackups,
                                    style: const TextStyle(
                                        color: AppTheme.textMuted),
                                  ),
                                ],
                              ),
                            ),
                          );
                        }
                        return Column(
                          children: backups
                              .map((backup) => _BackupTile(
                                    backup: backup,
                                    onView: () =>
                                        _viewBackup(context, ref, backup),
                                    onDelete: () => _confirmDeleteBackup(
                                        context, ref, backup),
                                  ))
                              .toList(),
                        );
                      },
                    ),
                  ],
                ),

                const SizedBox(height: 16),

                // Restore settings
                _buildSection(
                  context: context,
                  title: l10n.restoreSettings,
                  children: [
                    ListTile(
                      title: Text(l10n.defaultRestoreMode),
                      subtitle: Text(_restoreModeDescription(
                        cloudSettings.defaultRestoreMode,
                        l10n,
                      )),
                      trailing: DropdownButton<RestoreMode>(
                        value: cloudSettings.defaultRestoreMode,
                        onChanged: (value) {
                          if (value != null) {
                            ref
                                .read(cloudBackupSettingsProvider.notifier)
                                .setDefaultRestoreMode(value);
                          }
                        },
                        items: RestoreMode.values.map((mode) {
                          return DropdownMenuItem(
                            value: mode,
                            child: Text(_restoreModeName(mode, l10n)),
                          );
                        }).toList(),
                      ),
                    ),
                  ],
                ),

                const SizedBox(height: 16),

                // Info section
                _buildSection(
                  context: context,
                  title: l10n.information,
                  children: [
                    ListTile(
                      leading: const Icon(Icons.info_outline,
                          color: AppTheme.accentColor),
                      title: Text(l10n.aboutBackups),
                      subtitle: Text(l10n.aboutBackupsDescription),
                    ),
                    ListTile(
                      leading:
                          const Icon(Icons.folder, color: AppTheme.textMuted),
                      title: Text(l10n.backupLocation),
                      subtitle: const Text('Documents/NativeTavern/backups/'),
                    ),
                  ],
                ),

                // Error display
                if (_encryptedOperationError != null ||
                    localOperationState.error != null ||
                    cloudOperationState.error != null) ...[
                  const SizedBox(height: 16),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: Colors.red.withValues(alpha: 0.1),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: Colors.red),
                    ),
                    child: Row(
                      children: [
                        const Icon(Icons.error, color: Colors.red),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            _encryptedOperationError ??
                                localOperationState.error ??
                                cloudOperationState.error!,
                            style: const TextStyle(color: Colors.red),
                          ),
                        ),
                        IconButton(
                          icon: const Icon(Icons.close, color: Colors.red),
                          onPressed: () {
                            setState(() => _encryptedOperationError = null);
                            ref
                                .read(backupOperationProvider.notifier)
                                .clearError();
                            ref
                                .read(cloudBackupOperationProvider.notifier)
                                .clearError();
                          },
                        ),
                      ],
                    ),
                  ),
                ],
              ],
            ),
    );
  }

  Widget _buildSection({
    required BuildContext context,
    required String title,
    required List<Widget> children,
  }) {
    return Card(
      color: AppTheme.darkCard,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
            child: Text(
              title,
              style: const TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.bold,
                color: AppTheme.accentColor,
              ),
            ),
          ),
          ...children,
        ],
      ),
    );
  }

  String _formatDateTime(BuildContext context, DateTime dateTime) {
    final l10n = AppLocalizations.of(context);
    final now = DateTime.now();
    final diff = now.difference(dateTime);

    if (diff.inMinutes < 1) return l10n.justNow;
    if (diff.inHours < 1) return l10n.minutesAgo(diff.inMinutes);
    if (diff.inDays < 1) return l10n.hoursAgo(diff.inHours);
    if (diff.inDays < 7) return l10n.daysAgo(diff.inDays);

    return '${dateTime.month}/${dateTime.day}/${dateTime.year}';
  }

  void _viewBackup(
      BuildContext context, WidgetRef ref, BackupInfo backup) async {
    final service = ref.read(backupServiceProvider);

    try {
      if (backup.type == BackupType.chat) {
        final data = await service.readChatBackup(backup.path);
        if (context.mounted) {
          _showBackupContent(context, backup, data.messages);
        }
      } else {
        final data = await service.readFullBackup(backup.path);
        if (context.mounted) {
          _showBackupContent(context, backup, [data]);
        }
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
              content: Text(AppLocalizations.of(context)
                  .errorReadingBackup(e.toString()))),
        );
      }
    }
  }

  void _showBackupContent(
      BuildContext context, BackupInfo backup, List<dynamic> content) {
    final encoder = JsonEncoder.withIndent('  ');
    final jsonContent = encoder.convert(content);

    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(backup.name),
        content: SizedBox(
          width: double.maxFinite,
          height: 400,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Container(
                padding: const EdgeInsets.all(8),
                margin: const EdgeInsets.only(bottom: 8),
                decoration: BoxDecoration(
                  color: Colors.amber.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: Colors.amber.withValues(alpha: 0.5)),
                ),
                child: const Text(
                  'Clipboard export is disabled to prevent leaking chat data to '
                  'other apps. Use Encrypted File Backup (.ntb.enc) to export safely.',
                  style: TextStyle(fontSize: 11),
                ),
              ),
              Expanded(
                child: SingleChildScrollView(
                  child: Text(
                    jsonContent,
                    style:
                        const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(AppLocalizations.of(context).close),
          ),
        ],
      ),
    );
  }

  void _confirmDeleteBackup(
      BuildContext context, WidgetRef ref, BackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.deleteBackup),
        content: Text(l10n.deleteBackupConfirmation(backup.name)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(l10n.cancel),
          ),
          ElevatedButton(
            onPressed: () async {
              Navigator.pop(context);
              if (backup.type == BackupType.chat) {
                await ref
                    .read(backupOperationProvider.notifier)
                    .deleteChatBackup(backup.path);
              } else {
                await ref
                    .read(backupOperationProvider.notifier)
                    .deleteFullBackup(backup.path);
              }
            },
            style: ElevatedButton.styleFrom(backgroundColor: Colors.red),
            child: Text(l10n.delete),
          ),
        ],
      ),
    );
  }

  void _showAllBackups(BuildContext context, WidgetRef ref, BackupType type) {
    final l10n = AppLocalizations.of(context);
    final backupsAsync = type == BackupType.chat
        ? ref.read(chatBackupsProvider)
        : ref.read(fullBackupsProvider);

    backupsAsync.whenData((backups) {
      showModalBottomSheet(
        context: context,
        isScrollControlled: true,
        backgroundColor: AppTheme.darkCard,
        builder: (context) => DraggableScrollableSheet(
          initialChildSize: 0.7,
          minChildSize: 0.5,
          maxChildSize: 0.95,
          expand: false,
          builder: (context, scrollController) => Column(
            children: [
              Container(
                margin: const EdgeInsets.symmetric(vertical: 8),
                width: 40,
                height: 4,
                decoration: BoxDecoration(
                  color: AppTheme.textMuted,
                  borderRadius: BorderRadius.circular(2),
                ),
              ),
              Padding(
                padding: const EdgeInsets.all(16),
                child: Text(
                  '${type == BackupType.chat ? l10n.chatBackups : l10n.fullBackups} (${backups.length})',
                  style: const TextStyle(
                    fontSize: 18,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              const Divider(),
              Expanded(
                child: ListView.builder(
                  controller: scrollController,
                  itemCount: backups.length,
                  itemBuilder: (context, index) {
                    final backup = backups[index];
                    return _BackupTile(
                      backup: backup,
                      onView: () {
                        Navigator.pop(context);
                        _viewBackup(context, ref, backup);
                      },
                      onDelete: () {
                        Navigator.pop(context);
                        _confirmDeleteBackup(context, ref, backup);
                      },
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      );
    });
  }

  // ============ Encrypted Local Backup Methods ============

  Future<String?> _promptCreateBackupPassphrase(
    BuildContext context, {
    required String title,
  }) {
    final vaultController = ref.read(vaultControllerProvider);
    return showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => _BackupPassphraseCreateDialog(
        title: title,
        vaultController: vaultController,
      ),
    );
  }

  Future<void> _exportEncryptedLocalBackup(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final passphrase = await _promptCreateBackupPassphrase(
      context,
      title: 'Encrypt Local Backup',
    );
    if (passphrase == null || passphrase.isEmpty || !mounted) return;

    setState(() {
      _isEncryptedBackupBusy = true;
      _encryptedOperationStatus = 'Encrypting backup...';
      _encryptedOperationError = null;
    });

    try {
      final db = ref.read(databaseProvider);
      final dbBackupService = DatabaseBackupService(db);
      final envelope = await dbBackupService.exportEncryptedBackup(passphrase);
      final stamp = DateFormat('yyyy-MM-dd_HH-mm-ss').format(DateTime.now());
      final fileName = 'Sanctum_backup_$stamp.ntb.enc';
      final bytes = Uint8List.fromList(utf8.encode(envelope));

      final savedPath = await FilePicker.platform.saveFile(
        dialogTitle: 'Save Encrypted Backup (.ntb.enc)',
        fileName: fileName,
        type: FileType.any,
        bytes: bytes,
      );
      if (savedPath != null && !Platform.isAndroid && !Platform.isIOS) {
        await File(savedPath).writeAsString(envelope, flush: true);
      }

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              savedPath == null
                  ? 'Encrypted backup export cancelled.'
                  : 'Encrypted backup saved successfully.',
            ),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        setState(() => _encryptedOperationError = e.toString());
      }
    } finally {
      if (mounted) {
        setState(() {
          _isEncryptedBackupBusy = false;
          _encryptedOperationStatus = null;
        });
      }
    }
  }

  Future<bool> _confirmRestoreSecurityPreview(
    BuildContext context,
    DatabaseBackupService dbBackupService,
    Map<String, dynamic> backupData,
  ) async {
    final preview = await dbBackupService.previewImportSecurityDiff(
      backupData,
      allowEndpointImport: false,
    );
    if (!preview.hasSecurityNotices || !context.mounted) return true;

    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: const Row(
          children: [
            Icon(Icons.shield_outlined, color: AppTheme.accentColor),
            SizedBox(width: 8),
            Expanded(child: Text('Restore Security Summary')),
          ],
        ),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'To protect your device and Venice E2EE settings, the following '
                'items in this backup will be kept at local/safe values or skipped:',
                style: TextStyle(fontSize: 13),
              ),
              const SizedBox(height: 12),
              ...preview.summaryLines.map(
                (line) => Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text('• ', style: TextStyle(fontWeight: FontWeight.bold)),
                      Expanded(
                        child: Text(
                          line,
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: Text(AppLocalizations.of(dialogContext).cancel),
          ),
          ElevatedButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('Continue Restore'),
          ),
        ],
      ),
    );
    return confirmed ?? false;
  }

  Future<void> _importEncryptedLocalBackup(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final picked = await FilePicker.platform.pickFiles(
      type: FileType.any,
      allowMultiple: false,
      withData: true,
      dialogTitle: 'Select Encrypted Backup (.ntb.enc)',
    );
    if (picked == null || picked.files.isEmpty || !mounted) return;

    final selected = picked.files.single;
    final String? content;
    try {
      if (selected.path != null) {
        final rawBytes = await BoundedZipReader.readFileWithCap(
          File(selected.path!),
          maxBytes: EncryptedBackupCrypto.maxJsonEnvelopeBytes,
          label: 'encrypted backup',
        );
        content = utf8.decode(rawBytes);
      } else if (selected.bytes != null) {
        if (selected.bytes!.length >
            EncryptedBackupCrypto.maxJsonEnvelopeBytes) {
          throw const FormatException('Backup file exceeds maximum size.');
        }
        content = utf8.decode(selected.bytes!);
      } else {
        content = null;
      }
    } catch (e) {
      if (mounted) {
        setState(() => _encryptedOperationError = e.toString());
      }
      return;
    }

    if (content == null || !mounted) return;
    if (!EncryptedBackupCrypto.isEncryptedBackupEnvelope(content)) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Selected file is not a valid Sanctum encrypted backup (.ntb.enc).',
          ),
        ),
      );
      return;
    }

    final settings = ref.read(cloudBackupSettingsProvider);
    showDialog<void>(
      context: context,
      builder: (dialogContext) => _RestoreDialog(
        backupName: selected.name,
        defaultMode: settings.defaultRestoreMode,
        requirePassphrase: true,
        onRestore: (mode, passphrase) async {
          Navigator.pop(dialogContext);
          setState(() {
            _isEncryptedBackupBusy = true;
            _encryptedOperationStatus = 'Decrypting and restoring backup...';
            _encryptedOperationError = null;
          });
          try {
            final db = ref.read(databaseProvider);
            final dbBackupService = DatabaseBackupService(db);
            final decryptedData = await EncryptedBackupCrypto.decryptJsonPayload(
              content!,
              passphrase,
            );
            if (!context.mounted) return;
            final approved = await _confirmRestoreSecurityPreview(
              context,
              dbBackupService,
              decryptedData,
            );
            if (!approved) return;
            final result = await dbBackupService.importData(
              data: decryptedData,
              mode: _convertToImportMode(mode),
            );
            if (mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  content: Text(
                    AppLocalizations.of(context).restoreComplete(
                      result.totalAdded,
                      result.totalUpdated,
                      result.totalSkipped,
                    ),
                  ),
                ),
              );
            }
          } catch (e) {
            if (mounted) {
              setState(() => _encryptedOperationError = e.toString());
            }
          } finally {
            if (mounted) {
              setState(() {
                _isEncryptedBackupBusy = false;
                _encryptedOperationStatus = null;
              });
            }
          }
        },
      ),
    );
  }

  // ============ Cloud Backup Methods ============

  void _backupToICloud(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    final passphrase = await _promptCreateBackupPassphrase(
      context,
      title: 'Encrypt iCloud Backup',
    );
    if (passphrase == null || passphrase.isEmpty || !mounted) return;

    setState(() {
      _isEncryptedBackupBusy = true;
      _encryptedOperationStatus = 'Encrypting and uploading to iCloud...';
      _encryptedOperationError = null;
    });

    final cloudService = ref.read(cloudBackupServiceProvider);
    CloudBackupArtifacts? artifacts;
    try {
      final db = ref.read(databaseProvider);
      final dbBackupService = DatabaseBackupService(db);
      final settings = ref.read(cloudBackupSettingsProvider);
      final data = await dbBackupService.exportAllData();
      artifacts = await cloudService.createCloudBackupArtifacts(
        data: data,
        provider: CloudProvider.iCloud,
        options: settings.backupOptions,
        encryptionPassphrase: passphrase,
        requireEncryption: true,
      );
      final uploaded = await cloudService.uploadToICloud(
        backupFile: artifacts.dataFile,
        mediaFile: artifacts.mediaFile,
      );
      if (uploaded != null) {
        ref.read(cloudBackupSettingsProvider.notifier).updateLastICloudSync();
        ref.invalidate(iCloudBackupsProvider);
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text(l10n.backupCreated)),
          );
        }
      }
    } catch (e) {
      if (mounted) {
        setState(() => _encryptedOperationError = e.toString());
      }
    } finally {
      if (artifacts != null) {
        await cloudService.cleanupArtifacts(artifacts);
      }
      if (mounted) {
        setState(() {
          _isEncryptedBackupBusy = false;
          _encryptedOperationStatus = null;
        });
      }
    }
  }

  void _showRestoreDialog(
      BuildContext context, WidgetRef ref, CloudBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    final settings = ref.read(cloudBackupSettingsProvider);

    showDialog(
      context: context,
      builder: (dialogContext) => _RestoreDialog(
        backupName: backup.name,
        defaultMode: settings.defaultRestoreMode,
        requirePassphrase: true,
        onRestore: (mode, passphrase) async {
          Navigator.pop(dialogContext);

          setState(() {
            _isEncryptedBackupBusy = true;
            _encryptedOperationStatus = 'Downloading and decrypting backup...';
            _encryptedOperationError = null;
          });

          try {
            final db = ref.read(databaseProvider);
            final dbBackupService = DatabaseBackupService(db);
            final cloudService = ref.read(cloudBackupServiceProvider);
            final importMode = _convertToImportMode(mode);
            var backupData = await cloudService.downloadFromICloud(
              backup: backup,
              decryptionPassphrase: passphrase,
              restoreMedia: false,
            );
            if (!context.mounted) return;
            final approved = await _confirmRestoreSecurityPreview(
              context,
              dbBackupService,
              backupData,
            );
            if (!approved) return;
            backupData = await cloudService.restoreTextStateSafely(
              backupData,
              mode: importMode,
            );
            backupData = await cloudService.restoreICloudMediaIfPresent(
              backup: backup,
              backupPackage: backupData,
              decryptionPassphrase: passphrase,
            );
            final actualData =
                backupData['data'] as Map<String, dynamic>? ?? backupData;
            final result = await dbBackupService.importData(
              data: actualData,
              mode: importMode,
            );

            if (mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  content: Text(l10n.restoreComplete(
                    result.totalAdded,
                    result.totalUpdated,
                    result.totalSkipped,
                  )),
                ),
              );
            }
          } catch (e) {
            if (mounted) {
              setState(() => _encryptedOperationError = e.toString());
            }
          } finally {
            if (mounted) {
              setState(() {
                _isEncryptedBackupBusy = false;
                _encryptedOperationStatus = null;
              });
            }
          }
        },
      ),
    );
  }

  void _confirmDeleteCloudBackup(
      BuildContext context, WidgetRef ref, CloudBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.deleteBackup),
        content: Text(l10n.deleteBackupConfirmation(backup.name)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(l10n.cancel),
          ),
          ElevatedButton(
            onPressed: () async {
              Navigator.pop(context);
              await ref
                  .read(cloudBackupOperationProvider.notifier)
                  .deleteICloudBackup(backup);
            },
            style: ElevatedButton.styleFrom(backgroundColor: Colors.red),
            child: Text(l10n.delete),
          ),
        ],
      ),
    );
  }

  // ============ Google Drive Methods ============

  void _signInToGoogleDrive(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    final success = await ref
        .read(cloudBackupOperationProvider.notifier)
        .signInToGoogleDrive();

    if (success && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(l10n.signedInSuccessfully)),
      );
    }
  }

  void _signOutFromGoogleDrive(WidgetRef ref) async {
    await ref
        .read(cloudBackupOperationProvider.notifier)
        .signOutFromGoogleDrive();
  }

  void _backupToGoogleDrive(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    final passphrase = await _promptCreateBackupPassphrase(
      context,
      title: 'Encrypt Google Drive Backup',
    );
    if (passphrase == null || passphrase.isEmpty || !mounted) return;

    setState(() {
      _isEncryptedBackupBusy = true;
      _encryptedOperationStatus = 'Encrypting and uploading to Google Drive...';
      _encryptedOperationError = null;
    });

    final cloudService = ref.read(cloudBackupServiceProvider);
    final googleDriveService = ref.read(googleDriveServiceProvider);
    CloudBackupArtifacts? artifacts;
    try {
      final db = ref.read(databaseProvider);
      final dbBackupService = DatabaseBackupService(db);
      final settings = ref.read(cloudBackupSettingsProvider);
      final data = await dbBackupService.exportAllData();
      artifacts = await cloudService.createCloudBackupArtifacts(
        data: data,
        provider: CloudProvider.googleDrive,
        options: settings.backupOptions,
        encryptionPassphrase: passphrase,
        requireEncryption: true,
      );
      final uploaded = await googleDriveService.uploadBackupFiles(
        dataFile: artifacts.dataFile,
        mediaFile: artifacts.mediaFile,
      );
      if (uploaded == null) {
        throw Exception('Failed to upload encrypted backup to Google Drive.');
      }
      ref
          .read(cloudBackupSettingsProvider.notifier)
          .updateLastGoogleDriveSync();
      ref.invalidate(googleDriveBackupsProvider);

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.backupCreated)),
        );
      }
    } catch (e) {
      if (mounted) {
        setState(() => _encryptedOperationError = e.toString());
      }
    } finally {
      if (artifacts != null) {
        await cloudService.cleanupArtifacts(artifacts);
      }
      if (mounted) {
        setState(() {
          _isEncryptedBackupBusy = false;
          _encryptedOperationStatus = null;
        });
      }
    }
  }

  void _showGoogleDriveRestoreDialog(
      BuildContext context, WidgetRef ref, GoogleDriveBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    final settings = ref.read(cloudBackupSettingsProvider);

    showDialog(
      context: context,
      builder: (dialogContext) => _RestoreDialog(
        backupName: backup.name,
        defaultMode: settings.defaultRestoreMode,
        requirePassphrase: true,
        onRestore: (mode, passphrase) async {
          Navigator.pop(dialogContext);

          setState(() {
            _isEncryptedBackupBusy = true;
            _encryptedOperationStatus =
                'Downloading and decrypting Google Drive backup...';
            _encryptedOperationError = null;
          });

          try {
            final db = ref.read(databaseProvider);
            final dbBackupService = DatabaseBackupService(db);
            final cloudService = ref.read(cloudBackupServiceProvider);
            final googleDriveService = ref.read(googleDriveServiceProvider);

            final rawPackage = await googleDriveService.downloadBackup(
              fileId: backup.id,
            );
            if (rawPackage == null) {
              throw Exception('Failed to download backup from Google Drive.');
            }
            var backupData = await cloudService.decryptBackupPackageIfNeeded(
              rawPackage,
              passphrase: passphrase,
            );
            if (!context.mounted) return;
            final approved = await _confirmRestoreSecurityPreview(
              context,
              dbBackupService,
              backupData,
            );
            if (!approved) return;
            final importMode = _convertToImportMode(mode);
            backupData = await cloudService.restoreTextStateSafely(
              backupData,
              mode: importMode,
            );

            final media = backupData['media'];
            if (media is Map && media['fileName'] is String) {
              final mediaBytes =
                  await googleDriveService.downloadCompanionMedia(
                backupFileId: backup.id,
                fileName: media['fileName'] as String,
              );
              if (mediaBytes != null) {
                final outcome = await cloudService.restoreMediaBytesSafely(
                  backupPackage: backupData,
                  bytes: mediaBytes,
                  decryptionPassphrase: passphrase,
                );
                backupData = outcome.backupPackage;
              }
            }

            final actualData =
                backupData['data'] as Map<String, dynamic>? ?? backupData;
            final result = await dbBackupService.importData(
              data: actualData,
              mode: importMode,
            );

            if (mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  content: Text(l10n.restoreComplete(
                    result.totalAdded,
                    result.totalUpdated,
                    result.totalSkipped,
                  )),
                ),
              );
            }
          } catch (e) {
            if (mounted) {
              setState(() => _encryptedOperationError = e.toString());
            }
          } finally {
            if (mounted) {
              setState(() {
                _isEncryptedBackupBusy = false;
                _encryptedOperationStatus = null;
              });
            }
          }
        },
      ),
    );
  }

  void _confirmDeleteGoogleDriveBackup(
      BuildContext context, WidgetRef ref, GoogleDriveBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.deleteBackup),
        content: Text(l10n.deleteBackupConfirmation(backup.name)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(l10n.cancel),
          ),
          ElevatedButton(
            onPressed: () async {
              Navigator.pop(context);
              await ref
                  .read(cloudBackupOperationProvider.notifier)
                  .deleteGoogleDriveBackup(backup.id);
            },
            style: ElevatedButton.styleFrom(backgroundColor: Colors.red),
            child: Text(l10n.delete),
          ),
        ],
      ),
    );
  }

  /// Convert cloud RestoreMode to database ImportMode
  ImportMode _convertToImportMode(RestoreMode mode) {
    switch (mode) {
      case RestoreMode.replace:
        return ImportMode.replace;
      case RestoreMode.merge:
        return ImportMode.merge;
      case RestoreMode.addNewOnly:
        return ImportMode.addNewOnly;
    }
  }
}

/// Tile for displaying a backup
class _BackupTile extends StatelessWidget {
  final BackupInfo backup;
  final VoidCallback onView;
  final VoidCallback onDelete;

  const _BackupTile({
    required this.backup,
    required this.onView,
    required this.onDelete,
  });

  @override
  Widget build(BuildContext context) {
    return ListTile(
      leading: Icon(
        backup.type == BackupType.chat ? Icons.chat : Icons.backup,
        color: backup.type == BackupType.chat ? Colors.blue : Colors.green,
      ),
      title: Text(
        backup.characterName ?? backup.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      subtitle: Text(
        '${backup.formattedSize} • ${backup.formattedDate}',
        style: const TextStyle(fontSize: 12, color: AppTheme.textMuted),
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          IconButton(
            icon: const Icon(Icons.visibility, size: 20),
            onPressed: onView,
            tooltip: AppLocalizations.of(context).view,
          ),
          IconButton(
            icon: const Icon(Icons.delete, size: 20, color: Colors.red),
            onPressed: onDelete,
            tooltip: AppLocalizations.of(context).delete,
          ),
        ],
      ),
      onTap: onView,
    );
  }
}

/// Tile for displaying a cloud backup
class _CloudBackupTile extends StatelessWidget {
  final CloudBackupInfo backup;
  final VoidCallback onRestore;
  final VoidCallback onDelete;

  const _CloudBackupTile({
    required this.backup,
    required this.onRestore,
    required this.onDelete,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return ListTile(
      leading: Icon(
        backup.provider == CloudProvider.iCloud ? Icons.cloud : Icons.folder,
        color: backup.provider == CloudProvider.iCloud
            ? Colors.blue
            : Colors.orange,
      ),
      title: Text(
        backup.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      subtitle: Text(
        '${CloudBackupService.instance.formatFileSize(backup.size)} • ${_formatDate(backup.createdAt)}',
        style: const TextStyle(fontSize: 12, color: AppTheme.textMuted),
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          IconButton(
            icon: const Icon(Icons.restore, size: 20),
            onPressed: onRestore,
            tooltip: l10n.restoreBackup,
          ),
          IconButton(
            icon: const Icon(Icons.delete, size: 20, color: Colors.red),
            onPressed: onDelete,
            tooltip: l10n.delete,
          ),
        ],
      ),
      onTap: onRestore,
    );
  }

  String _formatDate(DateTime date) {
    final now = DateTime.now();
    final diff = now.difference(date);

    if (diff.inMinutes < 1) return 'Just now';
    if (diff.inHours < 1) return '${diff.inMinutes}m ago';
    if (diff.inDays < 1) return '${diff.inHours}h ago';
    if (diff.inDays < 7) return '${diff.inDays}d ago';

    return '${date.month}/${date.day}/${date.year}';
  }
}

/// Tile for displaying a Google Drive backup
class _GoogleDriveBackupTile extends StatelessWidget {
  final GoogleDriveBackupInfo backup;
  final VoidCallback onRestore;
  final VoidCallback onDelete;

  const _GoogleDriveBackupTile({
    required this.backup,
    required this.onRestore,
    required this.onDelete,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return ListTile(
      leading: const Icon(Icons.cloud, color: Colors.green),
      title: Text(
        backup.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      subtitle: Text(
        '${CloudBackupService.instance.formatFileSize(backup.size)} • ${_formatDate(backup.createdAt)}',
        style: const TextStyle(fontSize: 12, color: AppTheme.textMuted),
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          IconButton(
            icon: const Icon(Icons.restore, size: 20),
            onPressed: onRestore,
            tooltip: l10n.restoreBackup,
          ),
          IconButton(
            icon: const Icon(Icons.delete, size: 20, color: Colors.red),
            onPressed: onDelete,
            tooltip: l10n.delete,
          ),
        ],
      ),
      onTap: onRestore,
    );
  }

  String _formatDate(DateTime date) {
    final now = DateTime.now();
    final diff = now.difference(date);

    if (diff.inMinutes < 1) return 'Just now';
    if (diff.inHours < 1) return '${diff.inMinutes}m ago';
    if (diff.inDays < 1) return '${diff.inHours}h ago';
    if (diff.inDays < 7) return '${diff.inDays}d ago';

    return '${date.month}/${date.day}/${date.year}';
  }
}

/// Dialog for setting and confirming a backup encryption passphrase.
class _BackupPassphraseCreateDialog extends StatefulWidget {
  final String title;
  final VaultController? vaultController;

  const _BackupPassphraseCreateDialog({
    required this.title,
    this.vaultController,
  });

  @override
  State<_BackupPassphraseCreateDialog> createState() =>
      _BackupPassphraseCreateDialogState();
}

class _BackupPassphraseCreateDialogState
    extends State<_BackupPassphraseCreateDialog> {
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
      return 'Passphrase must be at least $_effectiveMinLength characters.';
    }
    if (VaultKeyDerivation.evaluateStrength(_passphrase) ==
        PassphraseStrength.weak) {
      return 'Choose a stronger passphrase with mixed character types.';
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
            const Text(
              'All cloud and exported backups are encrypted with AES-256-GCM. '
              'Remember this passphrase — it is required to restore the backup.',
              style: TextStyle(fontSize: 12, color: AppTheme.textMuted),
            ),
            const SizedBox(height: 14),
            TextField(
              controller: _passphraseController,
              obscureText: _obscurePassphrase,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: 'Backup Passphrase',
                hintText: 'At least $_effectiveMinLength characters',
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
              controller: _confirmController,
              obscureText: _obscureConfirm,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: 'Confirm Backup Passphrase',
                errorText: _hasMismatch ? 'Passphrases do not match.' : null,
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
          onPressed: _canSubmit ? _handleSubmit : null,
          child: _isChecking
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : Text(l10n.backup),
        ),
      ],
    );
  }
}

/// Dialog for selecting restore mode and entering backup decryption passphrase
class _RestoreDialog extends ConsumerStatefulWidget {
  final String backupName;
  final RestoreMode defaultMode;
  final bool requirePassphrase;
  final void Function(RestoreMode mode, String passphrase) onRestore;

  const _RestoreDialog({
    required this.backupName,
    required this.defaultMode,
    this.requirePassphrase = true,
    required this.onRestore,
  });

  @override
  ConsumerState<_RestoreDialog> createState() => _RestoreDialogState();
}

class _RestoreDialogState extends ConsumerState<_RestoreDialog> {
  late RestoreMode _selectedMode;
  final TextEditingController _passphraseController = TextEditingController();
  bool _obscurePassphrase = true;

  @override
  void initState() {
    super.initState();
    _selectedMode = widget.defaultMode;
  }

  @override
  void dispose() {
    _passphraseController.clear();
    _passphraseController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final canSubmit =
        !widget.requirePassphrase || _passphraseController.text.isNotEmpty;

    return AlertDialog(
      title: Text(l10n.restoreBackup),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: _passphraseController,
              obscureText: _obscurePassphrase,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: 'Backup Passphrase',
                helperText: 'Required to decrypt this backup (plaintext backups are rejected)',
                prefixIcon: const Icon(Icons.lock_open_rounded),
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
            const SizedBox(height: 16),
            Text(l10n.selectRestoreMode),
            const SizedBox(height: 8),
            ...RestoreMode.values.map((mode) => RadioListTile<RestoreMode>(
                  title: Text(_restoreModeName(mode, l10n)),
                  subtitle: Text(_restoreModeDescription(mode, l10n)),
                  value: mode,
                  groupValue: _selectedMode,
                  onChanged: (value) {
                    if (value != null) {
                      setState(() => _selectedMode = value);
                    }
                  },
                )),
            const SizedBox(height: 16),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Colors.blueGrey.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(
                  color: AppTheme.accentColor.withValues(alpha: 0.45),
                ),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    Icons.shield_outlined,
                    color: AppTheme.accentColor,
                    size: 18,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Protected on restore: API keys, custom endpoints, active '
                      'provider & Venice E2EE protections, TOFU pins, consent '
                      'choices, remote image blocking, and prompt/MCP rules are '
                      'preserved locally.',
                      style: TextStyle(fontSize: 11),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Colors.orange.withValues(alpha: 0.1),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: Colors.orange),
              ),
              child: Row(
                children: [
                  const Icon(Icons.warning, color: Colors.orange, size: 20),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.restoreWarning,
                      style: const TextStyle(fontSize: 12),
                    ),
                  ),
                ],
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
          onPressed: canSubmit
              ? () => widget.onRestore(
                    _selectedMode,
                    _passphraseController.text,
                  )
              : null,
          child: Text(l10n.restore),
        ),
      ],
    );
  }
}
