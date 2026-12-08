import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/security/safe_network_image_provider.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/domain/services/cloud_backup_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/google_drive_service.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:native_tavern/presentation/providers/cloud_backup_providers.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/presentation/widgets/common/export_passphrase_dialogs.dart';

/// Screen for cloud backup settings (Google Drive & iCloud)
class CloudBackupScreen extends ConsumerWidget {
  const CloudBackupScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final settings = ref.watch(cloudBackupSettingsProvider);
    final operationState = ref.watch(cloudBackupOperationProvider);
    final iCloudAvailable = ref.watch(iCloudAvailableProvider);
    final iCloudBackupsAsync = ref.watch(iCloudBackupsProvider);
    final isGoogleDriveSignedIn = ref.watch(googleDriveSignedInProvider);
    final googleDriveBackupsAsync = ref.watch(googleDriveBackupsProvider);

    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.cloudBackup),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: l10n.refresh,
            onPressed: () {
              ref.invalidate(iCloudBackupsProvider);
              ref.invalidate(iCloudAvailableProvider);
            },
          ),
        ],
      ),
      body: operationState.isLoading
          ? Center(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  const CircularProgressIndicator(),
                  const SizedBox(height: 16),
                  Text(_operationStageLabel(l10n, operationState)),
                  if (operationState.progress != null) ...[
                    const SizedBox(height: 8),
                    SizedBox(
                      width: 200,
                      child: LinearProgressIndicator(
                        value: operationState.progress,
                        backgroundColor: AppTheme.darkCard,
                        valueColor: const AlwaysStoppedAnimation<Color>(
                            AppTheme.accentColor),
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      '${(operationState.progress! * 100).toInt()}%',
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
                // Cloud backup info
                _buildSection(
                  context: context,
                  title: l10n.cloudBackupInfo,
                  children: [
                    ListTile(
                      leading: const Icon(Icons.cloud_outlined,
                          color: AppTheme.accentColor),
                      title: Text(l10n.cloudBackupDescription),
                      subtitle: Text(l10n.cloudBackupSubtitle),
                    ),
                  ],
                ),

                const SizedBox(height: 16),

                _buildSection(
                  context: context,
                  title: l10n.backupContents,
                  children: [
                    CheckboxListTile(
                      value: true,
                      onChanged: null,
                      secondary: const Icon(Icons.description_outlined),
                      title: Text(l10n.allTextData),
                      subtitle: Text(l10n.allTextDataDescription),
                    ),
                    SwitchListTile(
                      value: settings.includeCharacterImages,
                      onChanged: ref
                          .read(cloudBackupSettingsProvider.notifier)
                          .setIncludeCharacterImages,
                      secondary: const Icon(Icons.account_box_outlined),
                      title: Text(l10n.characterCardImages),
                      subtitle: Text(l10n.characterCardImagesDescription),
                    ),
                    SwitchListTile(
                      value: settings.includeWorldInfoImages,
                      onChanged: ref
                          .read(cloudBackupSettingsProvider.notifier)
                          .setIncludeWorldInfoImages,
                      secondary: const Icon(Icons.public_outlined),
                      title: Text(l10n.worldBookImages),
                      subtitle: Text(l10n.worldBookImagesDescription),
                    ),
                    SwitchListTile(
                      value: settings.includeConversationImages,
                      onChanged: ref
                          .read(cloudBackupSettingsProvider.notifier)
                          .setIncludeConversationImages,
                      secondary: const Icon(Icons.photo_library_outlined),
                      title: Text(l10n.conversationImages),
                      subtitle: Text(l10n.conversationImagesDescription),
                    ),
                    SwitchListTile(
                      value: settings.includeBackgrounds,
                      onChanged: ref
                          .read(cloudBackupSettingsProvider.notifier)
                          .setIncludeBackgrounds,
                      secondary: const Icon(Icons.wallpaper_outlined),
                      title: Text(l10n.backgroundImages),
                      subtitle: Text(l10n.backgroundImagesDescription),
                    ),
                    SwitchListTile(
                      value: settings.includeLive2D,
                      onChanged: ref
                          .read(cloudBackupSettingsProvider.notifier)
                          .setIncludeLive2D,
                      secondary: const Icon(Icons.view_in_ar_outlined),
                      title: Text(l10n.live2DBackup),
                      subtitle: Text(l10n.live2DModelsBackupDescription),
                    ),
                    ListTile(
                      leading: const Icon(Icons.link_outlined),
                      title: Text(l10n.independentMediaBackup),
                      subtitle: Text(l10n.independentMediaBackupDescription),
                    ),
                  ],
                ),

                const SizedBox(height: 16),

                // iCloud section (iOS/macOS only)
                if (Platform.isIOS || Platform.isMacOS) ...[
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
                                value: settings.iCloudEnabled,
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
                                subtitle: settings.lastICloudSync != null
                                    ? Text(l10n.lastSync(_formatDateTime(
                                        context, settings.lastICloudSync!)))
                                    : Text(l10n.neverSynced),
                                trailing: ElevatedButton.icon(
                                  icon: const Icon(Icons.backup, size: 18),
                                  label: Text(l10n.backup),
                                  onPressed: () =>
                                      _backupToICloud(context, ref),
                                ),
                              ),
                            ],
                          );
                        },
                      ),
                    ],
                  ),

                  const SizedBox(height: 16),

                  // iCloud backups list
                  _buildSection(
                    context: context,
                    title: l10n.iCloudBackups,
                    children: [
                      iCloudBackupsAsync.when(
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
                                    const Icon(Icons.cloud_outlined,
                                        size: 48, color: AppTheme.textMuted),
                                    const SizedBox(height: 16),
                                    Text(
                                      l10n.noCloudBackups,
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
                                .map((backup) => _CloudBackupTile(
                                      backup: backup,
                                      onRestore: () => _showRestoreDialog(
                                          context, ref, backup),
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
                ],

                // Google Drive section
                _buildSection(
                  context: context,
                  title: 'Google Drive',
                  children: [
                    // Sign in/out section
                    if (!isGoogleDriveSignedIn) ...[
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
                        subtitle: settings.lastGoogleDriveSync != null
                            ? Text(l10n.lastSync(_formatDateTime(
                                context, settings.lastGoogleDriveSync!)))
                            : Text(l10n.neverSynced),
                        trailing: ElevatedButton.icon(
                          icon: const Icon(Icons.backup, size: 18),
                          label: Text(l10n.backup),
                          onPressed: () => _backupToGoogleDrive(context, ref),
                        ),
                      ),
                    ],
                  ],
                ),

                // Google Drive backups list (only when signed in)
                if (isGoogleDriveSignedIn) ...[
                  const SizedBox(height: 16),
                  _buildSection(
                    context: context,
                    title: l10n.googleDriveBackups,
                    children: [
                      googleDriveBackupsAsync.when(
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
                                    const Icon(Icons.cloud_outlined,
                                        size: 48, color: AppTheme.textMuted),
                                    const SizedBox(height: 16),
                                    Text(
                                      l10n.noCloudBackups,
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
                  ),
                ],

                const SizedBox(height: 16),

                // Restore settings
                _buildSection(
                  context: context,
                  title: l10n.restoreSettings,
                  children: [
                    ListTile(
                      title: Text(l10n.defaultRestoreMode),
                      subtitle: Text(_restoreModeDescription(
                        settings.defaultRestoreMode,
                        l10n,
                      )),
                      trailing: DropdownButton<RestoreMode>(
                        value: settings.defaultRestoreMode,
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

                // Information section
                _buildSection(
                  context: context,
                  title: l10n.information,
                  children: [
                    ListTile(
                      leading: const Icon(Icons.info_outline,
                          color: AppTheme.accentColor),
                      title: Text(l10n.aboutRestoreModes),
                      subtitle: Text(l10n.aboutRestoreModesDescription),
                    ),
                  ],
                ),

                // Error display
                if (operationState.error != null) ...[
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
                            operationState.error!,
                            style: const TextStyle(color: Colors.red),
                          ),
                        ),
                        IconButton(
                          icon: const Icon(Icons.close, color: Colors.red),
                          onPressed: () {
                            ref
                                .read(cloudBackupOperationProvider.notifier)
                                .clearError();
                          },
                        ),
                      ],
                    ),
                  ),
                ],
                if (operationState.warning != null) ...[
                  const SizedBox(height: 16),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: Colors.amber.withValues(alpha: 0.1),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: Colors.amber),
                    ),
                    child: Row(
                      children: [
                        const Icon(Icons.warning_amber, color: Colors.amber),
                        const SizedBox(width: 8),
                        Expanded(child: Text(l10n.mediaBackupPartialSuccess)),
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

  Future<String?> _promptCreateBackupPassphrase(
    BuildContext context,
    WidgetRef ref, {
    required String title,
  }) {
    final vaultController = ref.read(vaultControllerProvider);
    return showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _CloudBackupPassphraseDialog(
        title: title,
        vaultController: vaultController,
      ),
    );
  }

  void _backupToICloud(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    final passphrase = await _promptCreateBackupPassphrase(
      context,
      ref,
      title: 'Encrypt iCloud Backup',
    );
    if (passphrase == null || passphrase.isEmpty || !context.mounted) return;

    // Get actual data from database
    final db = ref.read(databaseProvider);
    final dbBackupService = DatabaseBackupService(db);
    final result = await ref
        .read(cloudBackupOperationProvider.notifier)
        .uploadToICloud(
          dbBackupService.exportAllData,
          encryptionPassphrase: passphrase,
        );

    if (result != null && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(l10n.backupCreated)),
      );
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

  void _showRestoreDialog(
      BuildContext context, WidgetRef ref, CloudBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    final settings = ref.read(cloudBackupSettingsProvider);

    showDialog<void>(
      context: context,
      builder: (dialogContext) => _RestoreDialog(
        backup: backup,
        defaultMode: settings.defaultRestoreMode,
        onRestore: (mode, passphrase) async {
          Navigator.pop(dialogContext);

          // Get database service
          final db = ref.read(databaseProvider);
          final dbBackupService = DatabaseBackupService(db);
          final localData =
              await dbBackupService.exportAllData(advanceSequence: false);

          final result = await ref
              .read(cloudBackupOperationProvider.notifier)
              .downloadFromICloud(
                backup: backup,
                mode: mode,
                localData: localData,
                decryptionPassphrase: passphrase,
                confirmBeforeRestore: (backupData) =>
                    _confirmRestoreSecurityPreview(
                  context,
                  dbBackupService,
                  backupData,
                ),
                restoreCallback: (data, restoreMode) async {
                  // Actually restore data to database
                  final importMode = _convertToImportMode(restoreMode);
                  final actualData =
                      data['data'] as Map<String, dynamic>? ?? data;
                  await dbBackupService.importData(
                    data: actualData,
                    mode: importMode,
                  );
                },
              );

          if (result != null && context.mounted) {
            final operation = ref.read(cloudBackupOperationProvider);
            ScaffoldMessenger.of(context).showSnackBar(
              SnackBar(
                content: Text(_restoreResultMessage(
                  l10n: l10n,
                  added: result.totalAdded,
                  updated: result.totalUpdated,
                  skipped: result.totalSkipped,
                  operation: operation,
                )),
              ),
            );
          }
        },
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

  void _confirmDeleteBackup(
      BuildContext context, WidgetRef ref, CloudBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    showDialog<void>(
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
      ref,
      title: 'Encrypt Google Drive Backup',
    );
    if (passphrase == null || passphrase.isEmpty || !context.mounted) return;

    // Get actual data from database
    final db = ref.read(databaseProvider);
    final dbBackupService = DatabaseBackupService(db);
    final result = await ref
        .read(cloudBackupOperationProvider.notifier)
        .uploadToGoogleDrive(
          dbBackupService.exportAllData,
          encryptionPassphrase: passphrase,
        );

    if (result != null && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(l10n.backupCreated)),
      );
    }
  }

  void _showGoogleDriveRestoreDialog(
      BuildContext context, WidgetRef ref, GoogleDriveBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    final settings = ref.read(cloudBackupSettingsProvider);

    showDialog<void>(
      context: context,
      builder: (dialogContext) => _RestoreDialog(
        backup: CloudBackupInfo(
          id: backup.id,
          name: backup.name,
          size: backup.size,
          createdAt: backup.createdAt,
          provider: CloudProvider.googleDrive,
          remotePath: backup.id,
        ),
        defaultMode: settings.defaultRestoreMode,
        onRestore: (mode, passphrase) async {
          Navigator.pop(dialogContext);

          // Get database service
          final db = ref.read(databaseProvider);
          final dbBackupService = DatabaseBackupService(db);
          final localData =
              await dbBackupService.exportAllData(advanceSequence: false);

          final result = await ref
              .read(cloudBackupOperationProvider.notifier)
              .downloadFromGoogleDrive(
                fileId: backup.id,
                mode: mode,
                localData: localData,
                decryptionPassphrase: passphrase,
                confirmBeforeRestore: (backupData) =>
                    _confirmRestoreSecurityPreview(
                  context,
                  dbBackupService,
                  backupData,
                ),
                restoreCallback: (data, restoreMode) async {
                  // Actually restore data to database
                  final importMode = _convertToImportMode(restoreMode);
                  final actualData =
                      data['data'] as Map<String, dynamic>? ?? data;
                  await dbBackupService.importData(
                    data: actualData,
                    mode: importMode,
                  );
                },
              );

          if (result != null && context.mounted) {
            final operation = ref.read(cloudBackupOperationProvider);
            ScaffoldMessenger.of(context).showSnackBar(
              SnackBar(
                content: Text(_restoreResultMessage(
                  l10n: l10n,
                  added: result.totalAdded,
                  updated: result.totalUpdated,
                  skipped: result.totalSkipped,
                  operation: operation,
                )),
              ),
            );
          }
        },
      ),
    );
  }

  void _confirmDeleteGoogleDriveBackup(
      BuildContext context, WidgetRef ref, GoogleDriveBackupInfo backup) {
    final l10n = AppLocalizations.of(context);
    showDialog<void>(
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
}

String _restoreModeName(RestoreMode mode, AppLocalizations l10n) =>
    switch (mode) {
      RestoreMode.replace => l10n.restoreModeReplace,
      RestoreMode.merge => l10n.restoreModeMerge,
      RestoreMode.addNewOnly => l10n.restoreModeAddNewOnly,
    };

String _operationStageLabel(
  AppLocalizations l10n,
  CloudBackupOperationState operation,
) {
  final stage = operation.stage;
  if (stage == null) return operation.currentOperation ?? l10n.processing;
  return switch (stage) {
    CloudBackupOperationStage.preparingData => l10n.backupStagePreparingData,
    CloudBackupOperationStage.scanningMedia => l10n.backupStageScanningMedia,
    CloudBackupOperationStage.compressingMedia =>
      l10n.backupStageCompressingMedia(
        operation.processedItems ?? 0,
        operation.totalItems ?? 0,
      ),
    CloudBackupOperationStage.uploadingData => l10n.backupStageUploadingData,
    CloudBackupOperationStage.uploadingMedia => l10n.backupStageUploadingMedia,
    CloudBackupOperationStage.downloadingData =>
      l10n.backupStageDownloadingData,
    CloudBackupOperationStage.downloadingMedia =>
      l10n.backupStageDownloadingMedia,
    CloudBackupOperationStage.verifyingMedia => l10n.backupStageVerifyingMedia,
    CloudBackupOperationStage.restoringMedia => l10n.backupStageRestoringMedia(
        operation.processedItems ?? 0,
        operation.totalItems ?? 0,
      ),
    CloudBackupOperationStage.restoringData => l10n.backupStageRestoringData,
  };
}

String _restoreModeDescription(RestoreMode mode, AppLocalizations l10n) =>
    switch (mode) {
      RestoreMode.replace => l10n.restoreModeReplaceDescription,
      RestoreMode.merge => l10n.restoreModeMergeDescription,
      RestoreMode.addNewOnly => l10n.restoreModeAddNewOnlyDescription,
    };

String _restoreResultMessage({
  required AppLocalizations l10n,
  required int added,
  required int updated,
  required int skipped,
  required CloudBackupOperationState operation,
}) {
  final lines = [l10n.restoreComplete(added, updated, skipped)];
  if (operation.warning != null) {
    lines.add(l10n.mediaBackupPartialSuccess);
  } else if (operation.mediaRestoredFiles != null) {
    lines.add(l10n.mediaRestoreComplete(operation.mediaRestoredFiles!));
  } else if (operation.mediaIncluded == false) {
    lines.add(l10n.mediaNotIncludedInBackup);
  }
  final categoryNames = operation.mediaCategories
      ?.map((category) => switch (category) {
            CloudMediaCategory.characterImages => l10n.characterCardImages,
            CloudMediaCategory.worldInfoImages => l10n.worldBookImages,
            CloudMediaCategory.conversationImages => l10n.conversationImages,
            CloudMediaCategory.backgrounds => l10n.backgroundImages,
            CloudMediaCategory.live2d => l10n.live2DBackup,
          })
      .toList();
  if (categoryNames != null && categoryNames.isNotEmpty) {
    lines.add('${l10n.backupContents}: ${categoryNames.join(', ')}');
  }
  return lines.join('\n');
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

/// Dialog for creating and confirming an encryption passphrase for cloud backups.
class _CloudBackupPassphraseDialog extends StatefulWidget {
  final String title;
  final VaultController? vaultController;

  const _CloudBackupPassphraseDialog({
    required this.title,
    this.vaultController,
  });

  @override
  State<_CloudBackupPassphraseDialog> createState() =>
      _CloudBackupPassphraseDialogState();
}

class _CloudBackupPassphraseDialogState
    extends State<_CloudBackupPassphraseDialog> {
  static const int _minLength = 12;
  final TextEditingController _passphraseController = TextEditingController();
  final TextEditingController _confirmController = TextEditingController();
  bool _obscurePassphrase = true;
  bool _obscureConfirm = true;
  bool _isChecking = false;

  String get _passphrase => _passphraseController.text;
  String get _confirm => _confirmController.text;

  int get _effectiveMinLength =>
      VaultKeyDerivation.minPassphraseLength > _minLength
          ? VaultKeyDerivation.minPassphraseLength
          : _minLength;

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
              'All cloud backups (including companion media archives) are '
              'encrypted with AES-256-GCM before upload. Remember this '
              'passphrase — it is required to restore.',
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

/// Dialog for selecting restore mode and entering decryption passphrase
class _RestoreDialog extends ConsumerStatefulWidget {
  final CloudBackupInfo backup;
  final RestoreMode defaultMode;
  final void Function(RestoreMode mode, String passphrase) onRestore;

  const _RestoreDialog({
    required this.backup,
    required this.defaultMode,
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
    final canSubmit = _passphraseController.text.isNotEmpty;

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
                helperText: 'Required to decrypt backup and media sidecar',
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
            const SizedBox(height: 16),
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
