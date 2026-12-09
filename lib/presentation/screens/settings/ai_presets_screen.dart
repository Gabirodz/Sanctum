import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:file_picker/file_picker.dart';
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';
import 'package:native_tavern/core/utils/share_utils.dart';
import '../../../data/models/ai_preset.dart';
import '../../../domain/services/llm_service.dart';
import '../../../l10n/generated/app_localizations.dart';
import '../../providers/ai_preset_providers.dart';
import '../../theme/app_theme.dart';
import '../../widgets/common/adaptive_popup_menu.dart';

/// Screen for managing AI presets
class AIPresetsScreen extends ConsumerWidget {
  const AIPresetsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final allPresets = ref.watch(allAIPresetsProvider);
    final activePresetId = ref.watch(activeAIPresetIdProvider);

    // Separate built-in and custom presets
    final builtInPresets = allPresets.where((p) => p.isBuiltIn).toList();
    final customPresets = allPresets.where((p) => !p.isBuiltIn).toList();

    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.aiPresets),
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          // Info banner
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: AppTheme.primaryColor.withValues(alpha: 0.1),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              children: [
                const Icon(Icons.info_outline, color: AppTheme.primaryColor, size: 20),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(
                    l10n.aiPresetsDescription,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: AppTheme.textSecondary,
                        ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),

          // Action buttons
          Row(
            children: [
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: () => _importPreset(context, ref),
                  icon: const Icon(Icons.file_download, size: 20),
                  label: Text(l10n.importPreset),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: () => _exportCurrentSettings(context, ref),
                  icon: const Icon(Icons.file_upload, size: 20),
                  label: Text(l10n.export),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: FilledButton.icon(
                  onPressed: () => _saveCurrentAsPreset(context, ref),
                  icon: const Icon(Icons.save, size: 20),
                  label: Text(l10n.saveAs),
                ),
              ),
            ],
          ),
          const SizedBox(height: 24),

          // Built-in presets
          _buildSectionHeader(context, l10n.builtInPresets),
          const SizedBox(height: 12),
          ...builtInPresets.map((preset) => _PresetCard(
                preset: preset,
                isActive: preset.id == activePresetId,
                onTap: () => _applyPreset(context, ref, preset),
              )),

          if (customPresets.isNotEmpty) ...[
            const SizedBox(height: 24),
            _buildSectionHeader(context, l10n.customPresets),
            const SizedBox(height: 12),
            ...customPresets.map((preset) => _PresetCard(
                  preset: preset,
                  isActive: preset.id == activePresetId,
                  onTap: () => _applyPreset(context, ref, preset),
                  onExport: () => _exportPreset(context, preset),
                  onDelete: () => _deletePreset(context, ref, preset),
                )),
          ],

          const SizedBox(height: 32),
        ],
      ),
    );
  }

  Widget _buildSectionHeader(BuildContext context, String title) {
    return Text(
      title,
      style: Theme.of(context).textTheme.titleMedium?.copyWith(
            color: AppTheme.accentColor,
            fontWeight: FontWeight.bold,
          ),
    );
  }

  String _providerDisplayName(LLMProvider provider) {
    return switch (provider) {
      LLMProvider.venice => 'Venice AI (E2EE)',
      LLMProvider.chutes => 'Chutes AI (E2EE)',
      LLMProvider.openai => 'OpenAI',
      LLMProvider.claude => 'Anthropic Claude',
      LLMProvider.gemini => 'Google Gemini',
      LLMProvider.openRouter => 'OpenRouter',
      LLMProvider.openAICompatible => 'OpenAI Compatible',
      LLMProvider.deepSeek => 'DeepSeek',
      LLMProvider.qwen => 'Qwen',
      LLMProvider.ollama => 'Ollama',
      LLMProvider.koboldCpp => 'KoboldCpp',
      LLMProvider.siliconFlow => 'SiliconFlow',
      LLMProvider.moonshot => 'Moonshot',
      LLMProvider.zai => 'Z.AI',
      LLMProvider.miniMax => 'MiniMax',
    };
  }

  /// Prompts the user before applying a preset that switches the active LLM
  /// provider (S28). Returns:
  /// - `true` to allow switching provider,
  /// - `false` to apply the preset while keeping the current provider,
  /// - `null` to cancel applying the preset.
  Future<bool?> _confirmProviderSwitch(
    BuildContext context,
    AIPreset preset,
    PresetProviderSwitchInfo? switchInfo,
  ) async {
    if (switchInfo == null) return true;

    final currentName = _providerDisplayName(switchInfo.currentProvider);
    final targetName = _providerDisplayName(switchInfo.targetProvider);

    final decision = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Confirm Provider Switch'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Preset "${preset.name}" wants to switch your active AI provider:',
              ),
              const SizedBox(height: 12),
              Text(
                'Current provider: $currentName',
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 4),
              Text(
                'Target provider: $targetName',
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
              if (switchInfo.disablesE2ee) ...[
                const SizedBox(height: 12),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: Colors.orange.withValues(alpha: 0.12),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: Colors.orange),
                  ),
                  child: Text(
                    'This switch disables ${switchInfo.currentProvider.e2eeProviderLabel} end-to-end encryption (E2EE). '
                    'Future messages may be sent in plaintext.',
                    style: TextStyle(fontSize: 12, color: Colors.orange),
                  ),
                ),
              ],
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, 'cancel'),
            child: Text(AppLocalizations.of(dialogContext).cancel),
          ),
          OutlinedButton(
            onPressed: () => Navigator.pop(dialogContext, 'keep'),
            child: const Text('Keep Current Provider'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, 'switch'),
            child: const Text('Switch Provider'),
          ),
        ],
      ),
    );

    if (decision == null || decision == 'cancel') return null;
    return decision == 'switch';
  }

  Future<Set<String>?> _confirmEndpointChanges(
    BuildContext context,
    AIPreset preset,
    PresetEndpointInspection inspection,
  ) async {
    if (!inspection.hasPendingHttpsChanges) {
      return const <String>{};
    }

    final decision = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Confirm Endpoint Changes'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Preset "${preset.name}" requests changing API endpoints to the following HTTPS hosts:',
              ),
              const SizedBox(height: 12),
              ...inspection.pendingHttpsChanges.entries.map((entry) {
                final uri = Uri.tryParse(entry.value);
                final host = uri?.host ?? entry.value;
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${entry.key}: $host',
                        style: const TextStyle(fontWeight: FontWeight.bold),
                      ),
                      Text(
                        entry.value,
                        style: const TextStyle(
                          fontSize: 12,
                          color: AppTheme.textSecondary,
                        ),
                      ),
                    ],
                  ),
                );
              }),
              const SizedBox(height: 8),
              const Text(
                'For your security, any existing API key for a changed endpoint '
                'will be cleared instead of sent to the new host.',
                style: TextStyle(fontSize: 12, color: Colors.orange),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, 'cancel'),
            child: Text(AppLocalizations.of(dialogContext).cancel),
          ),
          OutlinedButton(
            onPressed: () => Navigator.pop(dialogContext, 'keep'),
            child: const Text('Keep Current Endpoints'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, 'allow'),
            child: const Text('Apply Endpoint Changes'),
          ),
        ],
      ),
    );

    if (decision == null || decision == 'cancel') return null;
    if (decision == 'allow') {
      return inspection.pendingHttpsChanges.keys.toSet();
    }
    return const <String>{};
  }

  Future<void> _applyPreset(BuildContext context, WidgetRef ref, AIPreset preset) async {
    final l10n = AppLocalizations.of(context);
    try {
      final manager = ref.read(aiPresetManagerProvider);
      final providerSwitch = manager.inspectProviderSwitch(preset);
      final allowProviderSwitch =
          await _confirmProviderSwitch(context, preset, providerSwitch);
      if (allowProviderSwitch == null || !context.mounted) return;

      final inspection = await manager.inspectEndpointChanges(preset);
      if (!context.mounted) return;
      final approvedProviders =
          await _confirmEndpointChanges(context, preset, inspection);
      if (approvedProviders == null) return;

      await manager.applyPreset(
        preset,
        approvedApiUrlProviders: approvedProviders,
        allowProviderSwitch: allowProviderSwitch,
      );
      if (context.mounted) {
        final note = inspection.hasRejectedInsecureUrls
            ? ' (non-HTTPS endpoints were ignored)'
            : '';
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('${l10n.appliedPreset(preset.name)}$note')),
        );
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.failedToApplyPreset(e.toString()))),
        );
      }
    }
  }

  Future<void> _importPreset(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    try {
      final result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['json'],
        withData: false,
      );

      if (result == null || result.files.isEmpty) return;

      const maxPresetImportBytes = 2 * 1024 * 1024;
      final file = result.files.first;
      String jsonString;

      if (file.path != null) {
        final bytes = await BoundedZipReader.readFileWithCap(
          File(file.path!),
          maxBytes: maxPresetImportBytes,
          label: 'AI preset',
        );
        jsonString = utf8.decode(bytes);
      } else if (file.bytes != null) {
        if (file.bytes!.length > maxPresetImportBytes) {
          throw const FormatException(
            'AI preset file exceeds the maximum allowed size (2 MiB).',
          );
        }
        jsonString = utf8.decode(file.bytes!);
      } else {
        throw Exception('Could not read file');
      }

      final json = jsonDecode(jsonString) as Map<String, dynamic>;

      // Check if it's a valid preset format (has temperature or generationSettings)
      if (!json.containsKey('temperature') && !json.containsKey('generationSettings')) {
        throw Exception(l10n.invalidPresetFormat);
      }

      // Get name from filename if not in JSON
      if (json['preset_name'] == null && json['name'] == null) {
        json['preset_name'] = file.name.replaceAll('.json', '');
      }

      // Import using unified format handler (always strips secrets).
      final preset = await ref.read(aiCustomPresetsProvider.notifier).importPreset(json);
      final manager = ref.read(aiPresetManagerProvider);
      if (!context.mounted) return;
      final providerSwitch = manager.inspectProviderSwitch(preset);
      final allowProviderSwitch =
          await _confirmProviderSwitch(context, preset, providerSwitch);
      if (!context.mounted) return;
      final inspection = await manager.inspectEndpointChanges(preset);
      if (!context.mounted) return;
      var applied = false;
      if (allowProviderSwitch != null) {
        final approvedProviders =
            await _confirmEndpointChanges(context, preset, inspection);
        if (approvedProviders != null) {
          await manager.applyPreset(
            preset,
            approvedApiUrlProviders: approvedProviders,
            allowProviderSwitch: allowProviderSwitch,
          );
          applied = true;
        }
      }

      if (context.mounted) {
        final note = inspection.hasRejectedInsecureUrls
            ? ' (non-HTTPS endpoints were ignored)'
            : '';
        final message = applied
            ? '${l10n.importedAndApplied(preset.name)}$note'
            : 'Imported "${preset.name}" (not applied).';
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(message)),
        );
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.importFailed(e.toString()))),
        );
      }
    }
  }

  Future<void> _exportCurrentSettings(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    final nameController = TextEditingController(text: 'My AI Preset');

    final name = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.exportCurrentSettings),
        content: TextField(
          controller: nameController,
          decoration: InputDecoration(
            labelText: l10n.presetName,
            border: const OutlineInputBorder(),
          ),
          autofocus: true,
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(l10n.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, nameController.text.trim()),
            child: Text(l10n.export),
          ),
        ],
      ),
    );

    if (name == null || name.isEmpty || !context.mounted) return;
    final shareOrigin = sharePositionOrigin(context);

    File? tempFile;
    try {
      final json = await ref.read(aiPresetManagerProvider).exportCurrentSettings(name);
      final jsonString = const JsonEncoder.withIndent('  ').convert(json);

      final tempDir = await getTemporaryDirectory();
      final fileName = '${name.replaceAll(RegExp(r'[^\w\s-]'), '_')}.json';
      tempFile = File('${tempDir.path}/$fileName');
      await tempFile.writeAsString(jsonString);

      await SharePlus.instance.share(ShareParams(
        files: [XFile(tempFile.path)],
        subject: 'Sanctum AI Preset: $name',
        sharePositionOrigin: shareOrigin,
      ));
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.exportFailed(e.toString()))),
        );
      }
    } finally {
      if (tempFile != null && await tempFile.exists()) {
        try {
          await tempFile.delete();
        } catch (_) {}
      }
    }
  }

  Future<void> _saveCurrentAsPreset(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    final nameController = TextEditingController();
    final descController = TextEditingController();

    final result = await showDialog<Map<String, String>>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.saveAsPreset),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: nameController,
              decoration: InputDecoration(
                labelText: l10n.presetName,
                border: const OutlineInputBorder(),
              ),
              autofocus: true,
            ),
            const SizedBox(height: 16),
            TextField(
              controller: descController,
              decoration: InputDecoration(
                labelText: l10n.descriptionOptional,
                border: const OutlineInputBorder(),
              ),
              maxLines: 2,
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(l10n.cancel),
          ),
          FilledButton(
            onPressed: () {
              if (nameController.text.trim().isEmpty) {
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text(l10n.pleaseEnterAName)),
                );
                return;
              }
              Navigator.pop(context, {
                'name': nameController.text.trim(),
                'description': descController.text.trim(),
              });
            },
            child: Text(l10n.save),
          ),
        ],
      ),
    );

    if (result == null) return;

    try {
      final preset = await ref.read(aiPresetManagerProvider).createFromCurrentSettings(
            name: result['name']!,
            description: result['description']!.isEmpty ? null : result['description'],
          );
      await ref.read(aiCustomPresetsProvider.notifier).addPreset(preset);
      await ref.read(activeAIPresetIdProvider.notifier).setActivePreset(preset.id);

      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.savedPreset(preset.name))),
        );
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.saveFailed(e.toString()))),
        );
      }
    }
  }

  Future<void> _exportPreset(BuildContext context, AIPreset preset) async {
    final shareOrigin = sharePositionOrigin(context);
    File? tempFile;
    try {
      final json = preset.toExportJson();
      final jsonString = const JsonEncoder.withIndent('  ').convert(json);

      final tempDir = await getTemporaryDirectory();
      final fileName = '${preset.name.replaceAll(RegExp(r'[^\w\s-]'), '_')}.json';
      tempFile = File('${tempDir.path}/$fileName');
      await tempFile.writeAsString(jsonString);

      await SharePlus.instance.share(ShareParams(
        files: [XFile(tempFile.path)],
        subject: 'Sanctum AI Preset: ${preset.name}',
        sharePositionOrigin: shareOrigin,
      ));
    } catch (e) {
      if (context.mounted) {
        final l10n = AppLocalizations.of(context);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.exportFailed(e.toString()))),
        );
      }
    } finally {
      if (tempFile != null && await tempFile.exists()) {
        try {
          await tempFile.delete();
        } catch (_) {}
      }
    }
  }

  Future<void> _deletePreset(BuildContext context, WidgetRef ref, AIPreset preset) async {
    final l10n = AppLocalizations.of(context);
    final confirm = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.deletePreset),
        content: Text(l10n.deletePresetConfirmation(preset.name)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(l10n.cancel),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(l10n.delete),
          ),
        ],
      ),
    );

    if (confirm != true) return;

    final activeId = ref.read(activeAIPresetIdProvider);
    if (activeId == preset.id) {
      await ref.read(activeAIPresetIdProvider.notifier).setActivePreset(null);
    }
    await ref.read(aiCustomPresetsProvider.notifier).deletePreset(preset.id);

    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(l10n.deletedPreset(preset.name))),
      );
    }
  }
}

class _PresetCard extends StatelessWidget {
  final AIPreset preset;
  final bool isActive;
  final VoidCallback onTap;
  final VoidCallback? onExport;
  final VoidCallback? onDelete;

  const _PresetCard({
    required this.preset,
    required this.isActive,
    required this.onTap,
    this.onExport,
    this.onDelete,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      color: isActive ? AppTheme.primaryColor.withValues(alpha: 0.15) : null,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: isActive
            ? const BorderSide(color: AppTheme.primaryColor, width: 2)
            : BorderSide.none,
      ),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(12),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Row(
            children: [
              // Icon
              Container(
                width: 48,
                height: 48,
                decoration: BoxDecoration(
                  color: isActive
                      ? AppTheme.primaryColor
                      : AppTheme.primaryColor.withValues(alpha: 0.2),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Icon(
                  _getPresetIcon(preset),
                  color: isActive ? Colors.white : AppTheme.primaryColor,
                ),
              ),
              const SizedBox(width: 16),
              // Content
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Text(
                          preset.name,
                          style: Theme.of(context).textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.bold,
                              ),
                        ),
                        if (isActive) ...[
                          const SizedBox(width: 8),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: AppTheme.primaryColor,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: Builder(
                              builder: (context) {
                                final l10n = AppLocalizations.of(context);
                                return Text(
                                  l10n.active,
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontSize: 10,
                                    fontWeight: FontWeight.bold,
                                  ),
                                );
                              },
                            ),
                          ),
                        ],
                      ],
                    ),
                    if (preset.description != null) ...[
                      const SizedBox(height: 4),
                      Text(
                        preset.description!,
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(
                              color: AppTheme.textSecondary,
                            ),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ],
                    const SizedBox(height: 8),
                    // Settings summary
                    Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      children: [
                        if (preset.provider != null)
                          _SettingChip(
                            icon: Icons.cloud,
                            label: preset.provider!,
                          ),
                        _SettingChip(
                          icon: Icons.thermostat,
                          label: 'T: ${preset.generationSettings.temperature.toStringAsFixed(1)}',
                        ),
                        _SettingChip(
                          icon: Icons.pie_chart,
                          label: 'P: ${preset.generationSettings.topP.toStringAsFixed(2)}',
                        ),
                        _SettingChip(
                          icon: Icons.format_list_numbered,
                          label: 'K: ${preset.generationSettings.topK}',
                        ),
                        _SettingChip(
                          icon: Icons.token,
                          label: '${preset.generationSettings.maxTokens}',
                        ),
                      ],
                    ),
                  ],
                ),
              ),
              // Actions
              if (!preset.isBuiltIn)
                AdaptivePopupMenuButton<String>(
                  icon: const Icon(Icons.more_vert),
                  onSelected: (value) {
                    if (value == 'export') onExport?.call();
                    if (value == 'delete') onDelete?.call();
                  },
                  itemBuilder: (context) {
                    final l10n = AppLocalizations.of(context);
                    return [
                      PopupMenuItem(
                        value: 'export',
                        child: ListTile(
                          leading: const Icon(Icons.file_upload),
                          title: Text(l10n.export),
                          contentPadding: EdgeInsets.zero,
                        ),
                      ),
                      PopupMenuItem(
                        value: 'delete',
                        child: ListTile(
                          leading: const Icon(Icons.delete, color: Colors.red),
                          title: Text(l10n.delete, style: const TextStyle(color: Colors.red)),
                          contentPadding: EdgeInsets.zero,
                        ),
                      ),
                    ];
                  },
                ),
            ],
          ),
        ),
      ),
    );
  }

  IconData _getPresetIcon(AIPreset preset) {
    switch (preset.id) {
      case 'default':
        return Icons.tune;
      case 'creative':
        return Icons.auto_awesome;
      case 'precise':
        return Icons.precision_manufacturing;
      case 'deterministic':
        return Icons.lock;
      case 'longform':
        return Icons.article;
      case 'mirostat':
        return Icons.auto_graph;
      default:
        return Icons.settings;
    }
  }
}

class _SettingChip extends StatelessWidget {
  final IconData icon;
  final String label;

  const _SettingChip({
    required this.icon,
    required this.label,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: AppTheme.darkCard,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 12, color: AppTheme.textMuted),
          const SizedBox(width: 4),
          Text(
            label,
            style: const TextStyle(fontSize: 11, color: AppTheme.textSecondary),
          ),
        ],
      ),
    );
  }
}
