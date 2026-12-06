import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:io';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/data/models/world_info.dart';
import 'package:native_tavern/core/utils/share_utils.dart';
import 'package:native_tavern/domain/services/world_info_import.dart';
import 'package:native_tavern/presentation/providers/character_providers.dart';
import 'package:native_tavern/presentation/providers/world_info_providers.dart';
import 'package:native_tavern/presentation/screens/world_info/world_info_entry_editor_screen.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/presentation/widgets/common/adaptive_popup_menu.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';

/// Log a message to the console
void _log(String message, {String? error, StackTrace? stackTrace}) {
  final timestamp = DateTime.now().toIso8601String();
  final logMessage = '[$timestamp] WorldInfoScreen: $message';

  if (kDebugMode) {
    debugPrint(logMessage);
    if (error != null) {
      debugPrint('  Error: $error');
    }
  }

  developer.log(
    message,
    name: 'WorldInfoScreen',
    error: error,
    stackTrace: stackTrace,
  );
}

/// Screen for managing World Info / Lorebooks
class WorldInfoScreen extends ConsumerWidget {
  /// Hard pre-read size cap for imported World Info JSON files (S24).
  static const int maxWorldInfoImportBytes = 16 * 1024 * 1024;

  const WorldInfoScreen({super.key});

  /// Returns a distinct lorebook name that never collides with any name in
  /// [existingNames] (case-insensitive), preventing imported JSON files from
  /// silently merging entries into an existing lorebook (S26).
  static String resolveUniqueImportedLorebookName(
    String requestedName,
    Iterable<String> existingNames,
  ) {
    final trimmed = requestedName.trim();
    final baseName = trimmed.isEmpty ? 'Imported Lorebook' : trimmed;
    final occupied = existingNames
        .map((existing) => existing.trim().toLowerCase())
        .where((existing) => existing.isNotEmpty)
        .toSet();
    if (!occupied.contains(baseName.toLowerCase())) {
      return baseName;
    }
    var suffix = 2;
    while (occupied.contains('$baseName ($suffix)'.toLowerCase())) {
      suffix++;
    }
    return '$baseName ($suffix)';
  }

  /// Reads a World Info JSON import payload with a pre-read file length cap
  /// (S24).
  static Future<String> readBoundedWorldInfoImportContent({
    Uint8List? bytes,
    String? filePath,
    int maxBytes = maxWorldInfoImportBytes,
  }) async {
    if (bytes != null) {
      checkBoundedBytes(
        bytes,
        maxBytes: maxBytes,
        label: 'World Info JSON',
      );
      return utf8.decode(bytes);
    }
    if (filePath != null) {
      return readBoundedFileString(
        File(filePath),
        maxBytes: maxBytes,
        label: 'World Info JSON',
      );
    }
    throw Exception('Could not read file');
  }

  /// Parses an imported World Info JSON string while:
  /// - enforcing [maxWorldInfoImportBytes] (S24)
  /// - forcing `effectiveIsGlobal` to `false` by default even if the JSON sets
  ///   `"isGlobal": true`, unless [allowGlobalOptIn] is explicitly true (S26)
  /// - assigning a distinct non-colliding name so imports never silently merge
  ///   into an existing lorebook (S26).
  static ({
    String name,
    String? description,
    bool fileRequestedGlobal,
    bool effectiveIsGlobal,
    Map<String, dynamic> json,
  }) prepareWorldInfoImport(
    String jsonString, {
    required String fallbackFileName,
    required Iterable<String> existingNames,
    bool allowGlobalOptIn = false,
    int maxBytes = maxWorldInfoImportBytes,
  }) {
    if (jsonString.length > maxBytes ||
        utf8.encode(jsonString).length > maxBytes) {
      throw BoundedZipException(
        'The World Info JSON exceeds the maximum allowed size of $maxBytes bytes.',
      );
    }
    final decoded = jsonDecode(jsonString);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('World Info JSON must be a JSON object.');
    }
    final originalData = decoded['originalData'];
    final rawName = decoded['name']?.toString() ??
        (originalData is Map ? originalData['name']?.toString() : null) ??
        fallbackFileName.replaceAll(RegExp(r'\.json$', caseSensitive: false), '');
    final uniqueName = resolveUniqueImportedLorebookName(rawName, existingNames);
    final description = decoded['description']?.toString();
    final fileRequestedGlobal = decoded['isGlobal'] == true;
    return (
      name: uniqueName,
      description: description,
      fileRequestedGlobal: fileRequestedGlobal,
      effectiveIsGlobal: allowGlobalOptIn && fileRequestedGlobal,
      json: decoded,
    );
  }

  /// Exports [worldInfo] to a temporary JSON file, invokes [shareFile], and
  /// always deletes the temporary file in a `finally` block (S29).
  static Future<File> exportWorldInfoTempFile(
    WorldInfo worldInfo, {
    required Future<void> Function(File file) shareFile,
    Future<Directory> Function()? tempDirectoryProvider,
  }) async {
    final json = worldInfo.toJson();
    final jsonString = const JsonEncoder.withIndent('  ').convert(json);
    final tempDir =
        await (tempDirectoryProvider ?? getTemporaryDirectory)();
    final sanitized = worldInfo.name
        .replaceAll(RegExp(r'[^\w\s-]'), '_')
        .trim();
    final baseName = sanitized.isEmpty ? 'world_info' : sanitized;
    final fileName =
        '${baseName}_${DateTime.now().microsecondsSinceEpoch}.json';
    final file = File(p.join(tempDir.path, fileName));
    try {
      await file.writeAsString(jsonString);
      await shareFile(file);
    } finally {
      try {
        if (file.existsSync()) {
          await file.delete();
        }
      } catch (_) {
        // Best-effort temporary export cleanup.
      }
    }
    return file;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final worldInfosAsync = ref.watch(worldInfoNotifierProvider);
    final entryCounts = ref.watch(worldInfoEntryCountsProvider).valueOrNull ??
        const <String, int>{};

    return Scaffold(
      appBar: AppBar(
        title: Text(AppLocalizations.of(context)!.worldInfoLorebooks),
        actions: [
          IconButton(
            icon: const Icon(Icons.file_download),
            tooltip: AppLocalizations.of(context)!.import,
            onPressed: () => _importWorldInfo(context, ref),
          ),
          IconButton(
            icon: const Icon(Icons.add),
            tooltip: AppLocalizations.of(context)!.createLorebook,
            onPressed: () => _showCreateDialog(context, ref),
          ),
        ],
      ),
      body: worldInfosAsync.when(
        loading: () => const Center(child: CircularProgressIndicator()),
        error: (error, stack) => Center(
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              const Icon(Icons.error_outline, size: 48, color: Colors.red),
              const SizedBox(height: 16),
              Text('${AppLocalizations.of(context).error}: $error'),
              const SizedBox(height: 16),
              ElevatedButton(
                onPressed: () =>
                    ref.read(worldInfoNotifierProvider.notifier).refresh(),
                child: Text(AppLocalizations.of(context)!.retry),
              ),
            ],
          ),
        ),
        data: (worldInfos) {
          if (worldInfos.isEmpty) {
            return _buildEmptyState(context, ref);
          }

          return ListView.builder(
            padding: const EdgeInsets.all(16),
            itemCount: worldInfos.length,
            itemBuilder: (context, index) {
              final worldInfo = worldInfos[index];
              return _WorldInfoCard(
                worldInfo: worldInfo,
                entryCount:
                    entryCounts[worldInfo.id] ?? worldInfo.entries.length,
                onTap: () => _openWorldInfo(context, worldInfo),
                onEdit: () => _showEditDialog(context, ref, worldInfo),
                onDelete: () =>
                    _showDeleteConfirmation(context, ref, worldInfo),
                onToggle: (enabled) {
                  ref.read(worldInfoNotifierProvider.notifier).updateWorldInfo(
                        worldInfo.copyWith(enabled: enabled),
                      );
                },
              );
            },
          );
        },
      ),
    );
  }

  Widget _buildEmptyState(BuildContext context, WidgetRef ref) {
    return Center(
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          const Icon(
            Icons.auto_stories_outlined,
            size: 64,
            color: AppTheme.textMuted,
          ),
          const SizedBox(height: 16),
          Text(
            AppLocalizations.of(context)!.noLorebooksYet,
            style: const TextStyle(
              fontSize: 18,
              color: AppTheme.textSecondary,
            ),
          ),
          const SizedBox(height: 8),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 32),
            child: Text(
              AppLocalizations.of(context)!.lorebooksInjectContext,
              textAlign: TextAlign.center,
              style: const TextStyle(color: AppTheme.textMuted),
            ),
          ),
          const SizedBox(height: 24),
          ElevatedButton.icon(
            onPressed: () => _showCreateDialog(context, ref),
            icon: const Icon(Icons.add),
            label: Text(AppLocalizations.of(context)!.createLorebook),
          ),
        ],
      ),
    );
  }

  void _showCreateDialog(BuildContext context, WidgetRef ref) {
    showDialog(
      context: context,
      builder: (context) => _WorldInfoDialog(
        ref: ref,
        title: AppLocalizations.of(context)!.createLorebook,
        onSave: (name, description, isGlobal, characterId) async {
          _log(
              'Creating world info: name=$name, isGlobal=$isGlobal, characterId=$characterId');
          await ref.read(worldInfoNotifierProvider.notifier).createWorldInfo(
                name: name,
                description: description,
                isGlobal: isGlobal,
                characterId: characterId,
              );
        },
      ),
    );
  }

  void _showEditDialog(
      BuildContext context, WidgetRef ref, WorldInfo worldInfo) {
    showDialog(
      context: context,
      builder: (context) => _WorldInfoDialog(
        ref: ref,
        title: AppLocalizations.of(context)!.editGroup,
        initialName: worldInfo.name,
        initialDescription: worldInfo.description,
        initialIsGlobal: worldInfo.isGlobal,
        initialCharacterId: worldInfo.characterId,
        onSave: (name, description, isGlobal, characterId) async {
          _log(
              'Updating world info: name=$name, isGlobal=$isGlobal, characterId=$characterId');
          await ref.read(worldInfoNotifierProvider.notifier).updateWorldInfo(
                worldInfo.copyWith(
                  name: name,
                  description: description,
                  isGlobal: isGlobal,
                  characterId: characterId,
                ),
              );
        },
      ),
    );
  }

  void _showDeleteConfirmation(
      BuildContext context, WidgetRef ref, WorldInfo worldInfo) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(AppLocalizations.of(context)!.deleteGroup),
        content: Text(AppLocalizations.of(context)!
            .deleteLorebookConfirmation(worldInfo.name)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(AppLocalizations.of(context)!.cancel),
          ),
          TextButton(
            onPressed: () {
              Navigator.pop(context);
              ref
                  .read(worldInfoNotifierProvider.notifier)
                  .deleteWorldInfo(worldInfo.id);
            },
            style: TextButton.styleFrom(foregroundColor: Colors.red),
            child: Text(AppLocalizations.of(context)!.delete),
          ),
        ],
      ),
    );
  }

  void _openWorldInfo(BuildContext context, WorldInfo worldInfo) {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => WorldInfoEntriesScreen(worldInfo: worldInfo),
      ),
    );
  }

  Future<void> _importWorldInfo(BuildContext context, WidgetRef ref) async {
    final l10n = AppLocalizations.of(context);
    try {
      _log('Starting world info import...');

      final result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['json'],
      );

      if (result == null || result.files.isEmpty) {
        _log('No file selected');
        return;
      }

      final file = result.files.first;
      _log('Selected file: ${file.name}');
      final jsonString = await readBoundedWorldInfoImportContent(
        bytes: file.bytes,
        filePath: file.path,
      );

      _log('File content length: ${jsonString.length} chars');

      final existingWorldInfos =
          ref.read(worldInfoNotifierProvider).valueOrNull ?? const <WorldInfo>[];
      final prepared = prepareWorldInfoImport(
        jsonString,
        fallbackFileName: file.name,
        existingNames: existingWorldInfos.map((w) => w.name),
      );
      _log('Parsed JSON keys: ${prepared.json.keys.toList()}');

      // S26: Ignore imported `isGlobal: true` by default; require explicit
      // user opt-in before applying an imported lorebook globally to all chats.
      var effectiveIsGlobal = false;
      if (prepared.fileRequestedGlobal) {
        if (!context.mounted) return;
        final optInGlobal = await _confirmGlobalWorldInfoImport(
          context,
          lorebookName: prepared.name,
        );
        if (optInGlobal == null) {
          _log('User cancelled world info import');
          return;
        }
        effectiveIsGlobal = optInGlobal;
      }

      _log('Creating world info: ${prepared.name} (isGlobal=$effectiveIsGlobal)');

      // S26: Always capture the newly created WorldInfo instance directly by
      // its returned ID so entries are never merged into an existing lorebook
      // that happens to share a name.
      final createdWorldInfo =
          await ref.read(worldInfoNotifierProvider.notifier).createWorldInfo(
                name: prepared.name,
                description: prepared.description,
                isGlobal: effectiveIsGlobal,
              );

      final parsedEntries =
          WorldInfoImport.parseEntries(prepared.json, createdWorldInfo.id);
      _log(
          'Adding ${parsedEntries.length} entries to world info: ${createdWorldInfo.id}');

      for (final entry in parsedEntries) {
        try {
          final created =
              await ref.read(worldInfoNotifierProvider.notifier).addEntry(
                    worldInfoId: createdWorldInfo.id,
                    keys: entry.keys,
                    content: entry.content,
                    comment: entry.comment,
                    secondaryKeys: entry.secondaryKeys,
                    position: entry.position,
                    constant: entry.constant,
                    selective: entry.selective,
                    insertionOrder: entry.insertionOrder,
                  );
          // Apply the remaining behavioral fields the addEntry API
          // doesn't accept directly
          await ref.read(worldInfoNotifierProvider.notifier).updateEntry(
                entry.copyWith(id: created.id),
              );
        } catch (e, st) {
          _log('Failed to add entry: ${entry.keys}',
              error: e.toString(), stackTrace: st);
        }
      }

      _log('Import completed successfully');

      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.importedAndApplied(prepared.name))),
        );
      }
    } catch (e, st) {
      _log('Import failed', error: e.toString(), stackTrace: st);
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
              content: Text(
                  '${AppLocalizations.of(context)!.importFailed(e.toString())}')),
        );
      }
    }
  }

  static Future<bool?> _confirmGlobalWorldInfoImport(
    BuildContext context, {
    required String lorebookName,
  }) {
    var applyGlobally = false;
    return showDialog<bool>(
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (dialogContext, setDialogState) {
          final l10n = AppLocalizations.of(dialogContext);
          return AlertDialog(
            title: Text(l10n.import),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Importing "$lorebookName" as a new lorebook. '
                  'The file requested global scope, which is disabled by default '
                  'so imported lorebooks cannot silently inject context into every chat.',
                ),
                const SizedBox(height: 12),
                CheckboxListTile(
                  key: const Key('world-info-import-global-opt-in'),
                  contentPadding: EdgeInsets.zero,
                  value: applyGlobally,
                  onChanged: (value) =>
                      setDialogState(() => applyGlobally = value ?? false),
                  title: Text(l10n.globalScope),
                  subtitle: Text(l10n.applyToAllChats),
                ),
              ],
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialogContext, null),
                child: Text(l10n.cancel),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(dialogContext, applyGlobally),
                child: Text(l10n.import),
              ),
            ],
          );
        },
      ),
    );
  }
}

/// Card widget for displaying a World Info
class _WorldInfoCard extends StatelessWidget {
  final WorldInfo worldInfo;
  final int entryCount;
  final VoidCallback onTap;
  final VoidCallback onEdit;
  final VoidCallback onDelete;
  final ValueChanged<bool> onToggle;

  const _WorldInfoCard({
    required this.worldInfo,
    required this.entryCount,
    required this.onTap,
    required this.onEdit,
    required this.onDelete,
    required this.onToggle,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      color: AppTheme.darkCard,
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
                  color: worldInfo.enabled
                      ? AppTheme.primaryColor.withValues(alpha: 0.2)
                      : AppTheme.textMuted.withValues(alpha: 0.2),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Icon(
                  Icons.auto_stories,
                  color: worldInfo.enabled
                      ? AppTheme.primaryColor
                      : AppTheme.textMuted,
                ),
              ),
              const SizedBox(width: 16),

              // Info
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            worldInfo.name,
                            style: const TextStyle(
                              fontSize: 16,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                        ),
                        if (worldInfo.isGlobal)
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color:
                                  AppTheme.accentColor.withValues(alpha: 0.2),
                              borderRadius: BorderRadius.circular(4),
                            ),
                            child: Text(
                              AppLocalizations.of(context)!.globalScope,
                              style: const TextStyle(
                                fontSize: 10,
                                color: AppTheme.accentColor,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Text(
                      AppLocalizations.of(context)!
                          .entriesCount(entryCount),
                      style: const TextStyle(
                        color: AppTheme.textSecondary,
                        fontSize: 14,
                      ),
                    ),
                    if (worldInfo.description?.isNotEmpty == true) ...[
                      const SizedBox(height: 4),
                      Text(
                        worldInfo.description!,
                        style: const TextStyle(
                          color: AppTheme.textMuted,
                          fontSize: 12,
                        ),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ],
                  ],
                ),
              ),

              // Actions
              Switch(
                value: worldInfo.enabled,
                onChanged: onToggle,
              ),
              AdaptivePopupMenuButton<String>(
                icon: const Icon(Icons.more_vert, color: AppTheme.textMuted),
                onSelected: (value) {
                  switch (value) {
                    case 'edit':
                      onEdit();
                      break;
                    case 'export':
                      _exportWorldInfo(context, worldInfo);
                      break;
                    case 'delete':
                      onDelete();
                      break;
                  }
                },
                itemBuilder: (context) => [
                  PopupMenuItem(
                    value: 'edit',
                    child: ListTile(
                      leading: const Icon(Icons.edit),
                      title: Text(AppLocalizations.of(context)!.edit),
                      contentPadding: EdgeInsets.zero,
                    ),
                  ),
                  PopupMenuItem(
                    value: 'export',
                    child: ListTile(
                      leading: const Icon(Icons.file_upload),
                      title: Text(AppLocalizations.of(context)!.export),
                      contentPadding: EdgeInsets.zero,
                    ),
                  ),
                  PopupMenuItem(
                    value: 'delete',
                    child: ListTile(
                      leading: const Icon(Icons.delete, color: Colors.red),
                      title: Text(AppLocalizations.of(context)!.delete,
                          style: const TextStyle(color: Colors.red)),
                      contentPadding: EdgeInsets.zero,
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  static Future<void> _exportWorldInfo(
      BuildContext context, WorldInfo worldInfo) async {
    final shareOrigin = sharePositionOrigin(context);
    try {
      await WorldInfoScreen.exportWorldInfoTempFile(
        worldInfo,
        shareFile: (file) => SharePlus.instance.share(ShareParams(
          files: [XFile(file.path)],
          subject: 'NativeTavern World Info: ${worldInfo.name}',
          sharePositionOrigin: shareOrigin,
        )),
      );
    } catch (e) {
      if (context.mounted) {
        final l10n = AppLocalizations.of(context);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n!.exportFailed(e.toString()))),
        );
      }
    }
  }
}

/// Dialog for creating/editing World Info
class _WorldInfoDialog extends StatefulWidget {
  final String title;
  final String? initialName;
  final String? initialDescription;
  final bool initialIsGlobal;
  final String? initialCharacterId;
  final WidgetRef ref;
  final Future<void> Function(
          String name, String? description, bool isGlobal, String? characterId)
      onSave;

  const _WorldInfoDialog({
    required this.ref,
    required this.title,
    this.initialName,
    this.initialDescription,
    this.initialIsGlobal = true,
    this.initialCharacterId,
    required this.onSave,
  });

  @override
  State<_WorldInfoDialog> createState() => _WorldInfoDialogState();
}

/// Scope type for World Info
enum _WorldInfoScope {
  global, // Apply to all characters universally
  allCharacters, // Available to all characters (characterId = null)
  specificCharacter, // Bound to a specific character
}

class _WorldInfoDialogState extends State<_WorldInfoDialog> {
  late TextEditingController _nameController;
  late TextEditingController _descriptionController;
  late _WorldInfoScope _scope;
  String? _selectedCharacterId;
  bool _isSaving = false;

  @override
  void initState() {
    super.initState();
    _nameController = TextEditingController(text: widget.initialName ?? '');
    _descriptionController =
        TextEditingController(text: widget.initialDescription ?? '');

    // Determine initial scope
    if (widget.initialIsGlobal) {
      _scope = _WorldInfoScope.global;
    } else if (widget.initialCharacterId != null) {
      _scope = _WorldInfoScope.specificCharacter;
      _selectedCharacterId = widget.initialCharacterId;
    } else {
      _scope = _WorldInfoScope.allCharacters;
    }
  }

  @override
  void dispose() {
    _nameController.dispose();
    _descriptionController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;

    // Get character list from provider
    final charactersAsync = widget.ref.watch(characterListProvider);

    return AlertDialog(
      title: Text(widget.title),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: _nameController,
              decoration: InputDecoration(
                labelText: l10n.name,
                hintText: l10n.enterLorebookName,
                border: const OutlineInputBorder(),
              ),
              autofocus: true,
            ),
            const SizedBox(height: 16),
            TextField(
              controller: _descriptionController,
              decoration: InputDecoration(
                labelText: l10n.description,
                hintText: l10n.optionalDescriptionHint,
                border: const OutlineInputBorder(),
              ),
              maxLines: 2,
            ),
            const SizedBox(height: 24),

            // Scope selection
            Text(
              l10n.scope,
              style: const TextStyle(
                fontWeight: FontWeight.bold,
                fontSize: 14,
              ),
            ),
            const SizedBox(height: 8),

            // Global scope option
            RadioListTile<_WorldInfoScope>(
              title: Text(l10n.globalScope),
              subtitle: Text(l10n.applyToAllChats),
              value: _WorldInfoScope.global,
              groupValue: _scope,
              onChanged: (value) => setState(() {
                _scope = value!;
                _selectedCharacterId = null;
              }),
              contentPadding: EdgeInsets.zero,
              dense: true,
            ),

            // All characters option
            RadioListTile<_WorldInfoScope>(
              title: Text(l10n.allCharactersAvailable),
              subtitle: Text(l10n.availableToAllCharactersNotGlobal),
              value: _WorldInfoScope.allCharacters,
              groupValue: _scope,
              onChanged: (value) => setState(() {
                _scope = value!;
                _selectedCharacterId = null;
              }),
              contentPadding: EdgeInsets.zero,
              dense: true,
            ),

            // Specific character option
            RadioListTile<_WorldInfoScope>(
              title: Text(l10n.specificCharacter),
              subtitle: Text(l10n.linkToSpecificCharacter),
              value: _WorldInfoScope.specificCharacter,
              groupValue: _scope,
              onChanged: (value) => setState(() {
                _scope = value!;
              }),
              contentPadding: EdgeInsets.zero,
              dense: true,
            ),

            // Character dropdown (when specific character is selected)
            if (_scope == _WorldInfoScope.specificCharacter)
              Padding(
                padding: const EdgeInsets.only(left: 16, top: 8),
                child: charactersAsync.when(
                  loading: () => const CircularProgressIndicator(),
                  error: (error, stack) => Text('${l10n.error}: $error'),
                  data: (characters) {
                    if (characters.isEmpty) {
                      return Text(
                        l10n.noCharactersAvailable,
                        style: const TextStyle(color: Colors.grey),
                      );
                    }
                    return DropdownButtonFormField<String>(
                      value: _selectedCharacterId,
                      decoration: InputDecoration(
                        labelText: l10n.selectCharacter,
                        border: const OutlineInputBorder(),
                        contentPadding: const EdgeInsets.symmetric(
                            horizontal: 12, vertical: 8),
                      ),
                      items: characters.map((char) {
                        return DropdownMenuItem(
                          value: char.id,
                          child: Text(char.name),
                        );
                      }).toList(),
                      onChanged: (value) {
                        setState(() => _selectedCharacterId = value);
                        _log('Selected character: $value');
                      },
                    );
                  },
                ),
              ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _isSaving ? null : () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        ElevatedButton(
          onPressed: _isSaving ? null : _save,
          child: _isSaving
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : Text(l10n.save),
        ),
      ],
    );
  }

  Future<void> _save() async {
    final l10n = AppLocalizations.of(context)!;
    final name = _nameController.text.trim();
    if (name.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(l10n.pleaseEnterName2)),
      );
      return;
    }

    // Validate character selection if specific character is chosen
    if (_scope == _WorldInfoScope.specificCharacter &&
        _selectedCharacterId == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(l10n.pleaseSelectCharacter)),
      );
      return;
    }

    setState(() => _isSaving = true);

    try {
      // Determine values based on scope
      final isGlobal = _scope == _WorldInfoScope.global;
      final characterId = _scope == _WorldInfoScope.specificCharacter
          ? _selectedCharacterId
          : null;

      _log(
          'Saving world info: name=$name, scope=$_scope, isGlobal=$isGlobal, characterId=$characterId');

      await widget.onSave(
        name,
        _descriptionController.text.trim().isEmpty
            ? null
            : _descriptionController.text.trim(),
        isGlobal,
        characterId,
      );
      if (mounted) {
        Navigator.pop(context);
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('${l10n.error}: $e')),
        );
        setState(() => _isSaving = false);
      }
    }
  }
}

/// Screen for managing entries within a World Info
class WorldInfoEntriesScreen extends ConsumerStatefulWidget {
  final WorldInfo worldInfo;

  const WorldInfoEntriesScreen({super.key, required this.worldInfo});

  @override
  ConsumerState<WorldInfoEntriesScreen> createState() =>
      _WorldInfoEntriesScreenState();
}

class _WorldInfoEntriesScreenState
    extends ConsumerState<WorldInfoEntriesScreen> {
  late WorldInfo _worldInfo;
  bool _isLoading = true;

  @override
  void initState() {
    super.initState();
    _worldInfo = widget.worldInfo;
    _loadWorldInfo();
  }

  Future<void> _loadWorldInfo() async {
    final updated = await ref
        .read(worldInfoRepositoryProvider)
        .getWorldInfoById(widget.worldInfo.id);
    if (!mounted || updated == null) return;
    setState(() {
      _worldInfo = updated;
      _isLoading = false;
    });
  }

  void _refreshWorldInfo() => _loadWorldInfo();

  @override
  Widget build(BuildContext context) {
    // Listen to changes
    ref.listen(worldInfoNotifierProvider, (previous, next) {
      _refreshWorldInfo();
    });

    return Scaffold(
      appBar: AppBar(
        title: Text(_worldInfo.name),
        actions: [
          IconButton(
            icon: const Icon(Icons.add),
            tooltip: AppLocalizations.of(context)!.addEntry,
            onPressed: () => _showEntryDialog(context, ref, null),
          ),
        ],
      ),
      body: _isLoading
          ? const Center(child: CircularProgressIndicator())
          : _worldInfo.entries.isEmpty
          ? _buildEmptyState(context)
          : ReorderableListView.builder(
              padding: const EdgeInsets.all(16),
              itemCount: _worldInfo.entries.length,
              onReorder: (oldIndex, newIndex) {
                // TODO: Implement reordering
              },
              itemBuilder: (context, index) {
                final entry = _worldInfo.entries[index];
                return _WorldInfoEntryCard(
                  key: ValueKey(entry.id),
                  entry: entry,
                  onTap: () => _showEntryDialog(context, ref, entry),
                  onDelete: () =>
                      _showDeleteEntryConfirmation(context, ref, entry),
                  onToggle: (enabled) {
                    ref.read(worldInfoNotifierProvider.notifier).updateEntry(
                          entry.copyWith(enabled: enabled),
                        );
                  },
                );
              },
            ),
    );
  }

  Widget _buildEmptyState(BuildContext context) {
    return Center(
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          const Icon(
            Icons.note_add_outlined,
            size: 64,
            color: AppTheme.textMuted,
          ),
          const SizedBox(height: 16),
          Text(
            AppLocalizations.of(context)!.noEntriesYet,
            style: const TextStyle(
              fontSize: 18,
              color: AppTheme.textSecondary,
            ),
          ),
          const SizedBox(height: 8),
          Text(
            AppLocalizations.of(context)!.addEntriesWithKeywords,
            style: const TextStyle(color: AppTheme.textMuted),
          ),
          const SizedBox(height: 24),
          ElevatedButton.icon(
            onPressed: () => _showEntryDialog(context, ref, null),
            icon: const Icon(Icons.add),
            label: Text(AppLocalizations.of(context)!.addEntry),
          ),
        ],
      ),
    );
  }

  void _showEntryDialog(
      BuildContext context, WidgetRef ref, WorldInfoEntry? entry) {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => WorldInfoEntryEditorScreen(
          worldInfoId: _worldInfo.id,
          entry: entry,
        ),
      ),
    );
  }

  void _showDeleteEntryConfirmation(
      BuildContext context, WidgetRef ref, WorldInfoEntry entry) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(AppLocalizations.of(context)!.deleteEntry),
        content: Text(AppLocalizations.of(context)!
            .deleteEntryConfirmation(entry.keys.join(", "))),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(AppLocalizations.of(context)!.cancel),
          ),
          TextButton(
            onPressed: () {
              Navigator.pop(context);
              ref
                  .read(worldInfoNotifierProvider.notifier)
                  .deleteEntry(entry.id);
            },
            style: TextButton.styleFrom(foregroundColor: Colors.red),
            child: Text(AppLocalizations.of(context)!.delete),
          ),
        ],
      ),
    );
  }
}

/// Card widget for displaying a World Info Entry
class _WorldInfoEntryCard extends StatelessWidget {
  final WorldInfoEntry entry;
  final VoidCallback onTap;
  final VoidCallback onDelete;
  final ValueChanged<bool> onToggle;

  const _WorldInfoEntryCard({
    super.key,
    required this.entry,
    required this.onTap,
    required this.onDelete,
    required this.onToggle,
  });

  void _copyToClipboard(BuildContext context) {
    final text = 'Keys: ${entry.keys.join(", ")}\n'
        '${entry.comment.isNotEmpty ? "Comment: ${entry.comment}\n" : ""}'
        'Content: ${entry.content}';
    Clipboard.setData(ClipboardData(text: text));
    final l10n = AppLocalizations.of(context);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text('${l10n!.copiedToClipboard}: ${entry.keys.join(", ")}'),
        duration: const Duration(seconds: 2),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      color: AppTheme.darkCard,
      child: InkWell(
        onTap: onTap,
        onLongPress: () => _copyToClipboard(context),
        borderRadius: BorderRadius.circular(12),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Wrap(
                      spacing: 4,
                      runSpacing: 4,
                      children: entry.keys
                          .map((key) => Chip(
                                label: Text(key,
                                    style: const TextStyle(fontSize: 12)),
                                backgroundColor: AppTheme.primaryColor
                                    .withValues(alpha: 0.2),
                                padding: EdgeInsets.zero,
                                materialTapTargetSize:
                                    MaterialTapTargetSize.shrinkWrap,
                              ))
                          .toList(),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.copy, size: 18),
                    onPressed: () => _copyToClipboard(context),
                    tooltip: l10n.copiedToClipboard,
                  ),
                  Switch(
                    value: entry.enabled,
                    onChanged: onToggle,
                  ),
                  IconButton(
                    icon: const Icon(Icons.delete_outline, color: Colors.red),
                    onPressed: onDelete,
                  ),
                ],
              ),
              if (entry.comment.isNotEmpty) ...[
                const SizedBox(height: 8),
                Text(
                  entry.comment,
                  style: const TextStyle(
                    color: AppTheme.textSecondary,
                    fontStyle: FontStyle.italic,
                    fontSize: 12,
                  ),
                ),
              ],
              const SizedBox(height: 8),
              Text(
                entry.content,
                style: const TextStyle(fontSize: 14),
                maxLines: 3,
                overflow: TextOverflow.ellipsis,
              ),
              if (entry.constant || entry.selective) ...[
                const SizedBox(height: 8),
                Row(
                  children: [
                    if (entry.constant)
                      _buildBadge(l10n.constant, Colors.orange),
                    if (entry.selective)
                      _buildBadge(l10n.selective, Colors.purple),
                  ],
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildBadge(String label, Color color) {
    return Container(
      margin: const EdgeInsets.only(right: 8),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.2),
        borderRadius: BorderRadius.circular(4),
      ),
      child: Text(
        label,
        style:
            TextStyle(fontSize: 10, color: color, fontWeight: FontWeight.bold),
      ),
    );
  }
}

/// Dialog for creating/editing World Info Entry
class _WorldInfoEntryDialog extends StatefulWidget {
  final String title;
  final WorldInfoEntry? entry;
  final Future<void> Function(
    List<String> keys,
    String content,
    String comment,
    List<String> secondaryKeys,
    WorldInfoPosition position,
    bool constant,
    bool selective,
    int insertionOrder,
  ) onSave;

  const _WorldInfoEntryDialog({
    required this.title,
    this.entry,
    required this.onSave,
  });

  @override
  State<_WorldInfoEntryDialog> createState() => _WorldInfoEntryDialogState();
}

class _WorldInfoEntryDialogState extends State<_WorldInfoEntryDialog> {
  late TextEditingController _keysController;
  late TextEditingController _secondaryKeysController;
  late TextEditingController _contentController;
  late TextEditingController _commentController;
  late TextEditingController _orderController;
  late WorldInfoPosition _position;
  late bool _constant;
  late bool _selective;
  bool _isSaving = false;

  @override
  void initState() {
    super.initState();
    _keysController = TextEditingController(
      text: widget.entry?.keys.join(', ') ?? '',
    );
    _secondaryKeysController = TextEditingController(
      text: widget.entry?.secondaryKeys.join(', ') ?? '',
    );
    _contentController = TextEditingController(
      text: widget.entry?.content ?? '',
    );
    _commentController = TextEditingController(
      text: widget.entry?.comment ?? '',
    );
    _orderController = TextEditingController(
      text: widget.entry?.insertionOrder.toString() ?? '0',
    );
    _position = widget.entry?.position ?? WorldInfoPosition.before;
    // Default constant to true for new entries (entries without keys are always included)
    _constant = widget.entry?.constant ?? true;
    _selective = widget.entry?.selective ?? false;
  }

  @override
  void dispose() {
    _keysController.dispose();
    _secondaryKeysController.dispose();
    _contentController.dispose();
    _commentController.dispose();
    _orderController.dispose();
    super.dispose();
  }

  String _getPositionLabel(BuildContext context, WorldInfoPosition position) {
    final l10n = AppLocalizations.of(context)!;
    switch (position) {
      case WorldInfoPosition.before:
        return l10n.beforeCharacterDefinition; // ↑Char
      case WorldInfoPosition.after:
        return l10n.afterCharacterDefinition; // ↓Char
      case WorldInfoPosition.ANTop:
        return l10n.beforeAuthorNote; // ↑AT
      case WorldInfoPosition.ANBottom:
        return l10n.afterAuthorNote; // ↓AT
      case WorldInfoPosition.atDepth:
        return l10n.atDepth; // @D
      case WorldInfoPosition.EMTop:
        return l10n.beforeExampleMessages; // ↑EM
      case WorldInfoPosition.EMBottom:
        return l10n.afterExampleMessages; // ↓EM
      case WorldInfoPosition.outlet:
        return 'Outlet'; // Named outlet
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    return AlertDialog(
      title: Text(widget.title),
      content: SizedBox(
        width: MediaQuery.of(context).size.width * 0.8,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _keysController,
                decoration: InputDecoration(
                  labelText: l10n.keywordsCommaSeparated,
                  hintText: l10n.keywordsHint,
                  border: const OutlineInputBorder(),
                  helperText: l10n.entryActivatesWhenKeywordFound,
                ),
              ),
              const SizedBox(height: 16),
              TextField(
                controller: _secondaryKeysController,
                decoration: InputDecoration(
                  labelText: l10n.secondaryKeysOptional,
                  hintText: l10n.secondaryKeysHint,
                  border: const OutlineInputBorder(),
                  helperText: l10n.bothPrimaryAndSecondaryMustMatch,
                ),
              ),
              const SizedBox(height: 16),
              TextField(
                controller: _commentController,
                decoration: InputDecoration(
                  labelText: l10n.commentOptional,
                  hintText: l10n.noteForThisEntry,
                  border: const OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 16),
              TextField(
                controller: _contentController,
                decoration: InputDecoration(
                  labelText: l10n.contentLabel,
                  hintText: l10n.contextToInjectWhenMatches,
                  border: const OutlineInputBorder(),
                  alignLabelWithHint: true,
                ),
                maxLines: 6,
              ),
              const SizedBox(height: 16),
              // Position dropdown
              DropdownButtonFormField<WorldInfoPosition>(
                value: _position,
                decoration: InputDecoration(
                  labelText: l10n.insertionPosition,
                  border: const OutlineInputBorder(),
                ),
                items: WorldInfoPosition.values.map((pos) {
                  return DropdownMenuItem(
                    value: pos,
                    child: Text(_getPositionLabel(context, pos)),
                  );
                }).toList(),
                onChanged: (value) {
                  if (value != null) {
                    setState(() => _position = value);
                  }
                },
              ),
              const SizedBox(height: 16),
              // Insertion order
              TextField(
                controller: _orderController,
                decoration: InputDecoration(
                  labelText: l10n.insertionOrder,
                  hintText: '0',
                  border: const OutlineInputBorder(),
                  helperText: l10n.lowerOrderInsertsFirst,
                ),
                keyboardType: TextInputType.number,
              ),
              const SizedBox(height: 16),
              // Constant switch
              SwitchListTile(
                title: Text(l10n.constant),
                subtitle: Text(l10n.alwaysIncludeInPrompt),
                value: _constant,
                onChanged: (value) => setState(() => _constant = value),
                contentPadding: EdgeInsets.zero,
              ),
              // Selective switch
              SwitchListTile(
                title: Text(l10n.selective),
                subtitle: Text(l10n.requiresSecondaryKey),
                value: _selective,
                onChanged: (value) => setState(() => _selective = value),
                contentPadding: EdgeInsets.zero,
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _isSaving ? null : () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        ElevatedButton(
          onPressed: _isSaving ? null : _save,
          child: _isSaving
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : Text(l10n.save),
        ),
      ],
    );
  }

  Future<void> _save() async {
    final l10n = AppLocalizations.of(context)!;
    final keys = _keysController.text
        .split(',')
        .map((k) => k.trim())
        .where((k) => k.isNotEmpty)
        .toList();

    // Keys are optional - entries without keys are treated as constant (always included)
    // No validation needed for keys

    final content = _contentController.text.trim();
    if (content.isEmpty) {
      final message = l10n.pleaseEnterContent;
      _log('Validation failed: $message');
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(message)),
      );
      return;
    }

    final secondaryKeys = _secondaryKeysController.text
        .split(',')
        .map((k) => k.trim())
        .where((k) => k.isNotEmpty)
        .toList();

    final insertionOrder = int.tryParse(_orderController.text.trim()) ?? 0;

    // If no keys provided, force constant to true
    final actualConstant = keys.isEmpty ? true : _constant;

    setState(() => _isSaving = true);

    _log(
        'Saving entry: keys=$keys, constant=$actualConstant, selective=$_selective, position=$_position');

    try {
      await widget.onSave(
        keys,
        content,
        _commentController.text.trim(),
        secondaryKeys,
        _position,
        actualConstant,
        _selective,
        insertionOrder,
      );
      if (mounted) {
        Navigator.pop(context);
      }
    } catch (e, st) {
      _log('Failed to save entry', error: e.toString(), stackTrace: st);
      if (mounted) {
        final message = '${l10n.error}: $e';
        _log('Showing error: $message');
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(message)),
        );
        setState(() => _isSaving = false);
      }
    }
  }
}
