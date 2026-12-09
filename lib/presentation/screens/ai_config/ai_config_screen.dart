import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import '../../../core/security/endpoint_security_policy.dart';
import '../../../core/security/e2ee_egress_guard.dart';
import '../../../data/models/instruct_template.dart';
import '../../../domain/models/venice_e2ee.dart';
import '../../../domain/services/llm_service.dart';
import '../../../domain/services/region_service.dart';
import '../../providers/ai_preset_providers.dart';
import '../../providers/instruct_providers.dart';
import '../../providers/settings_providers.dart';
import '../../router/app_router.dart';
import '../../theme/app_theme.dart';
import '../../widgets/chat/e2ee_security_badge.dart';
import '../../widgets/chat/venice_security_inspector_sheet.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';

/// Provider for China region detection
final isChinaRegionProvider = FutureProvider<bool>((ref) async {
  return await RegionService.isChinaRegion();
});

/// AI Configuration screen - top-level entry for all AI-related settings
class AIConfigScreen extends ConsumerWidget {
  const AIConfigScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final activePreset = ref.watch(activeAIPresetProvider);

    return Scaffold(
      appBar: AppBar(
        title: Text(AppLocalizations.of(context)!.aiConfiguration),
        actions: [
          IconButton(
            icon: const Icon(Icons.file_download),
            tooltip: AppLocalizations.of(context)!.importPreset,
            onPressed: () => context.push(AppRoutes.aiPresets),
          ),
        ],
      ),
      body: ListView(
        children: [
          // Active Preset Banner
          if (activePreset != null)
            Container(
              margin: const EdgeInsets.all(16),
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  colors: [
                    AppTheme.primaryColor.withValues(alpha: 0.2),
                    AppTheme.accentColor.withValues(alpha: 0.1),
                  ],
                ),
                borderRadius: BorderRadius.circular(16),
                border: Border.all(
                  color: AppTheme.primaryColor.withValues(alpha: 0.3),
                ),
              ),
              child: Row(
                children: [
                  Container(
                    width: 48,
                    height: 48,
                    decoration: BoxDecoration(
                      color: AppTheme.primaryColor,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: const Icon(
                      Icons.auto_awesome,
                      color: Colors.white,
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          AppLocalizations.of(context)!.activePreset,
                          style: const TextStyle(
                            fontSize: 12,
                            color: AppTheme.textMuted,
                          ),
                        ),
                        Text(
                          activePreset.name,
                          style: const TextStyle(
                            fontSize: 18,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ],
                    ),
                  ),
                  TextButton(
                    onPressed: () => context.push(AppRoutes.aiPresets),
                    child: Text(AppLocalizations.of(context)!.change),
                  ),
                ],
              ),
            ),

          _buildSectionHeader(
              context, AppLocalizations.of(context)!.presetsAndTemplates),
          ListTile(
            leading: const Icon(Icons.auto_awesome),
            title: Text(AppLocalizations.of(context)!.aiPresets),
            subtitle: Text(activePreset?.name ??
                AppLocalizations.of(context)!.noPresetSelected),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => context.push(AppRoutes.aiPresets),
          ),
          const _InstructTemplateTile(),
          ListTile(
            leading: const Icon(Icons.reorder),
            title: Text(AppLocalizations.of(context)!.promptManager),
            subtitle: Text(
                AppLocalizations.of(context)!.orderAndTogglePromptSections),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => context.push(AppRoutes.promptManager),
          ),

          const Divider(height: 32),
          _buildSectionHeader(
              context, AppLocalizations.of(context)!.llmConnection),
          const _ConnectionProfilesTile(),
          const _LLMProviderTile(),
          const _ApiKeyTile(),
          const _ApiUrlTile(),
          const _ModelTile(),
          const _OpenRouterProviderTile(),
          const _ConnectionTestTile(),
          const _VeniceE2eeSection(),

          const Divider(height: 32),
          _buildSectionHeader(
              context, AppLocalizations.of(context)!.generationSettings),
          const _ContextLengthTile(),
          const _MaxTokensTile(),
          const _TemperatureTile(),
          const _TopPTile(),
          const _ReasoningEffortTile(),
          const _PromptCacheTile(),
          const _MergeRolesTile(),
          const _StreamingTile(),
          ListTile(
            leading: const Icon(Icons.tune),
            title: Text(AppLocalizations.of(context)!.advancedSamplerSettings),
            subtitle:
                Text(AppLocalizations.of(context)!.fullControlOverSampling),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => context.push(AppRoutes.advancedSettings),
          ),

          const SizedBox(height: 32),
        ],
      ),
    );
  }

  Widget _buildSectionHeader(BuildContext context, String title) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
      child: Text(
        title,
        style: Theme.of(context).textTheme.titleSmall?.copyWith(
              color: AppTheme.accentColor,
              fontWeight: FontWeight.bold,
            ),
      ),
    );
  }
}

class _InstructTemplateTile extends ConsumerWidget {
  const _InstructTemplateTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final activeTemplate = ref.watch(activeInstructTemplateProvider);
    final allTemplates = ref.watch(allInstructTemplatesProvider);

    return ListTile(
      leading: const Icon(Icons.code),
      title: Text(AppLocalizations.of(context)!.instructTemplate),
      subtitle: Text(activeTemplate.name),
      onTap: () =>
          _showTemplatePicker(context, ref, activeTemplate, allTemplates),
    );
  }

  void _showTemplatePicker(
    BuildContext context,
    WidgetRef ref,
    InstructTemplate activeTemplate,
    List<InstructTemplate> allTemplates,
  ) {
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      builder: (context) => DraggableScrollableSheet(
        initialChildSize: 0.6,
        minChildSize: 0.3,
        maxChildSize: 0.9,
        expand: false,
        builder: (context, scrollController) => SafeArea(
          child: Column(
            children: [
              Padding(
                padding: const EdgeInsets.all(16),
                child: Text(
                  AppLocalizations.of(context)!.selectInstructTemplate,
                  style: const TextStyle(
                    fontSize: 18,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 16),
                child: Text(
                  AppLocalizations.of(context)!.instructTemplateDescription,
                  style: const TextStyle(
                    fontSize: 12,
                    color: AppTheme.textMuted,
                  ),
                ),
              ),
              const SizedBox(height: 8),
              Expanded(
                child: ListView.builder(
                  controller: scrollController,
                  itemCount: allTemplates.length,
                  itemBuilder: (context, index) {
                    final template = allTemplates[index];
                    final isSelected = template.id == activeTemplate.id;

                    return ListTile(
                      leading: Icon(
                        isSelected ? Icons.check_circle : Icons.circle_outlined,
                        color: isSelected
                            ? AppTheme.primaryColor
                            : AppTheme.textMuted,
                      ),
                      title: Text(
                        template.name,
                        style: TextStyle(
                          fontWeight:
                              isSelected ? FontWeight.bold : FontWeight.normal,
                        ),
                      ),
                      subtitle: Text(
                        template.description,
                        style: const TextStyle(fontSize: 12),
                      ),
                      onTap: () {
                        ref
                            .read(activeInstructTemplateIdProvider.notifier)
                            .state = template.id;
                        Navigator.pop(context);
                      },
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _LLMProviderTile extends ConsumerWidget {
  const _LLMProviderTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    final providerName = _providerName(config.provider);

    return ListTile(
      leading: const Icon(Icons.cloud),
      title: Text(AppLocalizations.of(context)!.provider),
      subtitle: Text(providerName),
      onTap: () => _showProviderPicker(context, ref, config),
      onLongPress: () => _copyToClipboard(context, providerName),
    );
  }

  void _copyToClipboard(BuildContext context, String text) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content:
            Text('${AppLocalizations.of(context)!.copiedToClipboard}: $text'),
        duration: const Duration(seconds: 2),
      ),
    );
  }

  String _providerName(LLMProvider provider) {
    switch (provider) {
      case LLMProvider.openai:
        return 'OAI Compatible';
      case LLMProvider.claude:
        return 'Claude (Anthropic)';
      case LLMProvider.openRouter:
        return 'OpenRouter';
      case LLMProvider.gemini:
        return 'Gemini (Google)';
      case LLMProvider.ollama:
        return 'Ollama (Local)';
      case LLMProvider.koboldCpp:
        return 'KoboldCpp (Local)';
      case LLMProvider.deepSeek:
        return 'DeepSeek';
      case LLMProvider.qwen:
        return 'Qwen (Alibaba)';
      case LLMProvider.siliconFlow:
        return 'SiliconFlow (硅基流动)';
      case LLMProvider.moonshot:
        return 'Moonshot (Kimi)';
      case LLMProvider.zai:
        return 'Z.AI (智谱 GLM)';
      case LLMProvider.miniMax:
        return 'MiniMax';
      case LLMProvider.chutes:
        return 'Chutes AI (E2EE)';
      case LLMProvider.venice:
        return 'Venice AI';
      case LLMProvider.openAICompatible:
        return 'OAI Compatible';
    }
  }

  /// Check if OpenAI should be hidden based on region or language setting
  bool _shouldHideOpenAI(BuildContext context, bool isChinaRegion) {
    // Hide if in China region (detected via App Store/SIM)
    if (isChinaRegion) {
      return true;
    }

    // Also hide if app language is set to Chinese (zh)
    final locale = Localizations.localeOf(context);
    if (locale.languageCode == 'zh') {
      return true;
    }

    return false;
  }

  /// Get filtered list of providers based on region and language
  List<LLMProvider> _getAvailableProviders(
      BuildContext context, bool isChinaRegion) {
    final hideOpenAI = _shouldHideOpenAI(context, isChinaRegion);
    return LLMProvider.values.where((provider) {
      // Hide OpenAI in China region or when language is Chinese
      if (hideOpenAI && provider == LLMProvider.openai) {
        return false;
      }
      return true;
    }).toList();
  }

  void _showProviderPicker(
      BuildContext context, WidgetRef ref, LLMConfig config) {
    // Get the China region status from provider
    final isChinaAsync = ref.read(isChinaRegionProvider);
    final isChinaRegion = isChinaAsync.valueOrNull ?? false;
    final availableProviders = _getAvailableProviders(context, isChinaRegion);

    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      builder: (context) => DraggableScrollableSheet(
        initialChildSize: 0.6,
        minChildSize: 0.3,
        maxChildSize: 0.9,
        expand: false,
        builder: (context, scrollController) => SafeArea(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Padding(
                padding: const EdgeInsets.all(16),
                child: Text(
                  AppLocalizations.of(context)!.selectLlmProvider,
                  style: const TextStyle(
                    fontSize: 18,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              Expanded(
                child: ListView(
                  controller: scrollController,
                  children: availableProviders
                      .map((provider) => RadioListTile<LLMProvider>(
                            title: Text(_providerName(provider)),
                            subtitle: Text(_providerDescription(provider)),
                            value: provider,
                            groupValue: config.provider,
                            onChanged: (value) async {
                              if (value != null) {
                                if (config.provider.isE2ee && !value.isE2ee) {
                                  final confirmed = await showDialog<bool>(
                                    context: context,
                                    builder: (dialogContext) => AlertDialog(
                                      title: const Text('Switch Off E2EE?'),
                                      content: Text(
                                        'This switch disables ${config.provider.e2eeProviderLabel} E2EE. '
                                        'Future messages may be sent in plaintext.',
                                      ),
                                      actions: [
                                        TextButton(
                                          onPressed: () => Navigator.pop(dialogContext, false),
                                          child: const Text('Cancel'),
                                        ),
                                        FilledButton(
                                          onPressed: () => Navigator.pop(dialogContext, true),
                                          child: const Text('Switch Off E2EE'),
                                        ),
                                      ],
                                    ),
                                  );
                                  if (confirmed != true || !context.mounted) return;
                                }
                                ref
                                    .read(llmConfigProvider.notifier)
                                    .updateProvider(value);
                                Navigator.pop(context);
                              }
                            },
                          ))
                      .toList(),
                ),
              ),
              const SizedBox(height: 16),
            ],
          ),
        ),
      ),
    );
  }

  String _providerDescription(LLMProvider provider) {
    switch (provider) {
      case LLMProvider.openai:
        return '5.2';
      case LLMProvider.claude:
        return 'Claude 4.5';
      case LLMProvider.openRouter:
        return 'Multiple providers';
      case LLMProvider.gemini:
        return 'Gemini 3 Pro, Flash';
      case LLMProvider.ollama:
        return 'Local models';
      case LLMProvider.koboldCpp:
        return 'GGUF models';
      case LLMProvider.deepSeek:
        return 'DeepSeek V3.2, DeepSeek R1';
      case LLMProvider.qwen:
        return 'Qwen Plus, Qwen Max';
      case LLMProvider.siliconFlow:
        return 'DeepSeek, Qwen, GLM hosting';
      case LLMProvider.moonshot:
        return 'Kimi K2, Kimi Latest';
      case LLMProvider.zai:
        return 'GLM-5, GLM-5 Turbo';
      case LLMProvider.miniMax:
        return 'MiniMax M2 series';
      case LLMProvider.chutes:
      case LLMProvider.venice:
        return 'Private & End-to-End Encrypted (E2EE)';
      case LLMProvider.openAICompatible:
        return 'Custom OAI-compatible API';
    }
  }
}

class _ApiKeyTile extends ConsumerStatefulWidget {
  const _ApiKeyTile();

  @override
  ConsumerState<_ApiKeyTile> createState() => _ApiKeyTileState();
}

class _ApiKeyTileState extends ConsumerState<_ApiKeyTile> {
  bool _obscureText = true;

  @override
  Widget build(BuildContext context) {
    final config = ref.watch(llmConfigProvider);
    final isLocal = config.provider == LLMProvider.ollama ||
        config.provider == LLMProvider.koboldCpp;

    if (isLocal) return const SizedBox.shrink();

    return ListTile(
      leading: const Icon(Icons.key),
      title: Text(AppLocalizations.of(context)!.apiKey),
      subtitle: Text(
        config.apiKey.isEmpty
            ? AppLocalizations.of(context)!.notSet
            : _obscureText
                ? '••••••••${config.apiKey.length > 8 ? config.apiKey.substring(config.apiKey.length - 4) : ''}'
                : config.apiKey,
      ),
      trailing: IconButton(
        icon: Icon(_obscureText ? Icons.visibility : Icons.visibility_off),
        onPressed: () => setState(() => _obscureText = !_obscureText),
      ),
      onTap: () => _showApiKeyDialog(context, ref, config),
      onLongPress: config.apiKey.isNotEmpty
          ? () => _copyToClipboard(context, config.apiKey)
          : null,
    );
  }

  void _copyToClipboard(BuildContext context, String text) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(AppLocalizations.of(context)!.copiedToClipboard),
        duration: const Duration(seconds: 2),
      ),
    );
  }

  void _showApiKeyDialog(
      BuildContext context, WidgetRef ref, LLMConfig config) {
    final controller = TextEditingController(text: config.apiKey);

    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(AppLocalizations.of(context)!.apiKey),
        content: TextField(
          controller: controller,
          decoration: InputDecoration(
            labelText: AppLocalizations.of(context)!.enterApiKey,
            hintText: config.provider == LLMProvider.chutes ? 'cpk_...' : 'sk-...',
          ),
          obscureText: true,
          autofocus: true,
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(AppLocalizations.of(context)!.cancel),
          ),
          TextButton(
            onPressed: () {
              ref
                  .read(llmConfigProvider.notifier)
                  .updateApiKey(controller.text);
              Navigator.pop(context);
            },
            child: Text(AppLocalizations.of(context)!.save),
          ),
        ],
      ),
    );
  }
}

/// Returns `true` when [apiUrl] targets a non-loopback host over cleartext
/// `http://`, where API keys and prompts are exposed in transit (S5 / M5).
bool isInsecureCleartextHttpApiUrl(String apiUrl) {
  final trimmed = apiUrl.trim();
  if (trimmed.isEmpty) return false;
  final uri = Uri.tryParse(trimmed);
  if (uri == null || uri.scheme.toLowerCase() != 'http') {
    return false;
  }
  final host = uri.host.trim().toLowerCase();
  if (host.isEmpty) return false;
  return !EndpointSecurityPolicy.isLoopbackHost(host);
}

class _CleartextHttpWarningCard extends StatelessWidget {
  final EdgeInsetsGeometry margin;

  const _CleartextHttpWarningCard({
    super.key,
    this.margin = const EdgeInsets.fromLTRB(16, 4, 16, 8),
  });

  @override
  Widget build(BuildContext context) {
    const warningColor = Color(0xFFF59E0B);
    return Container(
      margin: margin,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: warningColor.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: warningColor.withValues(alpha: 0.5)),
      ),
      child: const Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.warning_amber_rounded, color: warningColor, size: 20),
          SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Cleartext HTTP Warning',
                  style: TextStyle(
                    fontWeight: FontWeight.bold,
                    fontSize: 12,
                    color: warningColor,
                  ),
                ),
                SizedBox(height: 4),
                Text(
                  'API keys and chat messages sent over http:// are unencrypted '
                  'and insecure outside localhost, and cleartext HTTP is blocked '
                  'for external hosts on Android. Use an https:// endpoint.',
                  style: TextStyle(
                    fontSize: 12,
                    color: AppTheme.textSecondary,
                    height: 1.35,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ApiUrlTile extends ConsumerWidget {
  const _ApiUrlTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    final showCleartextWarning = isInsecureCleartextHttpApiUrl(config.apiUrl);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ListTile(
          leading: const Icon(Icons.link),
          title: Text(AppLocalizations.of(context)!.apiUrl),
          subtitle: Text(config.apiUrl),
          onTap: () => _showApiUrlDialog(context, ref, config),
          onLongPress: config.apiUrl.isNotEmpty
              ? () => _copyToClipboard(context, config.apiUrl)
              : null,
        ),
        if (showCleartextWarning)
          const _CleartextHttpWarningCard(
            key: Key('cleartext-http-warning-card'),
          ),
      ],
    );
  }

  void _copyToClipboard(BuildContext context, String text) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content:
            Text('${AppLocalizations.of(context)!.copiedToClipboard}: $text'),
        duration: const Duration(seconds: 2),
      ),
    );
  }

  Future<void> _showApiUrlDialog(
      BuildContext context, WidgetRef ref, LLMConfig config) async {
    final controller = TextEditingController(text: config.apiUrl);
    String? validationError;

    await showDialog<void>(
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (dialogContext, setDialogState) {
          final isInsecure = isInsecureCleartextHttpApiUrl(controller.text);
          return AlertDialog(
            title: Text(AppLocalizations.of(dialogContext)!.apiUrl),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: controller,
                  keyboardType: TextInputType.url,
                  decoration: InputDecoration(
                    labelText: AppLocalizations.of(dialogContext)!.apiEndpointUrl,
                    errorText: validationError,
                    errorMaxLines: 3,
                  ),
                  autofocus: true,
                  onChanged: (_) => setDialogState(() {
                    validationError = null;
                  }),
                ),
                if (isInsecure) ...[
                  const SizedBox(height: 12),
                  const _CleartextHttpWarningCard(
                    key: Key('cleartext-http-dialog-warning'),
                    margin: EdgeInsets.zero,
                  ),
                ],
              ],
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialogContext),
                child: Text(AppLocalizations.of(dialogContext)!.cancel),
              ),
              TextButton(
                onPressed: () async {
                  final result = await confirmAndValidateApiEndpoint(
                    dialogContext,
                    controller.text,
                    allowEmpty: false,
                  );
                  if (!dialogContext.mounted) return;
                  if (!result.allowed) {
                    setDialogState(() {
                      validationError = result.errorMessage ??
                          'Only https:// (or loopback/opted-in LAN http://) endpoints are allowed.';
                    });
                    return;
                  }
                  ref
                      .read(llmConfigProvider.notifier)
                      .updateApiUrl(controller.text.trim());
                  Navigator.pop(dialogContext);
                },
                child: Text(AppLocalizations.of(dialogContext)!.save),
              ),
            ],
          );
        },
      ),
    );
    controller.dispose();
  }
}

class _ModelTile extends ConsumerStatefulWidget {
  const _ModelTile();

  @override
  ConsumerState<_ModelTile> createState() => _ModelTileState();
}

class _ModelTileState extends ConsumerState<_ModelTile> {
  @override
  Widget build(BuildContext context) {
    final config = ref.watch(llmConfigProvider);
    final modelFetchState = ref.watch(modelFetchProvider);

    ref.listen<ModelFetchState>(modelFetchProvider, (previous, next) {
      if (next.status == ModelFetchStatus.success && next.models.isNotEmpty) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) {
            _showModelListSheet(context, ref, config, next.models);
          }
        });
      } else if (next.status == ModelFetchStatus.error) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) {
            ScaffoldMessenger.of(context).showSnackBar(
              SnackBar(
                content: Text(next.errorMessage ??
                    AppLocalizations.of(context)!.failedToFetchModels),
                backgroundColor: Colors.red,
              ),
            );
          }
        });
      }
    });

    return ListTile(
      leading: const Icon(Icons.memory),
      title: Text(AppLocalizations.of(context)!.model),
      subtitle: _buildSubtitle(config, modelFetchState),
      trailing: modelFetchState.status == ModelFetchStatus.loading
          ? const SizedBox(
              width: 20,
              height: 20,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Icon(Icons.arrow_drop_down),
      onTap: modelFetchState.status == ModelFetchStatus.loading
          ? null
          : () => _showModelPicker(context, ref, config, modelFetchState),
    );
  }

  Widget _buildSubtitle(LLMConfig config, ModelFetchState modelFetchState) {
    if (modelFetchState.status == ModelFetchStatus.loading) {
      return Text(AppLocalizations.of(context)!.fetchingModels);
    }
    return Text(config.model.isEmpty
        ? AppLocalizations.of(context)!.notSet
        : config.model);
  }

  void _showModelPicker(BuildContext context, WidgetRef ref, LLMConfig config,
      ModelFetchState modelFetchState) {
    if (modelFetchState.status == ModelFetchStatus.success &&
        modelFetchState.models.isNotEmpty) {
      _showModelListSheet(context, ref, config, modelFetchState.models);
    } else {
      _showModelInputDialog(context, ref, config);
    }
  }

  void _showModelListSheet(BuildContext context, WidgetRef ref,
      LLMConfig config, List<String> models) {
    final veniceCaps = config.provider == LLMProvider.venice
        ? ref.read(llmServiceProvider).veniceModelCapabilities
        : const <String, VeniceModelCapabilities>{};
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      builder: (sheetContext) => _ModelSelectionSheet(
        models: models,
        selectedModel: config.model,
        veniceCapabilities: veniceCaps,
        onModelSelected: (model) {
          ref.read(llmConfigProvider.notifier).updateModel(model);
          Navigator.pop(sheetContext);
        },
        onRefresh: () {
          Navigator.pop(sheetContext);
          final currentConfig = ref.read(llmConfigProvider);
          ref.read(modelFetchProvider.notifier).fetchModels(currentConfig);
        },
        onManualEntry: () {
          Navigator.pop(sheetContext);
          final currentConfig = ref.read(llmConfigProvider);
          _showManualInputDialog(context, ref, currentConfig);
        },
      ),
    );
  }

  void _showModelInputDialog(
      BuildContext context, WidgetRef ref, LLMConfig config) {
    final controller = TextEditingController(text: config.model);

    showDialog(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(AppLocalizations.of(context)!.model),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: controller,
              decoration: InputDecoration(
                labelText: AppLocalizations.of(context)!.modelName,
                hintText: 'e.g., deepseek-3.2',
              ),
              autofocus: true,
            ),
            const SizedBox(height: 16),
            SizedBox(
              width: double.infinity,
              child: OutlinedButton.icon(
                icon: const Icon(Icons.cloud_download),
                label: Text(AppLocalizations.of(context)!.fetchAvailableModels),
                onPressed: () {
                  Navigator.pop(dialogContext);
                  final currentConfig = ref.read(llmConfigProvider);
                  ref
                      .read(modelFetchProvider.notifier)
                      .fetchModels(currentConfig);
                },
              ),
            ),
            const SizedBox(height: 8),
            Text(
              AppLocalizations.of(context)!.fetchModelsDescription,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: AppTheme.textMuted,
                  ),
              textAlign: TextAlign.center,
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(AppLocalizations.of(context)!.cancel),
          ),
          TextButton(
            onPressed: () {
              ref.read(llmConfigProvider.notifier).updateModel(controller.text);
              Navigator.pop(dialogContext);
            },
            child: Text(AppLocalizations.of(context)!.save),
          ),
        ],
      ),
    );
  }

  void _showManualInputDialog(
      BuildContext context, WidgetRef ref, LLMConfig config) {
    final controller = TextEditingController(text: config.model);

    showDialog(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(AppLocalizations.of(context)!.enterModelName),
        content: TextField(
          controller: controller,
          decoration: InputDecoration(
            labelText: AppLocalizations.of(context)!.modelName,
            hintText: 'e.g., deepseek-3.2',
          ),
          autofocus: true,
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(AppLocalizations.of(context)!.cancel),
          ),
          TextButton(
            onPressed: () {
              ref.read(llmConfigProvider.notifier).updateModel(controller.text);
              Navigator.pop(dialogContext);
            },
            child: Text(AppLocalizations.of(context)!.save),
          ),
        ],
      ),
    );
  }
}

class _OpenRouterProviderTile extends ConsumerWidget {
  const _OpenRouterProviderTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    if (config.provider != LLMProvider.openRouter) {
      return const SizedBox.shrink();
    }
    final l10n = AppLocalizations.of(context)!;
    return ListTile(
      leading: const Icon(Icons.route),
      title: Text(l10n.openRouterUpstreamProvider),
      subtitle: Text(
        config.openRouterProvider.isEmpty
            ? l10n.automaticRouting
            : config.openRouterProvider,
      ),
      trailing: const Icon(Icons.chevron_right),
      onTap: config.model.isEmpty
          ? null
          : () => _showProviderPicker(context, ref, config),
    );
  }

  void _showProviderPicker(
    BuildContext context,
    WidgetRef ref,
    LLMConfig config,
  ) {
    final l10n = AppLocalizations.of(context)!;
    final future = ref.read(llmServiceProvider).getOpenRouterProviders(config);
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetContext) => SafeArea(
        child: SizedBox(
          height: MediaQuery.sizeOf(sheetContext).height * 0.65,
          child: Column(
            children: [
              ListTile(
                title: Text(l10n.openRouterUpstreamProvider),
                subtitle: Text(l10n.openRouterProviderHint),
              ),
              const Divider(height: 1),
              Expanded(
                child: FutureBuilder<List<String>>(
                  future: future,
                  builder: (context, snapshot) {
                    if (snapshot.connectionState != ConnectionState.done) {
                      return const Center(child: CircularProgressIndicator());
                    }
                    if (snapshot.hasError) {
                      return Center(
                        child: Padding(
                          padding: const EdgeInsets.all(24),
                          child: Text('${l10n.error}: ${snapshot.error}'),
                        ),
                      );
                    }
                    final providers = snapshot.data ?? const [];
                    return ListView(
                      children: [
                        RadioListTile<String>(
                          value: '',
                          groupValue: config.openRouterProvider,
                          title: Text(l10n.automaticRouting),
                          onChanged: (value) {
                            ref
                                .read(llmConfigProvider.notifier)
                                .updateOpenRouterProvider(value ?? '');
                            Navigator.pop(sheetContext);
                          },
                        ),
                        ...providers.map(
                          (provider) => RadioListTile<String>(
                            value: provider,
                            groupValue: config.openRouterProvider,
                            title: Text(provider),
                            onChanged: (value) {
                              if (value == null) return;
                              ref
                                  .read(llmConfigProvider.notifier)
                                  .updateOpenRouterProvider(value);
                              Navigator.pop(sheetContext);
                            },
                          ),
                        ),
                      ],
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ConnectionTestTile extends ConsumerWidget {
  const _ConnectionTestTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final testState = ref.watch(connectionTestProvider);
    final config = ref.watch(llmConfigProvider);

    return ListTile(
      leading: Icon(
        _getStatusIcon(testState.status),
        color: _getStatusColor(testState.status),
      ),
      title: Text(AppLocalizations.of(context)!.testConnection),
      subtitle: Text(_getStatusText(context, testState)),
      trailing: testState.status == ConnectionStatus.testing
          ? const SizedBox(
              width: 20,
              height: 20,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : null,
      onTap: testState.status == ConnectionStatus.testing
          ? null
          : () =>
              ref.read(connectionTestProvider.notifier).testConnection(config),
    );
  }

  IconData _getStatusIcon(ConnectionStatus status) {
    switch (status) {
      case ConnectionStatus.idle:
        return Icons.help_outline;
      case ConnectionStatus.testing:
        return Icons.sync;
      case ConnectionStatus.success:
        return Icons.check_circle;
      case ConnectionStatus.error:
        return Icons.error;
    }
  }

  Color _getStatusColor(ConnectionStatus status) {
    switch (status) {
      case ConnectionStatus.idle:
        return AppTheme.textMuted;
      case ConnectionStatus.testing:
        return AppTheme.accentColor;
      case ConnectionStatus.success:
        return Colors.green;
      case ConnectionStatus.error:
        return Colors.red;
    }
  }

  String _getStatusText(BuildContext context, ConnectionTestState state) {
    final l10n = AppLocalizations.of(context)!;
    switch (state.status) {
      case ConnectionStatus.idle:
        return l10n.tapToTestConnection;
      case ConnectionStatus.testing:
        return l10n.testing;
      case ConnectionStatus.success:
        return state.message ?? l10n.connected;
      case ConnectionStatus.error:
        return state.message ?? l10n.connectionFailedSimple;
    }
  }
}

class _VeniceE2eeSection extends ConsumerWidget {
  const _VeniceE2eeSection();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    if (config.provider == LLMProvider.chutes) {
      return const ListTile(
        leading: Icon(Icons.shield_outlined),
        title: Text('Chutes enclave security'),
        subtitle: Text('Text only. ML-KEM-768 and ChaCha20-Poly1305.'),
        trailing: E2eeSecurityBadge(),
      );
    }
    if (config.provider != LLMProvider.venice) {
      return const SizedBox.shrink();
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
          child: Text(
            'Venice E2EE & Enclave Security',
            style: Theme.of(context).textTheme.labelLarge?.copyWith(
                  color: AppTheme.accentColor,
                  fontWeight: FontWeight.bold,
                ),
          ),
        ),
        // The Venice provider is E2EE-only and always strict. These are fixed
        // guarantees, not settings, so there are no toggles to weaken them.
        const ListTile(
          key: Key('venice-e2ee-policy-tile'),
          leading: Icon(Icons.enhanced_encryption),
          title: Text('End-to-end encrypted, strict (always on)'),
          subtitle: Text(
            'Only E2EE models are offered. Every request is encrypted '
            'client-side to an Intel TDX enclave whose certificate chain is '
            'verified on this device; prior assistant turns are folded into '
            'the encrypted context; replies are shown only after the '
            'enclave response signature verifies. Nothing falls back to '
            'plaintext. For non-private Venice models, use the '
            'OpenAI-compatible provider.',
          ),
        ),
        ListTile(
          leading: const Icon(Icons.shield_outlined),
          title: const Text('Inspect & Verify Enclave Security'),
          subtitle: const Text(
            'View TDX measurements, verify signatures & run NVIDIA NRAS GPU check',
          ),
          trailing: const Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              VeniceSecurityBadge(isE2eeModelHint: true),
              SizedBox(width: 4),
              Icon(Icons.chevron_right),
            ],
          ),
          onTap: () => VeniceSecurityInspectorSheet.show(context),
        ),
      ],
    );
  }
}

/// Context Length tile - shows the context window size (input tokens)
class _ContextLengthTile extends ConsumerWidget {
  const _ContextLengthTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    final contextValue = '${config.contextLength}';

    return ListTile(
      leading: const Icon(Icons.memory),
      title: Text(AppLocalizations.of(context)!.contextLength),
      subtitle: Text('$contextValue tokens'),
      onTap: () => _showContextLengthDialog(context, ref, config),
      onLongPress: () => _copyToClipboard(context, contextValue),
    );
  }

  void _copyToClipboard(BuildContext context, String text) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content:
            Text('${AppLocalizations.of(context)!.copiedToClipboard}: $text'),
        duration: const Duration(seconds: 2),
      ),
    );
  }

  void _showContextLengthDialog(
      BuildContext context, WidgetRef ref, LLMConfig config) {
    final controller =
        TextEditingController(text: config.contextLength.toString());

    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(AppLocalizations.of(context)!.contextLength),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: controller,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText: AppLocalizations.of(context)!.contextWindowSize,
                hintText: '1000000',
              ),
              autofocus: true,
            ),
            const SizedBox(height: 8),
            Text(
              AppLocalizations.of(context)!.contextLengthDescription,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: AppTheme.textMuted,
                  ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(AppLocalizations.of(context)!.cancel),
          ),
          TextButton(
            onPressed: () {
              final value = int.tryParse(controller.text);
              if (value != null && value > 0) {
                ref.read(llmConfigProvider.notifier).updateContextLength(value);
              }
              Navigator.pop(context);
            },
            child: Text(AppLocalizations.of(context)!.save),
          ),
        ],
      ),
    );
  }
}

/// Max Tokens tile - shows the maximum output tokens
class _MaxTokensTile extends ConsumerWidget {
  const _MaxTokensTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    final tokenValue = '${config.maxTokens}';

    return ListTile(
      leading: const Icon(Icons.format_list_numbered),
      title: Text(AppLocalizations.of(context)!.maxTokens),
      subtitle: Text('$tokenValue tokens'),
      onTap: () => _showMaxTokensDialog(context, ref, config),
      onLongPress: () => _copyToClipboard(context, tokenValue),
    );
  }

  void _copyToClipboard(BuildContext context, String text) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content:
            Text('${AppLocalizations.of(context)!.copiedToClipboard}: $text'),
        duration: const Duration(seconds: 2),
      ),
    );
  }

  void _showMaxTokensDialog(
      BuildContext context, WidgetRef ref, LLMConfig config) {
    final controller = TextEditingController(text: config.maxTokens.toString());

    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(AppLocalizations.of(context)!.maxTokens),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: controller,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText:
                    AppLocalizations.of(context)!.maximumTokensToGenerate,
                hintText: '512',
              ),
              autofocus: true,
            ),
            const SizedBox(height: 8),
            Text(
              AppLocalizations.of(context)!.maxTokensDescription,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: AppTheme.textMuted,
                  ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(AppLocalizations.of(context)!.cancel),
          ),
          TextButton(
            onPressed: () {
              final value = int.tryParse(controller.text);
              if (value != null && value > 0) {
                ref.read(llmConfigProvider.notifier).updateMaxTokens(value);
              }
              Navigator.pop(context);
            },
            child: Text(AppLocalizations.of(context)!.save),
          ),
        ],
      ),
    );
  }
}

class _TemperatureTile extends ConsumerWidget {
  const _TemperatureTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);

    return ListTile(
      leading: const Icon(Icons.thermostat),
      title: Text(AppLocalizations.of(context)!.temperature),
      subtitle: Slider(
        value: config.temperature,
        min: 0.0,
        max: 2.0,
        divisions: 40,
        label: config.temperature.toStringAsFixed(2),
        onChanged: (value) {
          ref.read(llmConfigProvider.notifier).updateTemperature(value);
        },
      ),
    );
  }
}

class _TopPTile extends ConsumerWidget {
  const _TopPTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);

    return ListTile(
      leading: const Icon(Icons.pie_chart),
      title: Text(AppLocalizations.of(context)!.topP),
      subtitle: Slider(
        value: config.topP,
        min: 0.0,
        max: 1.0,
        divisions: 20,
        label: config.topP.toStringAsFixed(2),
        onChanged: (value) {
          ref.read(llmConfigProvider.notifier).updateTopP(value);
        },
      ),
    );
  }
}

class _ReasoningEffortTile extends ConsumerWidget {
  const _ReasoningEffortTile();

  Map<String, String> _labels(AppLocalizations l10n) => {
        ReasoningEffort.auto: l10n.effortAuto,
        ReasoningEffort.min: l10n.effortMin,
        ReasoningEffort.low: l10n.effortLow,
        ReasoningEffort.medium: l10n.effortMedium,
        ReasoningEffort.high: l10n.effortHigh,
        ReasoningEffort.max: l10n.effortMax,
      };

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    final l10n = AppLocalizations.of(context)!;
    final labels = _labels(l10n);
    final effort = ReasoningEffort.values.contains(config.reasoningEffort)
        ? config.reasoningEffort
        : ReasoningEffort.auto;

    return ListTile(
      leading: const Icon(Icons.psychology),
      title: Text(l10n.reasoningEffort),
      trailing: DropdownButton<String>(
        value: effort,
        underline: const SizedBox.shrink(),
        items: ReasoningEffort.values
            .map((v) => DropdownMenuItem(
                  value: v,
                  child: Text(labels[v] ?? v),
                ))
            .toList(),
        onChanged: (value) {
          if (value != null) {
            ref.read(llmConfigProvider.notifier).updateReasoningEffort(value);
          }
        },
      ),
    );
  }
}

/// Connection Profiles: save/apply named connection snapshots (ST parity)
class _ConnectionProfilesTile extends ConsumerWidget {
  const _ConnectionProfilesTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final profiles = ref.watch(connectionProfilesProvider);
    final l10n = AppLocalizations.of(context)!;

    return ListTile(
      leading: const Icon(Icons.bookmarks_outlined),
      title: Text(l10n.connectionProfiles),
      subtitle: Text(profiles.isEmpty
          ? l10n.connectionProfilesHint
          : l10n.profilesSavedCount('${profiles.length}')),
      trailing: const Icon(Icons.chevron_right),
      onTap: () => _showProfilesSheet(context, ref),
    );
  }

  void _showProfilesSheet(BuildContext context, WidgetRef ref) {
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      builder: (sheetContext) => Consumer(
        builder: (context, ref, _) {
          final profiles = ref.watch(connectionProfilesProvider);
          final current = ref.watch(llmConfigProvider);
          return SafeArea(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Padding(
                  padding: const EdgeInsets.all(16),
                  child: Row(
                    children: [
                      const Icon(Icons.bookmarks_outlined, size: 20),
                      const SizedBox(width: 8),
                      Text(
                        AppLocalizations.of(context)!.connectionProfiles,
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.bold),
                      ),
                      const Spacer(),
                      TextButton.icon(
                        icon: const Icon(Icons.add, size: 18),
                        label: Text(AppLocalizations.of(context)!.saveCurrent),
                        onPressed: () => _showSaveDialog(context, ref, current),
                      ),
                    ],
                  ),
                ),
                if (profiles.isEmpty)
                  Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(AppLocalizations.of(context)!.noProfilesHint),
                  )
                else
                  Flexible(
                    child: ListView(
                      shrinkWrap: true,
                      children: profiles
                          .map((profile) => ListTile(
                                leading: const Icon(Icons.electrical_services),
                                title: Text(profile.name),
                                subtitle: Text(
                                  '${profile.config.provider.name} · ${profile.config.model}'
                                  '${profile.config.apiKey.trim().isEmpty ? ' · ${AppLocalizations.of(context)!.profileNoApiKey}' : ''}',
                                ),
                                trailing: IconButton(
                                  icon: const Icon(Icons.delete_outline),
                                  onPressed: () => ref
                                      .read(connectionProfilesProvider.notifier)
                                      .remove(profile.id),
                                ),
                                onTap: () async {
                                  final activeConfig =
                                      ref.read(llmConfigProvider);
                                  final leavingE2ee =
                                      activeConfig.provider.isE2ee &&
                                          !profile.config.provider.isE2ee;
                                  final weakeningVenice =
                                      activeConfig.provider ==
                                              LLMProvider.venice &&
                                          profile.config.provider ==
                                              LLMProvider.venice &&
                                          ((activeConfig.veniceE2eeEnabled &&
                                                  !profile.config
                                                      .veniceE2eeEnabled) ||
                                              (activeConfig.veniceRequireE2ee &&
                                                  !profile.config
                                                      .veniceRequireE2ee) ||
                                              (activeConfig.veniceStrictE2ee &&
                                                  !profile.config
                                                      .veniceStrictE2ee) ||
                                              (activeConfig
                                                      .veniceAutoVerifySignatures &&
                                                  !profile.config
                                                      .veniceAutoVerifySignatures) ||
                                              (activeConfig
                                                      .veniceFoldAssistantHistory &&
                                                  !profile.config
                                                      .veniceFoldAssistantHistory));

                                  if (leavingE2ee || weakeningVenice) {
                                    final confirmed = await showDialog<bool>(
                                      context: context,
                                      builder: (dialogContext) => AlertDialog(
                                        key: const Key(
                                          'venice-profile-switch-confirm-dialog',
                                        ),
                                        title: Row(
                                          children: [
                                            const Icon(
                                              Icons.warning_amber_rounded,
                                              color: Color(0xFFF59E0B),
                                            ),
                                            const SizedBox(width: 8),
                                            Expanded(
                                              child: Text(
                                                leavingE2ee
                                                    ? 'Switch Off ${activeConfig.provider.e2eeProviderLabel} E2EE?'
                                                    : 'Lower Venice E2EE Security?',
                                              ),
                                            ),
                                          ],
                                        ),
                                        content: Text(
                                          leavingE2ee
                                              ? 'Applying "${profile.name}" will switch off ${activeConfig.provider.e2eeProviderLabel} E2EE '
                                                  'and connect to ${_providerLabel(profile.config.provider)} '
                                                  '(plaintext API).\n\n'
                                                  'Are you sure you want to apply this connection profile?'
                                              : 'Applying "${profile.name}" will turn off one or more '
                                                  'Venice E2EE protections currently enabled.\n\n'
                                                  'Are you sure you want to apply this connection profile?',
                                        ),
                                        actions: [
                                          TextButton(
                                            key: const Key(
                                              'venice-profile-switch-cancel',
                                            ),
                                            onPressed: () =>
                                                Navigator.of(dialogContext)
                                                    .pop(false),
                                            child: Text(
                                              AppLocalizations.of(
                                                      dialogContext)!
                                                  .cancel,
                                            ),
                                          ),
                                          FilledButton(
                                            key: const Key(
                                              'venice-profile-switch-confirm',
                                            ),
                                            onPressed: () =>
                                                Navigator.of(dialogContext)
                                                    .pop(true),
                                            child: Text(
                                              leavingE2ee
                                                  ? 'Switch Off E2EE'
                                                  : 'Apply Anyway',
                                            ),
                                          ),
                                        ],
                                      ),
                                    );
                                    if (confirmed != true) return;
                                  }

                                  await ref
                                      .read(connectionProfilesProvider.notifier)
                                      .apply(profile.id);
                                  if (context.mounted) {
                                    Navigator.pop(context);
                                    ScaffoldMessenger.of(context).showSnackBar(
                                      SnackBar(
                                          content: Text(AppLocalizations.of(
                                                  context)!
                                              .appliedProfile(profile.name))),
                                    );
                                  }
                                },
                              ))
                          .toList(),
                    ),
                  ),
                const SizedBox(height: 8),
              ],
            ),
          );
        },
      ),
    );
  }

  void _showSaveDialog(BuildContext context, WidgetRef ref, LLMConfig current) {
    final controller = TextEditingController(
      text: '${_providerLabel(current.provider)} - ${current.model}',
    );
    final l10n = AppLocalizations.of(context)!;
    showDialog(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(l10n.saveConnectionProfile),
        content: TextField(
          controller: controller,
          decoration: InputDecoration(labelText: l10n.profileName),
          autofocus: true,
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(l10n.cancel),
          ),
          FilledButton(
            onPressed: () {
              final name = controller.text.trim();
              if (name.isNotEmpty) {
                ref.read(connectionProfilesProvider.notifier).saveCurrent(name);
              }
              Navigator.pop(dialogContext);
            },
            child: Text(l10n.save),
          ),
        ],
      ),
    );
  }

  String _providerLabel(LLMProvider provider) => provider.name;
}

class _PromptCacheTile extends ConsumerWidget {
  const _PromptCacheTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    // Prompt caching is a Claude (Anthropic API) feature
    if (config.provider != LLMProvider.claude) {
      return const SizedBox.shrink();
    }

    return SwitchListTile(
      secondary: const Icon(Icons.savings_outlined),
      title: Text(AppLocalizations.of(context)!.promptCaching),
      subtitle: Text(AppLocalizations.of(context)!.promptCachingDescription),
      value: config.promptCacheEnabled,
      onChanged: (value) {
        ref.read(llmConfigProvider.notifier).updatePromptCacheEnabled(value);
      },
    );
  }
}

class _MergeRolesTile extends ConsumerWidget {
  const _MergeRolesTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);

    return SwitchListTile(
      secondary: const Icon(Icons.merge_type),
      title: Text(AppLocalizations.of(context)!.mergeConsecutiveRoles),
      subtitle:
          Text(AppLocalizations.of(context)!.mergeConsecutiveRolesDescription),
      value: config.mergeConsecutiveRoles,
      onChanged: (value) {
        ref.read(llmConfigProvider.notifier).updateMergeConsecutiveRoles(value);
      },
    );
  }
}

class _StreamingTile extends ConsumerWidget {
  const _StreamingTile();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);

    return SwitchListTile(
      secondary: const Icon(Icons.stream),
      title: Text(AppLocalizations.of(context)!.streaming),
      subtitle: Text(AppLocalizations.of(context)!.showResponseAsItGenerates),
      value: config.streamEnabled,
      onChanged: (value) {
        ref.read(llmConfigProvider.notifier).updateStreamEnabled(value);
      },
    );
  }
}

/// Model selection sheet with search functionality
class _ModelSelectionSheet extends StatefulWidget {
  final List<String> models;
  final String selectedModel;
  final Map<String, VeniceModelCapabilities> veniceCapabilities;
  final void Function(String model) onModelSelected;
  final VoidCallback onRefresh;
  final VoidCallback onManualEntry;

  const _ModelSelectionSheet({
    required this.models,
    required this.selectedModel,
    this.veniceCapabilities = const <String, VeniceModelCapabilities>{},
    required this.onModelSelected,
    required this.onRefresh,
    required this.onManualEntry,
  });

  @override
  State<_ModelSelectionSheet> createState() => _ModelSelectionSheetState();
}

class _ModelSelectionSheetState extends State<_ModelSelectionSheet> {
  final TextEditingController _searchController = TextEditingController();
  List<String> _filteredModels = [];
  bool _e2eeOnly = false;

  @override
  void initState() {
    super.initState();
    _filteredModels = widget.models;
    _searchController.addListener(_applyFilters);
  }

  @override
  void dispose() {
    _searchController.removeListener(_applyFilters);
    _searchController.dispose();
    super.dispose();
  }

  void _applyFilters() {
    final query = _searchController.text.toLowerCase();
    setState(() {
      _filteredModels = widget.models.where((model) {
        if (_e2eeOnly) {
          final cap = widget.veniceCapabilities[model];
          final isE2ee = cap?.supportsE2EE == true ||
              model.toLowerCase().contains('e2ee');
          if (!isE2ee) return false;
        }
        if (query.isNotEmpty && !model.toLowerCase().contains(query)) {
          return false;
        }
        return true;
      }).toList();
    });
  }

  Widget _buildCapabilityBadge(String label, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.16),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 10,
          fontWeight: FontWeight.w600,
          color: color,
        ),
      ),
    );
  }

  Widget? _buildVeniceBadges(String model) {
    final cap = widget.veniceCapabilities[model];
    if (cap == null) return null;
    final badges = <Widget>[];
    if (cap.supportsE2EE) {
      badges.add(_buildCapabilityBadge('E2EE', const Color(0xFF22C55E)));
    }
    if (cap.supportsTeeAttestation) {
      badges.add(_buildCapabilityBadge('TEE', const Color(0xFFF59E0B)));
    }
    final privacy = cap.privacy?.toLowerCase();
    if (privacy == 'private') {
      badges.add(_buildCapabilityBadge('Private', AppTheme.accentColor));
    } else if (privacy == 'anonymized' || privacy == 'anon') {
      badges.add(_buildCapabilityBadge('Anon', AppTheme.textSecondary));
    }
    if (badges.isEmpty) return null;
    return Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Wrap(spacing: 6, runSpacing: 4, children: badges),
    );
  }

  @override
  Widget build(BuildContext context) {
    final hasVeniceCaps = widget.veniceCapabilities.isNotEmpty;
    return DraggableScrollableSheet(
      initialChildSize: 0.7,
      minChildSize: 0.4,
      maxChildSize: 0.95,
      expand: false,
      builder: (_, scrollController) => SafeArea(
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 8, 8),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      AppLocalizations.of(context)!
                          .selectModelCount(widget.models.length),
                      style: const TextStyle(
                          fontSize: 18, fontWeight: FontWeight.bold),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.refresh),
                    tooltip: AppLocalizations.of(context)!.refreshModels,
                    onPressed: widget.onRefresh,
                  ),
                  IconButton(
                    icon: const Icon(Icons.edit),
                    tooltip: AppLocalizations.of(context)!.enterManually,
                    onPressed: widget.onManualEntry,
                  ),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: TextField(
                controller: _searchController,
                decoration: InputDecoration(
                  hintText: AppLocalizations.of(context)!.searchModels,
                  prefixIcon: const Icon(Icons.search),
                  suffixIcon: _searchController.text.isNotEmpty
                      ? IconButton(
                          icon: const Icon(Icons.clear),
                          onPressed: () {
                            _searchController.clear();
                          },
                        )
                      : null,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                  contentPadding:
                      const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                ),
              ),
            ),
            if (hasVeniceCaps)
              Padding(
                padding:
                    const EdgeInsets.symmetric(horizontal: 16, vertical: 2),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: FilterChip(
                    avatar: const Icon(Icons.verified_user, size: 16),
                    label: const Text('E2EE Only'),
                    selected: _e2eeOnly,
                    onSelected: (selected) {
                      _e2eeOnly = selected;
                      _applyFilters();
                    },
                  ),
                ),
              ),
            if (_searchController.text.isNotEmpty || _e2eeOnly)
              Padding(
                padding:
                    const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: Text(
                    '${_filteredModels.length} of ${widget.models.length} models',
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: AppTheme.textMuted,
                        ),
                  ),
                ),
              ),
            const Divider(height: 1),
            Expanded(
              child: _filteredModels.isEmpty
                  ? Center(
                      child: Column(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          const Icon(Icons.search_off,
                              size: 48, color: AppTheme.textMuted),
                          const SizedBox(height: 16),
                          Text(
                            AppLocalizations.of(context)!.noModelsFound,
                            style: Theme.of(context)
                                .textTheme
                                .titleMedium
                                ?.copyWith(
                                  color: AppTheme.textMuted,
                                ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            AppLocalizations.of(context)!
                                .tryDifferentSearchTerm,
                            style:
                                Theme.of(context).textTheme.bodySmall?.copyWith(
                                      color: AppTheme.textMuted,
                                    ),
                          ),
                        ],
                      ),
                    )
                  : ListView.builder(
                      controller: scrollController,
                      itemCount: _filteredModels.length,
                      itemBuilder: (_, index) {
                        final model = _filteredModels[index];
                        final isSelected = model == widget.selectedModel;
                        return ListTile(
                          title: Text(
                            model,
                            style: TextStyle(
                              fontWeight: isSelected
                                  ? FontWeight.bold
                                  : FontWeight.normal,
                              color: isSelected ? AppTheme.accentColor : null,
                            ),
                          ),
                          subtitle: hasVeniceCaps
                              ? _buildVeniceBadges(model)
                              : null,
                          trailing: isSelected
                              ? const Icon(Icons.check,
                                  color: AppTheme.accentColor)
                              : null,
                          onTap: () => widget.onModelSelected(model),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
    );
  }
}
