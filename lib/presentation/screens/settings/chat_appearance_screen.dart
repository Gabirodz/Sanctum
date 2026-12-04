import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/data/models/chat_appearance_settings.dart';
import 'package:native_tavern/data/models/chat_background.dart';
import 'package:native_tavern/presentation/providers/background_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/presentation/widgets/chat/chat_background_widget.dart';
import 'package:native_tavern/presentation/widgets/chat/message_content_widget.dart';

/// Screen for customizing chat typography, bubble solidity & colors, and
/// roleplay text highlights (*actions*, "dialogue", **bold**).
class ChatAppearanceScreen extends ConsumerWidget {
  const ChatAppearanceScreen({super.key});

  static const _quickFontSizes = <(String, double)>[
    ('Small', 14.0),
    ('Default', 16.0),
    ('Large', 19.0),
    ('XL', 22.0),
  ];

  static const _bubbleSwatches = <String>[
    '#202040',
    '#1E293B',
    '#1F2937',
    '#18181B',
    '#0F172A',
    '#2D2D44',
    '#3B82F6',
    '#6366F1',
    '#8B5CF6',
    '#1ABC9C',
    '#0D9488',
    '#EC4899',
    '#B91C1C',
    '#D97706',
    '#FFFFFF',
    '#F1F5F9',
  ];

  static const _textSwatches = <String>[
    '#FFFFFF',
    '#F8FAFC',
    '#E4E4E7',
    '#CBD5E1',
    '#A1A1AA',
    '#FDE68A',
    '#FBBF24',
    '#FB923C',
    '#F472B6',
    '#C4B5FD',
    '#93C5FD',
    '#67E8F9',
    '#86EFAC',
    '#1E293B',
    '#171717',
    '#000000',
  ];

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final appearance =
        ref.watch(appSettingsProvider.select((s) => s.chatAppearance));
    final notifier = ref.read(appSettingsProvider.notifier);
    final theme = Theme.of(context);

    void update(ChatAppearanceSettings next) {
      notifier.updateChatAppearance(next);
    }

    return Scaffold(
      appBar: AppBar(
        title: const Text('Chat Appearance'),
        actions: [
          IconButton(
            icon: const Icon(Icons.restore),
            tooltip: 'Reset All to Defaults',
            onPressed: () => _confirmResetAll(context, notifier),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          _buildSectionHeader(context, 'Live Preview'),
          const SizedBox(height: 8),
          _buildLivePreview(context, ref, appearance),
          const SizedBox(height: 24),

          _buildSectionHeader(context, 'Typography'),
          const SizedBox(height: 8),
          _buildTypographyCard(context, appearance, update),
          const SizedBox(height: 24),

          _buildSectionHeader(context, 'Bubbles & Panels'),
          const SizedBox(height: 8),
          _buildBubbleSolidityCard(context, appearance, update),
          const SizedBox(height: 24),

          _buildSectionHeader(context, 'Bubble & Text Colors'),
          const SizedBox(height: 8),
          Card(
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: Column(
                children: [
                  _AppearanceColorTile(
                    label: 'User Bubble',
                    hexValue: appearance.userBubbleColor,
                    fallbackColor: theme.colorScheme.secondary,
                    swatches: _bubbleSwatches,
                    onChanged: (hex) =>
                        update(appearance.copyWith(userBubbleColor: hex)),
                    onClear: () =>
                        update(appearance.copyWith(clearUserBubbleColor: true)),
                  ),
                  const Divider(height: 1),
                  _AppearanceColorTile(
                    label: 'Assistant Bubble',
                    hexValue: appearance.assistantBubbleColor,
                    fallbackColor: theme.cardColor,
                    swatches: _bubbleSwatches,
                    onChanged: (hex) =>
                        update(appearance.copyWith(assistantBubbleColor: hex)),
                    onClear: () => update(
                      appearance.copyWith(clearAssistantBubbleColor: true),
                    ),
                  ),
                  const Divider(height: 1),
                  _AppearanceColorTile(
                    label: 'User Text',
                    hexValue: appearance.userTextColor,
                    fallbackColor: Colors.white,
                    swatches: _textSwatches,
                    onChanged: (hex) =>
                        update(appearance.copyWith(userTextColor: hex)),
                    onClear: () =>
                        update(appearance.copyWith(clearUserTextColor: true)),
                  ),
                  const Divider(height: 1),
                  _AppearanceColorTile(
                    label: 'Assistant Text',
                    hexValue: appearance.assistantTextColor,
                    fallbackColor: theme.colorScheme.onSurface,
                    swatches: _textSwatches,
                    onChanged: (hex) =>
                        update(appearance.copyWith(assistantTextColor: hex)),
                    onClear: () => update(
                      appearance.copyWith(clearAssistantTextColor: true),
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 24),

          _buildSectionHeader(context, 'Roleplay Text Highlights'),
          const SizedBox(height: 8),
          Card(
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: Column(
                children: [
                  _AppearanceColorTile(
                    label: 'Character Actions (*action*)',
                    hexValue: appearance.actionTextColor,
                    fallbackColor: appearance.assistantTextColorValue ??
                        theme.colorScheme.onSurface,
                    swatches: _textSwatches,
                    onChanged: (hex) =>
                        update(appearance.copyWith(actionTextColor: hex)),
                    onClear: () =>
                        update(appearance.copyWith(clearActionTextColor: true)),
                  ),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Italicize *Actions*'),
                    subtitle: const Text(
                      'Render *character actions* and _italics_ in slanted text',
                    ),
                    value: appearance.italicizeActions,
                    onChanged: (value) =>
                        update(appearance.copyWith(italicizeActions: value)),
                  ),
                  const Divider(height: 1),
                  _AppearanceColorTile(
                    label: 'Quoted Dialogue ("dialogue")',
                    hexValue: appearance.dialogueTextColor,
                    fallbackColor: appearance.assistantTextColorValue ??
                        theme.colorScheme.onSurface,
                    swatches: _textSwatches,
                    onChanged: (hex) =>
                        update(appearance.copyWith(dialogueTextColor: hex)),
                    onClear: () => update(
                      appearance.copyWith(clearDialogueTextColor: true),
                    ),
                  ),
                  const Divider(height: 1),
                  _AppearanceColorTile(
                    label: 'Bold Text (**bold**)',
                    hexValue: appearance.boldTextColor,
                    fallbackColor: appearance.assistantTextColorValue ??
                        theme.colorScheme.onSurface,
                    swatches: _textSwatches,
                    onChanged: (hex) =>
                        update(appearance.copyWith(boldTextColor: hex)),
                    onClear: () =>
                        update(appearance.copyWith(clearBoldTextColor: true)),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 24),

          _buildSectionHeader(context, 'Privacy & Media'),
          const SizedBox(height: 8),
          Card(
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: SwitchListTile(
                key: const Key('chat-appearance-block-remote-images-switch'),
                contentPadding: EdgeInsets.zero,
                title: const Text('Block Remote Images in Chat'),
                subtitle: const Text(
                  'Prevent chat messages and cards from automatically loading external images (protects your IP address and blocks tracking pixels)',
                ),
                value: appearance.blockRemoteImages,
                onChanged: (value) =>
                    update(appearance.copyWith(blockRemoteImages: value)),
              ),
            ),
          ),
          const SizedBox(height: 24),

          OutlinedButton.icon(
            key: const Key('chat-appearance-reset-all'),
            icon: const Icon(Icons.restore),
            label: const Text('Reset All to Defaults'),
            onPressed: () => _confirmResetAll(context, notifier),
          ),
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

  Widget _buildLivePreview(
    BuildContext context,
    WidgetRef ref,
    ChatAppearanceSettings appearance,
  ) {
    final theme = Theme.of(context);
    final globalBg = ref.watch(globalBackgroundProvider);
    final effectiveOpacity = appearance.effectiveBubbleOpacity;
    final assistantBubbleColor =
        (appearance.assistantBubbleColorValue ?? theme.cardColor)
            .withValues(alpha: effectiveOpacity);
    final userBubbleColor =
        (appearance.userBubbleColorValue ?? theme.colorScheme.secondary)
            .withValues(alpha: effectiveOpacity);
    final assistantTextColor =
        appearance.assistantTextColorValue ?? theme.colorScheme.onSurface;
    final userTextColor = appearance.userTextColorValue ?? Colors.white;

    final previewBubbles = Padding(
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Align(
            alignment: Alignment.centerLeft,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 460),
              child: Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                decoration: BoxDecoration(
                  color: assistantBubbleColor,
                  borderRadius: BorderRadius.circular(16),
                ),
                child: MessageContentWidget(
                  content:
                      '*She leans over the lantern-lit map with a knowing smile.* '
                      '"Welcome back, traveler!" **The hearth crackles warmly.**',
                  textColor: assistantTextColor,
                  fontSize: appearance.fontSize,
                  actionTextColor: appearance.actionTextColorValue,
                  italicizeActions: appearance.italicizeActions,
                  dialogueTextColor: appearance.dialogueTextColorValue,
                  boldTextColor: appearance.boldTextColorValue,
                  selectable: false,
                ),
              ),
            ),
          ),
          const SizedBox(height: 10),
          Align(
            alignment: Alignment.centerRight,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                decoration: BoxDecoration(
                  color: userBubbleColor,
                  borderRadius: BorderRadius.circular(16),
                ),
                child: MessageContentWidget(
                  content:
                      '*Drops a dusty satchel onto the table.* "Good to be back."',
                  textColor: userTextColor,
                  fontSize: appearance.fontSize,
                  actionTextColor: appearance.actionTextColorValue,
                  italicizeActions: appearance.italicizeActions,
                  dialogueTextColor: appearance.dialogueTextColorValue,
                  boldTextColor: appearance.boldTextColorValue,
                  selectable: false,
                ),
              ),
            ),
          ),
        ],
      ),
    );

    return Card(
      clipBehavior: Clip.antiAlias,
      child: globalBg.type != BackgroundType.none
          ? ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 190),
              child: IntrinsicHeight(
                child: ChatBackgroundWidget(child: previewBubbles),
              ),
            )
          : Container(
              color: theme.scaffoldBackgroundColor,
              child: previewBubbles,
            ),
    );
  }

  Widget _buildTypographyCard(
    BuildContext context,
    ChatAppearanceSettings appearance,
    void Function(ChatAppearanceSettings) onChanged,
  ) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.format_size, size: 20),
                const SizedBox(width: 12),
                const Text('Message Font Size'),
                const Spacer(),
                Text(
                  '${appearance.fontSize.round()} pt',
                  style: Theme.of(context).textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.bold,
                      ),
                ),
              ],
            ),
            Slider(
              key: const Key('chat-appearance-font-size-slider'),
              value: appearance.fontSize,
              min: ChatAppearanceSettings.minFontSize,
              max: ChatAppearanceSettings.maxFontSize,
              divisions: (ChatAppearanceSettings.maxFontSize -
                      ChatAppearanceSettings.minFontSize)
                  .round(),
              label: '${appearance.fontSize.round()} pt',
              onChanged: (value) =>
                  onChanged(appearance.copyWith(fontSize: value.roundToDouble())),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: _quickFontSizes.map((entry) {
                final (label, size) = entry;
                final selected = (appearance.fontSize - size).abs() < 0.5;
                return ChoiceChip(
                  label: Text('$label (${size.round()})'),
                  selected: selected,
                  onSelected: (_) =>
                      onChanged(appearance.copyWith(fontSize: size)),
                );
              }).toList(),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildBubbleSolidityCard(
    BuildContext context,
    ChatAppearanceSettings appearance,
    void Function(ChatAppearanceSettings) onChanged,
  ) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          children: [
            SwitchListTile(
              key: const Key('chat-appearance-remove-transparency-switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Solid Bubbles (Remove Transparency)'),
              subtitle: const Text(
                'Keep chat bubbles 100% opaque over background images',
              ),
              value: appearance.removeBubbleTransparency,
              onChanged: (value) => onChanged(
                appearance.copyWith(removeBubbleTransparency: value),
              ),
            ),
            if (!appearance.removeBubbleTransparency) ...[
              const SizedBox(height: 8),
              Row(
                children: [
                  const Icon(Icons.opacity, size: 20),
                  const SizedBox(width: 12),
                  const Text('Bubble Opacity'),
                  const Spacer(),
                  Text('${(appearance.bubbleOpacity * 100).round()}%'),
                ],
              ),
              Slider(
                key: const Key('chat-appearance-bubble-opacity-slider'),
                value: appearance.bubbleOpacity,
                min: ChatAppearanceSettings.minBubbleOpacity,
                max: ChatAppearanceSettings.maxBubbleOpacity,
                divisions: 16,
                label: '${(appearance.bubbleOpacity * 100).round()}%',
                onChanged: (value) =>
                    onChanged(appearance.copyWith(bubbleOpacity: value)),
              ),
            ],
            const Divider(height: 16),
            SwitchListTile(
              key: const Key('chat-appearance-vn-opaque-switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Solid Visual Novel Panel'),
              subtitle: const Text(
                'Use an opaque dialogue panel instead of frosted transparency',
              ),
              value: appearance.useOpaqueVnPanel,
              onChanged: (value) =>
                  onChanged(appearance.copyWith(useOpaqueVnPanel: value)),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _confirmResetAll(
    BuildContext context,
    AppSettingsNotifier notifier,
  ) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Reset Chat Appearance?'),
        content: const Text(
          'This will restore font size, bubble opacity, and all custom text and highlight colors back to defaults.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('Reset'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      notifier.resetChatAppearance();
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Chat appearance reset to defaults'),
            duration: Duration(seconds: 2),
          ),
        );
      }
    }
  }
}

class _AppearanceColorTile extends StatelessWidget {
  final String label;
  final String? hexValue;
  final Color fallbackColor;
  final List<String> swatches;
  final void Function(String hex) onChanged;
  final VoidCallback onClear;

  const _AppearanceColorTile({
    required this.label,
    required this.hexValue,
    required this.fallbackColor,
    required this.swatches,
    required this.onChanged,
    required this.onClear,
  });

  @override
  Widget build(BuildContext context) {
    final parsed = ChatAppearanceSettings.hexToColor(hexValue);
    final effectiveColor = parsed ?? fallbackColor;
    final isCustom = parsed != null;

    return ListTile(
      contentPadding: EdgeInsets.zero,
      title: Text(label),
      subtitle: Text(
        isCustom ? hexValue! : 'Theme default',
        style: Theme.of(context).textTheme.bodySmall?.copyWith(
              color: isCustom ? AppTheme.accentColor : AppTheme.textMuted,
            ),
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (isCustom)
            IconButton(
              icon: const Icon(Icons.close, size: 18),
              tooltip: 'Use Theme Default',
              onPressed: onClear,
            ),
          Container(
            width: 34,
            height: 34,
            decoration: BoxDecoration(
              color: effectiveColor,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: Theme.of(context).dividerColor,
                width: 1.5,
              ),
            ),
          ),
        ],
      ),
      onTap: () => _openColorPicker(context, effectiveColor),
    );
  }

  Future<void> _openColorPicker(
    BuildContext context,
    Color initialColor,
  ) async {
    final result = await showDialog<_ColorPickerResult>(
      context: context,
      builder: (_) => _HexColorPickerDialog(
        title: label,
        initialHex: hexValue ?? ChatAppearanceSettings.colorToHex(initialColor),
        swatches: swatches,
      ),
    );
    if (result == null) return;
    if (result.clear) {
      onClear();
    } else if (result.hex != null) {
      onChanged(result.hex!);
    }
  }
}

class _ColorPickerResult {
  final String? hex;
  final bool clear;

  const _ColorPickerResult.select(this.hex) : clear = false;
  const _ColorPickerResult.clear()
      : hex = null,
        clear = true;
}

class _HexColorPickerDialog extends StatefulWidget {
  final String title;
  final String initialHex;
  final List<String> swatches;

  const _HexColorPickerDialog({
    required this.title,
    required this.initialHex,
    required this.swatches,
  });

  @override
  State<_HexColorPickerDialog> createState() => _HexColorPickerDialogState();
}

class _HexColorPickerDialogState extends State<_HexColorPickerDialog> {
  late final TextEditingController _controller;
  Color? _parsedColor;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialHex);
    _parsedColor = ChatAppearanceSettings.hexToColor(widget.initialHex);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _onHexChanged(String value) {
    setState(() {
      _parsedColor = ChatAppearanceSettings.hexToColor(value);
    });
  }

  @override
  Widget build(BuildContext context) {
    final previewColor = _parsedColor ?? Theme.of(context).cardColor;
    final normalized = ChatAppearanceSettings.normalizeHex(_controller.text);

    return AlertDialog(
      title: Text(widget.title),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              height: 44,
              decoration: BoxDecoration(
                color: previewColor,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: Theme.of(context).dividerColor),
              ),
              alignment: Alignment.center,
              child: Text(
                normalized ?? 'Invalid hex',
                style: TextStyle(
                  color: ThemeData.estimateBrightnessForColor(previewColor) ==
                          Brightness.dark
                      ? Colors.white
                      : Colors.black,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
            const SizedBox(height: 14),
            TextField(
              controller: _controller,
              onChanged: _onHexChanged,
              decoration: InputDecoration(
                labelText: 'Hex Color',
                hintText: '#RRGGBB',
                errorText: _controller.text.trim().isNotEmpty &&
                        _parsedColor == null
                    ? 'Enter a valid hex code like #FBBF24'
                    : null,
                border: const OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 14),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: widget.swatches.map((hex) {
                final color = ChatAppearanceSettings.hexToColor(hex)!;
                final isSelected = normalized == hex.toUpperCase();
                return GestureDetector(
                  onTap: () {
                    _controller.text = hex;
                    _onHexChanged(hex);
                  },
                  child: Container(
                    width: 34,
                    height: 34,
                    decoration: BoxDecoration(
                      color: color,
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(
                        color: isSelected
                            ? AppTheme.accentColor
                            : Colors.grey.withValues(alpha: 0.6),
                        width: isSelected ? 2.5 : 1,
                      ),
                    ),
                    child: isSelected
                        ? Icon(
                            Icons.check,
                            size: 18,
                            color: ThemeData.estimateBrightnessForColor(color) ==
                                    Brightness.dark
                                ? Colors.white
                                : Colors.black,
                          )
                        : null,
                  ),
                );
              }).toList(),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () =>
              Navigator.pop(context, const _ColorPickerResult.clear()),
          child: const Text('Use Theme Default'),
        ),
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: normalized == null
              ? null
              : () => Navigator.pop(
                    context,
                    _ColorPickerResult.select(normalized),
                  ),
          child: const Text('Apply'),
        ),
      ],
    );
  }
}
