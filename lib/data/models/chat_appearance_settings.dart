import 'dart:convert';
import 'package:flutter/material.dart';

/// Visual appearance settings for chat messages, bubbles, and roleplay syntax
/// highlights.
class ChatAppearanceSettings {
  static const double minFontSize = 12.0;
  static const double maxFontSize = 28.0;
  static const double defaultFontSize = 16.0;

  static const double minBubbleOpacity = 0.2;
  static const double maxBubbleOpacity = 1.0;

  /// Base message text size in logical pixels (12.0..28.0).
  final double fontSize;

  /// When true, message bubbles are always rendered fully opaque (1.0) even
  /// over background images.
  final bool removeBubbleTransparency;

  /// Bubble opacity when [removeBubbleTransparency] is false (0.2..1.0).
  final double bubbleOpacity;

  /// Optional hex color override for user message bubbles (null = theme default).
  final String? userBubbleColor;

  /// Optional hex color override for assistant message bubbles (null = theme default).
  final String? assistantBubbleColor;

  /// Optional hex color override for user message text (null = theme default).
  final String? userTextColor;

  /// Optional hex color override for assistant message text (null = theme default).
  final String? assistantTextColor;

  /// Optional hex color override for `*character actions*` / `_italics_`.
  final String? actionTextColor;

  /// Whether `*character actions*` / `_italics_` render in italics.
  final bool italicizeActions;

  /// Optional hex color override for `"quoted dialogue"` / `“quoted dialogue”`.
  final String? dialogueTextColor;

  /// Optional hex color override for `**bold**` emphasis text.
  final String? boldTextColor;

  /// Whether the Visual Novel message panel uses a solid opaque background.
  final bool useOpaqueVnPanel;

  /// Whether to block automatic loading of remote images in chat messages
  /// (Markdown and HTML WebViews) to prevent tracking pixels and IP leaks.
  final bool blockRemoteImages;

  const ChatAppearanceSettings({
    this.fontSize = defaultFontSize,
    this.removeBubbleTransparency = true,
    this.bubbleOpacity = 1.0,
    this.userBubbleColor,
    this.assistantBubbleColor,
    this.userTextColor,
    this.assistantTextColor,
    this.actionTextColor,
    this.italicizeActions = true,
    this.dialogueTextColor,
    this.boldTextColor,
    this.useOpaqueVnPanel = true,
    this.blockRemoteImages = true,
  });

  /// Clamp font size to supported range.
  static double clampFontSize(double? value) {
    if (value == null || !value.isFinite) return defaultFontSize;
    return value.clamp(minFontSize, maxFontSize).toDouble();
  }

  /// Clamp bubble opacity to supported range.
  static double clampBubbleOpacity(double? value) {
    if (value == null || !value.isFinite) return maxBubbleOpacity;
    return value.clamp(minBubbleOpacity, maxBubbleOpacity).toDouble();
  }

  /// Safely parse a `#RGB`, `#RRGGBB`, or `#AARRGGBB` hex string to a [Color].
  /// Returns `null` if the string is null, empty, or invalid.
  static Color? hexToColor(String? hex) {
    if (hex == null) return null;
    var cleaned = hex.trim();
    if (cleaned.isEmpty) return null;
    if (cleaned.startsWith('#')) {
      cleaned = cleaned.substring(1);
    } else if (cleaned.startsWith('0x') || cleaned.startsWith('0X')) {
      cleaned = cleaned.substring(2);
    }
    if (cleaned.length == 3) {
      cleaned = cleaned.split('').map((c) => '$c$c').join();
    }
    if (cleaned.length == 6) {
      cleaned = 'FF$cleaned';
    }
    if (cleaned.length != 8) return null;
    final value = int.tryParse(cleaned, radix: 16);
    if (value == null) return null;
    return Color(value);
  }

  /// Format a [Color] as an uppercase `#RRGGBB` (or `#AARRGGBB`) hex string.
  static String colorToHex(Color color, {bool includeAlpha = false}) {
    final argb =
        color.toARGB32().toRadixString(16).padLeft(8, '0').toUpperCase();
    return includeAlpha ? '#$argb' : '#${argb.substring(2)}';
  }

  /// Normalize an optional hex string, returning `null` if empty or invalid.
  static String? normalizeHex(String? hex) {
    final color = hexToColor(hex);
    if (color == null) return null;
    final includeAlpha = ((color.toARGB32() >> 24) & 0xFF) != 0xFF;
    return colorToHex(color, includeAlpha: includeAlpha);
  }

  /// Effective opacity applied to message bubbles.
  double get effectiveBubbleOpacity =>
      removeBubbleTransparency ? 1.0 : clampBubbleOpacity(bubbleOpacity);

  Color? get userBubbleColorValue => hexToColor(userBubbleColor);
  Color? get assistantBubbleColorValue => hexToColor(assistantBubbleColor);
  Color? get userTextColorValue => hexToColor(userTextColor);
  Color? get assistantTextColorValue => hexToColor(assistantTextColor);
  Color? get actionTextColorValue => hexToColor(actionTextColor);
  Color? get dialogueTextColorValue => hexToColor(dialogueTextColor);
  Color? get boldTextColorValue => hexToColor(boldTextColor);

  ChatAppearanceSettings copyWith({
    double? fontSize,
    bool? removeBubbleTransparency,
    double? bubbleOpacity,
    String? userBubbleColor,
    bool clearUserBubbleColor = false,
    String? assistantBubbleColor,
    bool clearAssistantBubbleColor = false,
    String? userTextColor,
    bool clearUserTextColor = false,
    String? assistantTextColor,
    bool clearAssistantTextColor = false,
    String? actionTextColor,
    bool clearActionTextColor = false,
    bool? italicizeActions,
    String? dialogueTextColor,
    bool clearDialogueTextColor = false,
    String? boldTextColor,
    bool clearBoldTextColor = false,
    bool? useOpaqueVnPanel,
    bool? blockRemoteImages,
  }) {
    return ChatAppearanceSettings(
      fontSize: fontSize != null ? clampFontSize(fontSize) : this.fontSize,
      removeBubbleTransparency:
          removeBubbleTransparency ?? this.removeBubbleTransparency,
      bubbleOpacity: bubbleOpacity != null
          ? clampBubbleOpacity(bubbleOpacity)
          : this.bubbleOpacity,
      userBubbleColor: clearUserBubbleColor
          ? null
          : (userBubbleColor != null
              ? normalizeHex(userBubbleColor)
              : this.userBubbleColor),
      assistantBubbleColor: clearAssistantBubbleColor
          ? null
          : (assistantBubbleColor != null
              ? normalizeHex(assistantBubbleColor)
              : this.assistantBubbleColor),
      userTextColor: clearUserTextColor
          ? null
          : (userTextColor != null
              ? normalizeHex(userTextColor)
              : this.userTextColor),
      assistantTextColor: clearAssistantTextColor
          ? null
          : (assistantTextColor != null
              ? normalizeHex(assistantTextColor)
              : this.assistantTextColor),
      actionTextColor: clearActionTextColor
          ? null
          : (actionTextColor != null
              ? normalizeHex(actionTextColor)
              : this.actionTextColor),
      italicizeActions: italicizeActions ?? this.italicizeActions,
      dialogueTextColor: clearDialogueTextColor
          ? null
          : (dialogueTextColor != null
              ? normalizeHex(dialogueTextColor)
              : this.dialogueTextColor),
      boldTextColor: clearBoldTextColor
          ? null
          : (boldTextColor != null
              ? normalizeHex(boldTextColor)
              : this.boldTextColor),
      useOpaqueVnPanel: useOpaqueVnPanel ?? this.useOpaqueVnPanel,
      blockRemoteImages: blockRemoteImages ?? this.blockRemoteImages,
    );
  }

  Map<String, dynamic> toJson() => {
        'fontSize': fontSize,
        'removeBubbleTransparency': removeBubbleTransparency,
        'bubbleOpacity': bubbleOpacity,
        'userBubbleColor': userBubbleColor,
        'assistantBubbleColor': assistantBubbleColor,
        'userTextColor': userTextColor,
        'assistantTextColor': assistantTextColor,
        'actionTextColor': actionTextColor,
        'italicizeActions': italicizeActions,
        'dialogueTextColor': dialogueTextColor,
        'boldTextColor': boldTextColor,
        'useOpaqueVnPanel': useOpaqueVnPanel,
        'blockRemoteImages': blockRemoteImages,
      };

  factory ChatAppearanceSettings.fromJson(Map<String, dynamic> json) {
    return ChatAppearanceSettings(
      fontSize: clampFontSize((json['fontSize'] as num?)?.toDouble()),
      removeBubbleTransparency:
          json['removeBubbleTransparency'] as bool? ?? true,
      bubbleOpacity:
          clampBubbleOpacity((json['bubbleOpacity'] as num?)?.toDouble()),
      userBubbleColor: normalizeHex(json['userBubbleColor'] as String?),
      assistantBubbleColor:
          normalizeHex(json['assistantBubbleColor'] as String?),
      userTextColor: normalizeHex(json['userTextColor'] as String?),
      assistantTextColor: normalizeHex(json['assistantTextColor'] as String?),
      actionTextColor: normalizeHex(json['actionTextColor'] as String?),
      italicizeActions: json['italicizeActions'] as bool? ?? true,
      dialogueTextColor: normalizeHex(json['dialogueTextColor'] as String?),
      boldTextColor: normalizeHex(json['boldTextColor'] as String?),
      useOpaqueVnPanel: json['useOpaqueVnPanel'] as bool? ?? true,
      blockRemoteImages: json['blockRemoteImages'] as bool? ?? true,
    );
  }

  String toJsonString() => jsonEncode(toJson());

  factory ChatAppearanceSettings.fromJsonString(String jsonString) {
    return ChatAppearanceSettings.fromJson(
      jsonDecode(jsonString) as Map<String, dynamic>,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is ChatAppearanceSettings &&
        other.fontSize == fontSize &&
        other.removeBubbleTransparency == removeBubbleTransparency &&
        other.bubbleOpacity == bubbleOpacity &&
        other.userBubbleColor == userBubbleColor &&
        other.assistantBubbleColor == assistantBubbleColor &&
        other.userTextColor == userTextColor &&
        other.assistantTextColor == assistantTextColor &&
        other.actionTextColor == actionTextColor &&
        other.italicizeActions == italicizeActions &&
        other.dialogueTextColor == dialogueTextColor &&
        other.boldTextColor == boldTextColor &&
        other.useOpaqueVnPanel == useOpaqueVnPanel &&
        other.blockRemoteImages == blockRemoteImages;
  }

  @override
  int get hashCode => Object.hash(
        fontSize,
        removeBubbleTransparency,
        bubbleOpacity,
        userBubbleColor,
        assistantBubbleColor,
        userTextColor,
        assistantTextColor,
        actionTextColor,
        italicizeActions,
        dialogueTextColor,
        boldTextColor,
        useOpaqueVnPanel,
        blockRemoteImages,
      );
}
