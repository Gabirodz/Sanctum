import 'dart:convert';

/// Types of chat backgrounds
enum BackgroundType {
  none,
  color,
  gradient,
  image,
}

/// How an image background is scaled and framed inside the chat viewport
enum BackgroundImageFit {
  cover,
  contain,
  zoom,
  fill,
}

/// Chat background configuration
class ChatBackground {
  static const double minImageZoom = 1.0;
  static const double maxImageZoom = 2.5;
  static const double minImageAlignmentY = -1.0;
  static const double maxImageAlignmentY = 1.0;

  final BackgroundType type;
  final String? color; // Hex color for solid color background
  final List<String>? gradientColors; // Hex colors for gradient
  final double? gradientAngle; // Angle for linear gradient (0-360)
  final String? imagePath; // Local path to image
  final String? imageUrl; // URL for remote image
  final double opacity; // Background opacity (0.0 - 1.0)
  final bool blur; // Whether to blur the background
  final double blurAmount; // Blur amount (0-20)
  final double bubbleOpacity; // Opacity of chat bubbles (0.0 - 1.0)
  final BackgroundImageFit imageFit; // Image scaling / fit mode
  final double imageZoom; // Zoom scale factor when imageFit == zoom (1.0 - 2.5)
  final double imageAlignmentY; // Vertical framing alignment (-1.0 top .. 1.0 bottom)

  const ChatBackground({
    this.type = BackgroundType.none,
    this.color,
    this.gradientColors,
    this.gradientAngle,
    this.imagePath,
    this.imageUrl,
    this.opacity = 1.0,
    this.blur = false,
    this.blurAmount = 5.0,
    this.bubbleOpacity = 1.0,
    this.imageFit = BackgroundImageFit.cover,
    this.imageZoom = 1.0,
    this.imageAlignmentY = 0.0,
  });

  static double clampImageZoom(double? value) {
    if (value == null || !value.isFinite) return minImageZoom;
    return value.clamp(minImageZoom, maxImageZoom).toDouble();
  }

  static double clampImageAlignmentY(double? value) {
    if (value == null || !value.isFinite) return 0.0;
    return value.clamp(minImageAlignmentY, maxImageAlignmentY).toDouble();
  }

  /// Default (no background)
  static const ChatBackground none = ChatBackground(type: BackgroundType.none);

  /// Create a solid color background
  factory ChatBackground.color(String hexColor, {double opacity = 1.0}) {
    return ChatBackground(
      type: BackgroundType.color,
      color: hexColor,
      opacity: opacity,
      bubbleOpacity: 1.0,
    );
  }

  /// Create a gradient background
  factory ChatBackground.gradient(
    List<String> colors, {
    double angle = 180,
    double opacity = 1.0,
  }) {
    return ChatBackground(
      type: BackgroundType.gradient,
      gradientColors: colors,
      gradientAngle: angle,
      opacity: opacity,
      bubbleOpacity: 1.0,
    );
  }

  /// Create an image background from local path
  factory ChatBackground.imagePath(
    String path, {
    double opacity = 1.0,
    bool blur = false,
    double blurAmount = 5.0,
    double bubbleOpacity = 1.0,
    BackgroundImageFit imageFit = BackgroundImageFit.cover,
    double imageZoom = 1.0,
    double imageAlignmentY = 0.0,
  }) {
    return ChatBackground(
      type: BackgroundType.image,
      imagePath: path,
      opacity: opacity,
      blur: blur,
      blurAmount: blurAmount,
      bubbleOpacity: bubbleOpacity,
      imageFit: imageFit,
      imageZoom: clampImageZoom(imageZoom),
      imageAlignmentY: clampImageAlignmentY(imageAlignmentY),
    );
  }

  /// Create an image background from URL
  factory ChatBackground.imageUrl(
    String url, {
    double opacity = 1.0,
    bool blur = false,
    double blurAmount = 5.0,
    double bubbleOpacity = 1.0,
    BackgroundImageFit imageFit = BackgroundImageFit.cover,
    double imageZoom = 1.0,
    double imageAlignmentY = 0.0,
  }) {
    return ChatBackground(
      type: BackgroundType.image,
      imageUrl: url,
      opacity: opacity,
      blur: blur,
      blurAmount: blurAmount,
      bubbleOpacity: bubbleOpacity,
      imageFit: imageFit,
      imageZoom: clampImageZoom(imageZoom),
      imageAlignmentY: clampImageAlignmentY(imageAlignmentY),
    );
  }

  ChatBackground copyWith({
    BackgroundType? type,
    String? color,
    List<String>? gradientColors,
    double? gradientAngle,
    String? imagePath,
    String? imageUrl,
    double? opacity,
    bool? blur,
    double? blurAmount,
    double? bubbleOpacity,
    BackgroundImageFit? imageFit,
    double? imageZoom,
    double? imageAlignmentY,
  }) {
    return ChatBackground(
      type: type ?? this.type,
      color: color ?? this.color,
      gradientColors: gradientColors ?? this.gradientColors,
      gradientAngle: gradientAngle ?? this.gradientAngle,
      imagePath: imagePath ?? this.imagePath,
      imageUrl: imageUrl ?? this.imageUrl,
      opacity: opacity ?? this.opacity,
      blur: blur ?? this.blur,
      blurAmount: blurAmount ?? this.blurAmount,
      bubbleOpacity: bubbleOpacity ?? this.bubbleOpacity,
      imageFit: imageFit ?? this.imageFit,
      imageZoom: imageZoom != null ? clampImageZoom(imageZoom) : this.imageZoom,
      imageAlignmentY: imageAlignmentY != null
          ? clampImageAlignmentY(imageAlignmentY)
          : this.imageAlignmentY,
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'type': type.name,
      'color': color,
      'gradientColors': gradientColors,
      'gradientAngle': gradientAngle,
      'imagePath': imagePath,
      'imageUrl': imageUrl,
      'opacity': opacity,
      'blur': blur,
      'blurAmount': blurAmount,
      'bubbleOpacity': bubbleOpacity,
      'imageFit': imageFit.name,
      'imageZoom': imageZoom,
      'imageAlignmentY': imageAlignmentY,
    };
  }

  factory ChatBackground.fromJson(Map<String, dynamic> json) {
    return ChatBackground(
      type: BackgroundType.values.firstWhere(
        (t) => t.name == json['type'],
        orElse: () => BackgroundType.none,
      ),
      color: json['color'] as String?,
      gradientColors: (json['gradientColors'] as List<dynamic>?)?.cast<String>(),
      gradientAngle: (json['gradientAngle'] as num?)?.toDouble(),
      imagePath: json['imagePath'] as String?,
      imageUrl: json['imageUrl'] as String?,
      opacity: (json['opacity'] as num?)?.toDouble() ?? 1.0,
      blur: json['blur'] as bool? ?? false,
      blurAmount: (json['blurAmount'] as num?)?.toDouble() ?? 5.0,
      bubbleOpacity: (json['bubbleOpacity'] as num?)?.toDouble() ?? 1.0,
      imageFit: BackgroundImageFit.values.firstWhere(
        (f) => f.name == json['imageFit'],
        orElse: () => BackgroundImageFit.cover,
      ),
      imageZoom: clampImageZoom((json['imageZoom'] as num?)?.toDouble()),
      imageAlignmentY:
          clampImageAlignmentY((json['imageAlignmentY'] as num?)?.toDouble()),
    );
  }

  String toJsonString() => jsonEncode(toJson());

  factory ChatBackground.fromJsonString(String jsonString) {
    return ChatBackground.fromJson(jsonDecode(jsonString) as Map<String, dynamic>);
  }

  static bool _stringListEquals(List<String>? a, List<String>? b) {
    if (identical(a, b)) return true;
    if (a == null || b == null || a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is ChatBackground &&
        other.type == type &&
        other.color == color &&
        _stringListEquals(other.gradientColors, gradientColors) &&
        other.gradientAngle == gradientAngle &&
        other.imagePath == imagePath &&
        other.imageUrl == imageUrl &&
        other.opacity == opacity &&
        other.blur == blur &&
        other.blurAmount == blurAmount &&
        other.bubbleOpacity == bubbleOpacity &&
        other.imageFit == imageFit &&
        other.imageZoom == imageZoom &&
        other.imageAlignmentY == imageAlignmentY;
  }

  @override
  int get hashCode => Object.hash(
        type,
        color,
        gradientColors == null ? null : Object.hashAll(gradientColors!),
        gradientAngle,
        imagePath,
        imageUrl,
        opacity,
        blur,
        blurAmount,
        bubbleOpacity,
        imageFit,
        imageZoom,
        imageAlignmentY,
      );
}

/// Preset backgrounds
class BackgroundPresets {
  static const List<ChatBackground> gradients = [
    ChatBackground(
      type: BackgroundType.gradient,
      gradientColors: ['#1a1a2e', '#16213e'],
      gradientAngle: 180,
    ),
    ChatBackground(
      type: BackgroundType.gradient,
      gradientColors: ['#0f0c29', '#302b63', '#24243e'],
      gradientAngle: 135,
    ),
    ChatBackground(
      type: BackgroundType.gradient,
      gradientColors: ['#232526', '#414345'],
      gradientAngle: 180,
    ),
    ChatBackground(
      type: BackgroundType.gradient,
      gradientColors: ['#2c3e50', '#3498db'],
      gradientAngle: 135,
    ),
    ChatBackground(
      type: BackgroundType.gradient,
      gradientColors: ['#1f1c2c', '#928dab'],
      gradientAngle: 180,
    ),
    ChatBackground(
      type: BackgroundType.gradient,
      gradientColors: ['#0f2027', '#203a43', '#2c5364'],
      gradientAngle: 135,
    ),
  ];

  static const List<ChatBackground> solidColors = [
    ChatBackground(type: BackgroundType.color, color: '#1a1a1a'),
    ChatBackground(type: BackgroundType.color, color: '#1e1e2e'),
    ChatBackground(type: BackgroundType.color, color: '#2d2d44'),
    ChatBackground(type: BackgroundType.color, color: '#1a1a2e'),
    ChatBackground(type: BackgroundType.color, color: '#0d1117'),
    ChatBackground(type: BackgroundType.color, color: '#161b22'),
  ];
}