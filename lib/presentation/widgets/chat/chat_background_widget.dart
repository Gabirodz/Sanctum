import 'dart:io';
import 'dart:ui';
import 'package:flutter/material.dart';
import 'package:native_tavern/core/security/vault_file_image_provider.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../../core/security/endpoint_security_policy.dart';
import '../../../core/security/safe_network_image_provider.dart';
import '../../../data/models/chat_background.dart';
import '../../../core/utils/path_utils.dart';
import '../../providers/background_providers.dart';
import '../../providers/settings_providers.dart';
import '../common/character_avatar_image.dart';

bool _watchBlockRemoteImagesSafely(WidgetRef ref) {
  try {
    return ref.watch(
      appSettingsProvider.select((s) => s.chatAppearance.blockRemoteImages),
    );
  } catch (_) {
    // Fail closed when appSettingsProvider dependencies are not bound.
    return true;
  }
}

/// Widget that renders a chat background
class ChatBackgroundWidget extends ConsumerWidget {
  final String? characterId;
  final Widget child;
  final bool? blockRemoteImages;

  const ChatBackgroundWidget({
    super.key,
    this.characterId,
    required this.child,
    this.blockRemoteImages,
  });

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final backgroundAsync = ref.watch(effectiveBackgroundProvider(characterId));
    final shouldBlockRemoteImages =
        blockRemoteImages ?? _watchBlockRemoteImagesSafely(ref);

    return backgroundAsync.when(
      data: (background) {
        if (background.type == BackgroundType.none) {
          return child;
        }

        return Stack(
          fit: StackFit.expand,
          children: [
            _BackgroundRenderer(
              background: background,
              blockRemoteImages: shouldBlockRemoteImages,
            ),
            child,
          ],
        );
      },
      loading: () => child, // Show without background while loading
      error: (_, __) => child, // Show without background on error
    );
  }
}

class _BackgroundRenderer extends StatelessWidget {
  final ChatBackground background;
  final bool blockRemoteImages;

  const _BackgroundRenderer({
    required this.background,
    required this.blockRemoteImages,
  });

  @override
  Widget build(BuildContext context) {
    Widget backgroundWidget;

    switch (background.type) {
      case BackgroundType.none:
        return const SizedBox.shrink();

      case BackgroundType.color:
        backgroundWidget = Container(
          color: _parseColor(background.color),
        );
        break;

      case BackgroundType.gradient:
        backgroundWidget = Container(
          decoration: BoxDecoration(
            gradient: _buildGradient(),
          ),
        );
        break;

      case BackgroundType.image:
        backgroundWidget = _buildImageBackground(context);
        break;
    }

    // Apply opacity
    if (background.opacity < 1.0) {
      backgroundWidget = Opacity(
        opacity: background.opacity,
        child: backgroundWidget,
      );
    }

    // Apply blur
    if (background.blur && background.blurAmount > 0) {
      backgroundWidget = Stack(
        fit: StackFit.expand,
        children: [
          backgroundWidget,
          BackdropFilter(
            filter: ImageFilter.blur(
              sigmaX: background.blurAmount,
              sigmaY: background.blurAmount,
            ),
            child: Container(color: Colors.transparent),
          ),
        ],
      );
    }

    return backgroundWidget;
  }

  Color _parseColor(String? hexColor) {
    if (hexColor == null || hexColor.isEmpty) {
      return Colors.transparent;
    }

    String hex = hexColor.replaceAll('#', '');
    if (hex.length == 6) {
      hex = 'FF$hex';
    }
    return Color(int.parse(hex, radix: 16));
  }

  LinearGradient _buildGradient() {
    final colors = background.gradientColors ?? ['#000000', '#333333'];
    final angle = background.gradientAngle ?? 180;

    return LinearGradient(
      begin: _angleToAlignment(angle),
      end: _angleToAlignment(angle + 180),
      colors: colors.map(_parseColor).toList(),
    );
  }

  Alignment _angleToAlignment(double angle) {
    // Normalize angle to 0-360
    angle = angle % 360;
    if (angle < 0) angle += 360;

    // Simplified angle to alignment mapping
    if (angle >= 0 && angle < 45) return Alignment.topCenter;
    if (angle >= 45 && angle < 90) return Alignment.topRight;
    if (angle >= 90 && angle < 135) return Alignment.centerRight;
    if (angle >= 135 && angle < 180) return Alignment.bottomRight;
    if (angle >= 180 && angle < 225) return Alignment.bottomCenter;
    if (angle >= 225 && angle < 270) return Alignment.bottomLeft;
    if (angle >= 270 && angle < 315) return Alignment.centerLeft;
    return Alignment.topLeft;
  }

  Widget _buildImageBackground(BuildContext context) {
    final alignmentY = ChatBackground.clampImageAlignmentY(
      background.imageAlignmentY,
    );
    final zoom = ChatBackground.clampImageZoom(background.imageZoom);
    final alignment = switch (background.imageFit) {
      BackgroundImageFit.cover ||
      BackgroundImageFit.zoom =>
        Alignment(0, alignmentY),
      BackgroundImageFit.contain ||
      BackgroundImageFit.fill =>
        Alignment.center,
    };
    final boxFit = switch (background.imageFit) {
      BackgroundImageFit.contain => BoxFit.contain,
      BackgroundImageFit.cover => BoxFit.cover,
      BackgroundImageFit.zoom => BoxFit.cover,
      BackgroundImageFit.fill => BoxFit.fill,
    };

    Widget? rawImage;
    if (background.imagePath != null && background.imagePath!.isNotEmpty) {
      // Use CharacterBackgroundImage for automatic path resolution
      rawImage = CharacterBackgroundImage(
        imagePath: background.imagePath!,
        fit: boxFit,
        alignment: alignment,
        errorBuilder: (context, error, stackTrace) {
          return Container(color: Colors.black);
        },
      );
    } else if (background.imageUrl != null && background.imageUrl!.isNotEmpty) {
      // S21: Respect blockRemoteImages (default true) and enforce strict
      // public https:// + no-redirect + SSRF-safe loading via
      // SafeNetworkImageProvider.
      final trimmedUrl = background.imageUrl!.trim();
      final uri = Uri.tryParse(trimmedUrl);
      final isAllowedRemote = !blockRemoteImages &&
          uri != null &&
          EndpointSecurityPolicy.validatePublicHttpsUrl(uri).allowed;
      if (isAllowedRemote) {
        rawImage = Image(
          image: SafeNetworkImageProvider(trimmedUrl),
          fit: boxFit,
          alignment: alignment,
          errorBuilder: (context, error, stackTrace) {
            return Container(color: Colors.black);
          },
          loadingBuilder: (context, child, loadingProgress) {
            if (loadingProgress == null) return child;
            return Container(
              color: Colors.black,
              child: Center(
                child: CircularProgressIndicator(
                  value: loadingProgress.expectedTotalBytes != null
                      ? loadingProgress.cumulativeBytesLoaded /
                          loadingProgress.expectedTotalBytes!
                      : null,
                ),
              ),
            );
          },
        );
      }
    }

    if (rawImage == null) {
      return Container(color: Colors.black);
    }

    switch (background.imageFit) {
      case BackgroundImageFit.contain:
        final letterboxColor = Theme.of(context).scaffoldBackgroundColor;
        return ColoredBox(
          color: letterboxColor,
          child: SizedBox.expand(child: rawImage),
        );
      case BackgroundImageFit.cover:
      case BackgroundImageFit.fill:
        return SizedBox.expand(child: rawImage);
      case BackgroundImageFit.zoom:
        return ClipRect(
          child: Transform.scale(
            scale: zoom,
            alignment: alignment,
            child: SizedBox.expand(child: rawImage),
          ),
        );
    }
  }
}

/// Preview widget for background selection
class BackgroundPreview extends StatelessWidget {
  final ChatBackground background;
  final double size;
  final bool selected;
  final VoidCallback? onTap;
  final bool? blockRemoteImages;

  const BackgroundPreview({
    super.key,
    required this.background,
    this.size = 60,
    this.selected = false,
    this.onTap,
    this.blockRemoteImages,
  });

  @override
  Widget build(BuildContext context) {
    if (blockRemoteImages != null) {
      return _buildContainer(context, blockRemoteImages!);
    }
    final hasProviderScope = context
            .findAncestorWidgetOfExactType<UncontrolledProviderScope>() !=
        null;
    if (!hasProviderScope) {
      return _buildContainer(context, true);
    }
    return Consumer(
      builder: (consumerContext, ref, _) {
        final shouldBlock = _watchBlockRemoteImagesSafely(ref);
        return _buildContainer(consumerContext, shouldBlock);
      },
    );
  }

  Widget _buildContainer(BuildContext context, bool shouldBlockRemoteImages) {
    return GestureDetector(
      onTap: onTap,
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(8),
          border: selected
              ? Border.all(color: Theme.of(context).colorScheme.primary, width: 3)
              : Border.all(color: Colors.grey.withValues(alpha: 0.3)),
        ),
        clipBehavior: Clip.antiAlias,
        child: _buildPreview(shouldBlockRemoteImages),
      ),
    );
  }

  Widget _buildPreview(bool shouldBlockRemoteImages) {
    switch (background.type) {
      case BackgroundType.none:
        return Container(
          color: Colors.grey[900],
          child: const Center(
            child: Icon(Icons.block, color: Colors.grey),
          ),
        );

      case BackgroundType.color:
        return Container(
          color: _parseColor(background.color),
        );

      case BackgroundType.gradient:
        final colors = background.gradientColors ?? ['#000000', '#333333'];
        return Container(
          decoration: BoxDecoration(
            gradient: LinearGradient(
              begin: Alignment.topCenter,
              end: Alignment.bottomCenter,
              colors: colors.map(_parseColor).toList(),
            ),
          ),
        );

      case BackgroundType.image:
        if (background.imagePath != null) {
          return FutureBuilder<String>(
            future: PathUtils.toAbsolutePath(background.imagePath!),
            builder: (context, snapshot) {
              if (snapshot.hasData) {
                return vaultEncryptedImageFile(
                  File(snapshot.data!),
                  fit: BoxFit.cover,
                  errorBuilder: (_, __, ___) => Container(color: Colors.grey[800]),
                );
              }
              return Container(color: Colors.grey[800]);
            },
          );
        }
        if (background.imageUrl != null && background.imageUrl!.isNotEmpty) {
          final trimmedUrl = background.imageUrl!.trim();
          final uri = Uri.tryParse(trimmedUrl);
          final isAllowedRemote = !shouldBlockRemoteImages &&
              uri != null &&
              EndpointSecurityPolicy.validatePublicHttpsUrl(uri).allowed;
          if (isAllowedRemote) {
            return Image(
              image: SafeNetworkImageProvider(trimmedUrl),
              fit: BoxFit.cover,
              errorBuilder: (_, __, ___) => Container(color: Colors.grey[800]),
            );
          }
          return Container(color: Colors.grey[800]);
        }
        return Container(color: Colors.grey[800]);
    }
  }

  Color _parseColor(String? hexColor) {
    if (hexColor == null || hexColor.isEmpty) {
      return Colors.transparent;
    }

    String hex = hexColor.replaceAll('#', '');
    if (hex.length == 6) {
      hex = 'FF$hex';
    }
    return Color(int.parse(hex, radix: 16));
  }
}