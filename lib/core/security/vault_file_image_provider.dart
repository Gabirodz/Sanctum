import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';

/// [ImageProvider] that loads local image files through [VaultMediaCipher],
/// transparently decrypting `NTME\x01` AES-256-GCM encrypted media files while
/// remaining backward-compatible with legacy plaintext files (H8 / R18).
@immutable
class VaultFileImage extends ImageProvider<VaultFileImage> {
  final File file;
  final double scale;
  final VaultMediaCipher? cipher;

  const VaultFileImage(
    this.file, {
    this.scale = 1.0,
    this.cipher,
  });

  @override
  Future<VaultFileImage> obtainKey(ImageConfiguration configuration) {
    return SynchronousFuture<VaultFileImage>(this);
  }

  @override
  ImageStreamCompleter loadImage(
    VaultFileImage key,
    ImageDecoderCallback decode,
  ) {
    return MultiFrameImageStreamCompleter(
      codec: _loadAsync(key, decode),
      scale: key.scale,
      debugLabel: key.file.path,
      informationCollector: () => <DiagnosticsNode>[
        ErrorDescription('Path: ${file.path}'),
      ],
    );
  }

  Future<ui.Codec> _loadAsync(
    VaultFileImage key,
    ImageDecoderCallback decode,
  ) async {
    assert(key == this);
    final activeCipher = cipher ?? VaultMediaCipher.instance;
    final Uint8List bytes = activeCipher.readFileSync(file);
    if (bytes.lengthInBytes == 0) {
      PaintingBinding.instance.imageCache.evict(key);
      throw StateError(
        '$file is empty and cannot be loaded as an image.',
      );
    }
    final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
    return decode(buffer);
  }

  @override
  bool operator ==(Object other) {
    if (other.runtimeType != runtimeType) return false;
    return other is VaultFileImage &&
        other.file.path == file.path &&
        other.scale == scale;
  }

  @override
  int get hashCode => Object.hash(file.path, scale);

  @override
  String toString() =>
      '${objectRuntimeType(this, 'VaultFileImage')}("${file.path}", scale: ${scale.toStringAsFixed(1)})';
}

/// Drop-in replacement for `Image.file(...)` that transparently decrypts
/// vault-encrypted image media via [VaultFileImage].
Widget vaultEncryptedImageFile(
  File file, {
  Key? key,
  double scale = 1.0,
  double? width,
  double? height,
  Color? color,
  BlendMode? colorBlendMode,
  BoxFit? fit,
  AlignmentGeometry alignment = Alignment.center,
  ImageRepeat repeat = ImageRepeat.noRepeat,
  FilterQuality filterQuality = FilterQuality.medium,
  bool gaplessPlayback = false,
  ImageErrorWidgetBuilder? errorBuilder,
  ImageFrameBuilder? frameBuilder,
  String? semanticLabel,
  bool excludeFromSemantics = false,
  int? cacheWidth,
  int? cacheHeight,
}) {
  ImageProvider provider = VaultFileImage(file, scale: scale);
  if (cacheWidth != null || cacheHeight != null) {
    provider = ResizeImage(
      provider,
      width: cacheWidth,
      height: cacheHeight,
    );
  }
  return Image(
    key: key,
    image: provider,
    width: width,
    height: height,
    color: color,
    colorBlendMode: colorBlendMode,
    fit: fit,
    alignment: alignment,
    repeat: repeat,
    filterQuality: filterQuality,
    gaplessPlayback: gaplessPlayback,
    errorBuilder: errorBuilder,
    frameBuilder: frameBuilder,
    semanticLabel: semanticLabel,
    excludeFromSemantics: excludeFromSemantics,
  );
}
