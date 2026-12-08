import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';
import 'package:path/path.dart' as p;
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/data/models/sprite.dart';
import 'package:native_tavern/domain/services/emotion_detection_service.dart';
import 'package:uuid/uuid.dart';

/// Service for managing character expression sprites
class SpriteService {
  final EmotionDetectionService _emotionService;
  final Future<Directory> Function() _documentsDirectoryProvider;
  final Map<String, SpritePack> _spritePackCache = {};

  SpriteService({
    EmotionDetectionService? emotionService,
    Future<Directory> Function()? documentsDirectoryProvider,
  })  : _emotionService = emotionService ?? EmotionDetectionService(),
        _documentsDirectoryProvider =
            documentsDirectoryProvider ?? getApplicationDocumentsDirectory;

  /// Resolves [imagePath] and verifies it is strictly contained inside
  /// [spritesDir], rejecting path traversal (`..`), paths outside [spritesDir],
  /// symlinks, and `sprite_pack.json` itself (S4).
  ///
  /// Returns the normalized safe path when valid, or `null` when rejected.
  @visibleForTesting
  static String? resolveContainedSpritePath({
    required Directory spritesDir,
    required String imagePath,
    bool rejectSymlinks = true,
  }) {
    final trimmed = imagePath.trim();
    if (trimmed.isEmpty || trimmed.contains('\u0000')) return null;

    final forwardSlashes = trimmed.replaceAll('\\', '/');
    final segments = forwardSlashes.split('/');
    if (segments.any((s) => s == '..')) return null;

    final rawSpritesDir = p.normalize(p.absolute(spritesDir.path));
    final String canonicalSpritesDir;
    try {
      canonicalSpritesDir = spritesDir.existsSync()
          ? p.normalize(spritesDir.resolveSymbolicLinksSync())
          : rawSpritesDir;
    } catch (_) {
      return null;
    }

    final looksLikeAbsolutePosix = forwardSlashes.startsWith('/');
    final looksLikeAbsoluteWindows =
        RegExp(r'^[a-zA-Z]:/').hasMatch(forwardSlashes);
    final isAbsolute = p.isAbsolute(trimmed) ||
        looksLikeAbsolutePosix ||
        looksLikeAbsoluteWindows;

    final String candidate;
    if (isAbsolute) {
      candidate = p.normalize(trimmed);
    } else {
      if (segments.any((s) => s.isEmpty || s == '.')) return null;
      candidate = p.normalize(p.join(canonicalSpritesDir, trimmed));
    }

    final withinRaw = p.isWithin(rawSpritesDir, candidate);
    final withinCanonical = p.isWithin(canonicalSpritesDir, candidate);
    if (!withinRaw && !withinCanonical) {
      return null;
    }

    final baseName = p.basename(candidate).toLowerCase();
    if (baseName.isEmpty ||
        baseName.startsWith('.') ||
        baseName == 'sprite_pack.json') {
      return null;
    }

    final entityType =
        FileSystemEntity.typeSync(candidate, followLinks: false);
    if (entityType == FileSystemEntityType.link) {
      if (rejectSymlinks) return null;
      try {
        final resolvedTarget =
            p.normalize(Link(candidate).resolveSymbolicLinksSync());
        if (!p.isWithin(canonicalSpritesDir, resolvedTarget)) {
          return null;
        }
        return resolvedTarget;
      } catch (_) {
        return null;
      }
    }
    if (entityType == FileSystemEntityType.file) {
      try {
        final resolved =
            p.normalize(File(candidate).resolveSymbolicLinksSync());
        if (!p.isWithin(canonicalSpritesDir, resolved)) {
          return null;
        }
        return resolved;
      } catch (_) {
        return null;
      }
    }
    if (entityType != FileSystemEntityType.notFound) {
      return null;
    }

    // For non-existent files, verify no existing ancestor inside spritesDir is
    // a symlink escaping canonicalSpritesDir.
    var ancestor = File(candidate).parent;
    while (p.isWithin(canonicalSpritesDir, p.normalize(ancestor.path)) ||
        p.isWithin(rawSpritesDir, p.normalize(ancestor.path))) {
      final ancestorType =
          FileSystemEntity.typeSync(ancestor.path, followLinks: false);
      if (ancestorType == FileSystemEntityType.link) {
        return null;
      }
      if (ancestorType == FileSystemEntityType.directory) {
        try {
          final resolvedAncestor =
              p.normalize(ancestor.resolveSymbolicLinksSync());
          if (resolvedAncestor != canonicalSpritesDir &&
              !p.isWithin(canonicalSpritesDir, resolvedAncestor)) {
            return null;
          }
        } catch (_) {
          return null;
        }
        break;
      }
      final nextParent = ancestor.parent;
      if (nextParent.path == ancestor.path) break;
      ancestor = nextParent;
    }

    return candidate;
  }

  /// Get the sprites directory for a character
  Future<Directory> getSpritesDirectory(String characterId) async {
    if (characterId.isEmpty ||
        characterId == '.' ||
        characterId == '..' ||
        characterId.contains('/') ||
        characterId.contains('\\') ||
        characterId.contains('\u0000')) {
      throw ArgumentError.value(
        characterId,
        'characterId',
        'Invalid characterId for sprite directory.',
      );
    }
    final appDir = await _documentsDirectoryProvider();
    final spritesRoot =
        p.normalize(p.absolute(p.join(appDir.path, 'NativeTavern', 'sprites')));
    final targetPath = p.normalize(p.join(spritesRoot, characterId));
    if (!p.isWithin(spritesRoot, targetPath)) {
      throw ArgumentError.value(
        characterId,
        'characterId',
        'characterId escapes sprites directory.',
      );
    }
    final spritesDir = Directory(targetPath);
    if (!await spritesDir.exists()) {
      await spritesDir.create(recursive: true);
    }
    return spritesDir;
  }

  /// Get the sprite pack metadata file path
  Future<File> _getSpritePackFile(String characterId) async {
    final spritesDir = await getSpritesDirectory(characterId);
    return File(p.join(spritesDir.path, 'sprite_pack.json'));
  }

  /// Load sprite pack for a character, dropping any sprite entry whose
  /// `imagePath` escapes the character's sprites directory (S4).
  Future<SpritePack> loadSpritePack(String characterId) async {
    // Check cache first
    if (_spritePackCache.containsKey(characterId)) {
      return _spritePackCache[characterId]!;
    }

    final spritesDir = await getSpritesDirectory(characterId);
    final packFile = File(p.join(spritesDir.path, 'sprite_pack.json'));

    if (await packFile.exists()) {
      try {
        final jsonStr = await packFile.readAsString();
        final json = jsonDecode(jsonStr) as Map<String, dynamic>;
        final rawPack = SpritePack.fromJson(json);
        final safeSprites = <String, Sprite>{};
        for (final entry in rawPack.sprites.entries) {
          final safePath = resolveContainedSpritePath(
            spritesDir: spritesDir,
            imagePath: entry.value.imagePath,
            rejectSymlinks: true,
          );
          if (safePath != null) {
            safeSprites[entry.key] = entry.value.copyWith(imagePath: safePath);
          }
        }
        final sanitizedPack = rawPack.copyWith(sprites: safeSprites);
        _spritePackCache[characterId] = sanitizedPack;
        return sanitizedPack;
      } catch (e) {
        // If file is corrupted, return empty pack
        return SpritePack(characterId: characterId);
      }
    }

    // Return empty pack if no sprites exist
    return SpritePack(characterId: characterId);
  }

  /// Save sprite pack for a character
  Future<void> saveSpritePack(SpritePack pack) async {
    final packFile = await _getSpritePackFile(pack.characterId);
    final jsonStr = jsonEncode(pack.toJson());
    await packFile.writeAsString(jsonStr);
    _spritePackCache[pack.characterId] = pack;
  }

  /// Add a sprite to a character's pack
  Future<Sprite> addSprite({
    required String characterId,
    required String emotion,
    required File sourceImage,
  }) async {
    final spritesDir = await getSpritesDirectory(characterId);
    
    // Generate unique filename (sanitize emotion against path traversal, UC4-4)
    final safeEmotion = emotion
        .trim()
        .replaceAll(RegExp(r'[^A-Za-z0-9_-]+'), '_')
        .replaceAll(RegExp(r'^_+|_+$'), '');
    final filePrefix = safeEmotion.isEmpty ? 'sprite' : safeEmotion;
    final ext = p.extension(sourceImage.path);
    final filename = '${filePrefix}_${DateTime.now().millisecondsSinceEpoch}$ext';
    final destPath = p.normalize(p.join(spritesDir.path, filename));
    if (!p.isWithin(p.normalize(spritesDir.path), destPath)) {
      throw ArgumentError.value(
        emotion,
        'emotion',
        'Sprite destination path escapes character sprites directory.',
      );
    }
    
    // Copy image to sprites directory (encrypted at rest when vault is unlocked)
    await VaultMediaCipher.instance.copyIntoEncrypted(
      sourceImage,
      File(destPath),
    );
    
    // Create sprite
    final sprite = Sprite(
      id: const Uuid().v4(),
      characterId: characterId,
      emotion: emotion,
      imagePath: destPath,
      createdAt: DateTime.now(),
    );
    
    // Update sprite pack
    final pack = await loadSpritePack(characterId);
    final updatedSprites = Map<String, Sprite>.from(pack.sprites);
    updatedSprites[emotion] = sprite;
    
    final updatedPack = pack.copyWith(sprites: updatedSprites);
    await saveSpritePack(updatedPack);
    
    return sprite;
  }

  /// Remove a sprite from a character's pack.
  ///
  /// Refuses to delete any file outside the character's sprites directory or
  /// behind a symlink (S4).
  Future<void> removeSprite(String characterId, String emotion) async {
    final spritesDir = await getSpritesDirectory(characterId);
    final pack = await loadSpritePack(characterId);

    final sprite = pack.sprites[emotion];
    if (sprite != null) {
      final safePath = resolveContainedSpritePath(
        spritesDir: spritesDir,
        imagePath: sprite.imagePath,
        rejectSymlinks: true,
      );
      if (safePath != null) {
        final file = File(safePath);
        if (await file.exists()) {
          await file.delete();
        }
      }

      // Update sprite pack
      final updatedSprites = Map<String, Sprite>.from(pack.sprites);
      updatedSprites.remove(emotion);

      final updatedPack = pack.copyWith(sprites: updatedSprites);
      await saveSpritePack(updatedPack);
    }
  }

  /// Set the default emotion for a character's sprite pack
  Future<void> setDefaultEmotion(String characterId, String emotion) async {
    final pack = await loadSpritePack(characterId);
    final updatedPack = pack.copyWith(defaultEmotion: emotion);
    await saveSpritePack(updatedPack);
  }

  /// Get sprite for a message based on emotion detection
  Future<Sprite?> getSpriteForMessage(
    String characterId,
    String messageContent,
  ) async {
    final pack = await loadSpritePack(characterId);
    if (!pack.hasSprites) return null;

    // First try to detect emotion from action text
    final actionEmotion = _emotionService.detectEmotionFromAction(messageContent);
    if (actionEmotion != null) {
      final sprite = pack.sprites[actionEmotion.id];
      if (sprite != null) return sprite;
    }

    // Fall back to general emotion detection
    final emotion = _emotionService.detectEmotion(messageContent);
    return pack.getSprite(emotion.id);
  }

  /// Get sprite for a specific emotion
  Future<Sprite?> getSpriteForEmotion(
    String characterId,
    String emotion,
  ) async {
    final pack = await loadSpritePack(characterId);
    return pack.getSprite(emotion);
  }

  /// Import sprites from a directory (e.g., from SillyTavern)
  Future<int> importSpritesFromDirectory(
    String characterId,
    Directory sourceDir,
  ) async {
    if (!await sourceDir.exists()) return 0;

    int importedCount = 0;
    final spritesDir = await getSpritesDirectory(characterId);
    final pack = await loadSpritePack(characterId);
    final updatedSprites = Map<String, Sprite>.from(pack.sprites);

    // List all image files in the directory
    final entities = await sourceDir.list().toList();
    
    for (final entity in entities) {
      if (entity is File) {
        final ext = p.extension(entity.path).toLowerCase();
        if (['.png', '.jpg', '.jpeg', '.gif', '.webp'].contains(ext)) {
          // Try to determine emotion from filename
          final filename = p.basenameWithoutExtension(entity.path).toLowerCase();
          String? emotion = _matchEmotionFromFilename(filename);
          
          if (emotion != null) {
            // Copy file to sprites directory
            final destFilename = '${emotion}_${DateTime.now().millisecondsSinceEpoch}$ext';
            final destPath = p.join(spritesDir.path, destFilename);
            await VaultMediaCipher.instance.copyIntoEncrypted(
              entity,
              File(destPath),
            );
            
            // Create sprite
            final sprite = Sprite(
              id: const Uuid().v4(),
              characterId: characterId,
              emotion: emotion,
              imagePath: destPath,
              createdAt: DateTime.now(),
            );
            
            updatedSprites[emotion] = sprite;
            importedCount++;
          }
        }
      }
    }

    if (importedCount > 0) {
      final updatedPack = pack.copyWith(sprites: updatedSprites);
      await saveSpritePack(updatedPack);
    }

    return importedCount;
  }

  /// Match emotion from filename
  String? _matchEmotionFromFilename(String filename) {
    // Check each emotion's keywords
    for (final emotion in SpriteEmotion.values) {
      for (final keyword in emotion.allKeywords) {
        if (filename.contains(keyword)) {
          return emotion.id;
        }
      }
    }
    return null;
  }

  /// Delete all sprites for a character
  Future<void> deleteAllSprites(String characterId) async {
    final spritesDir = await getSpritesDirectory(characterId);
    if (await spritesDir.exists()) {
      await spritesDir.delete(recursive: true);
    }
    _spritePackCache.remove(characterId);
  }

  /// Check if a character has any sprites
  Future<bool> hasSprites(String characterId) async {
    final pack = await loadSpritePack(characterId);
    return pack.hasSprites;
  }

  /// Get list of available emotions for a character
  Future<List<String>> getAvailableEmotions(String characterId) async {
    final pack = await loadSpritePack(characterId);
    return pack.availableEmotions;
  }

  /// Clear the sprite pack cache
  void clearCache() {
    _spritePackCache.clear();
  }

  /// Clear cache for a specific character
  void clearCacheForCharacter(String characterId) {
    _spritePackCache.remove(characterId);
  }
}