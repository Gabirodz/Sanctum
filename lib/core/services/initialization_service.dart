import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/data/repositories/world_info_repository.dart';
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Provider for database
final databaseProvider = Provider<AppDatabase>((ref) {
  throw UnimplementedError('Must be overridden in ProviderScope');
});

/// Root directory for user-managed NativeTavern data.
final dataPathProvider = Provider<String>((ref) {
  throw UnimplementedError('Must be overridden in ProviderScope');
});

/// Initialization data returned after startup
class InitializationData {
  final AppDatabase database;
  final String dataPath;

  InitializationData({
    required this.database,
    required this.dataPath,
  });
}

/// Service responsible for initializing the app on startup
class InitializationService {
  static bool _initialized = false;
  static InitializationData? _initData;
  static const String _builtInWorldInfosLoadedKey = 'builtin_worldinfos_loaded';

  /// Resolves and prepares the app data directory tree without opening any
  /// database (used before the user unlocks the encrypted vault).
  static Future<String> prepareDataPath({String? dataPath}) async {
    final resolvedDataPath = dataPath ??
        '${(await getApplicationDocumentsDirectory()).path}/NativeTavern';
    await _ensureDirectories(resolvedDataPath);
    return resolvedDataPath;
  }

  /// Initializes core services using an already-unlocked [database] and
  /// prepared [dataPath]. Called by `VaultGateApp` after passphrase unlock.
  static Future<InitializationData> initializeWithDatabase(
    AppDatabase database,
    String dataPath,
  ) async {
    debugPrint('🚀 Initializing NativeTavern with unlocked vault...');
    await _ensureDirectories(dataPath);

    _initData = InitializationData(
      database: database,
      dataPath: dataPath,
    );

    // Load built-in world infos (preinstalled characters are intentionally disabled).
    await _loadBuiltInWorldInfos(database);

    _initialized = true;
    debugPrint('✅ NativeTavern initialized successfully');
    debugPrint('📁 Data path: $dataPath');

    return _initData!;
  }

  /// Initialize all core services using an explicitly supplied [database]
  /// (typically in tests; production startup uses [initializeWithDatabase]
  /// after passphrase unlock).
  static Future<InitializationData> initialize({
    required AppDatabase database,
    String? dataPath,
  }) async {
    if (_initialized && _initData != null) {
      return _initData!;
    }

    final resolvedDataPath = await prepareDataPath(dataPath: dataPath);
    return initializeWithDatabase(database, resolvedDataPath);
  }

  /// Clears cached initialization state when the encrypted vault is locked.
  static void reset() {
    _initialized = false;
    _initData = null;
  }

  /// Reset cached initialization state in tests.
  @visibleForTesting
  static void resetForTesting() => reset();

  /// Load built-in world infos from assets
  static Future<void> _loadBuiltInWorldInfos(AppDatabase database) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final worldInfosLoaded =
          prefs.getBool(_builtInWorldInfosLoadedKey) ?? false;

      if (worldInfosLoaded) {
        debugPrint('📚 Built-in world infos already loaded');
        return;
      }

      debugPrint('📚 Loading built-in world infos...');
      final repo = WorldInfoRepository(database);
      await repo.loadBuiltInWorldInfos();

      // Mark as loaded
      await prefs.setBool(_builtInWorldInfosLoadedKey, true);
      debugPrint('✅ Built-in world infos loaded successfully');
    } catch (e) {
      debugPrint('⚠️ Failed to load built-in world infos: $e');
    }
  }

  /// Ensure all required directories exist
  static Future<void> _ensureDirectories(String basePath) async {
    final directories = [
      'characters',
      'chats',
      'worlds',
      'backgrounds',
      'avatars',
      'assets',
      'thumbnails',
      'models',
      'live2d_models',
      'exports',
    ];

    for (final dir in directories) {
      final directory = Directory('$basePath/$dir');
      if (!directory.existsSync()) {
        await directory.create(recursive: true);
        debugPrint('📁 Created directory: ${directory.path}');
      }
    }
  }

  /// Get the data path (must be initialized first)
  static String get dataPath {
    if (_initData == null) {
      throw StateError('InitializationService not initialized');
    }
    return _initData!.dataPath;
  }

  /// Get the database (must be initialized first)
  static AppDatabase get database {
    if (_initData == null) {
      throw StateError('InitializationService not initialized');
    }
    return _initData!.database;
  }
}
