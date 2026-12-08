import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:flutter/material.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/presentation/screens/security/vault_gate_app.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() async {
  if (kReleaseMode) {
    debugPrint = (String? message, {int? wrapWidth}) {};
  }
  WidgetsFlutterBinding.ensureInitialized();

  // Ensure SQLCipher native library is registered on Android before any DB open.
  await VaultService.ensureSqlCipherAndroidLoaded();

  // Prepare non-secret directories and boot preferences without opening the DB.
  final dataPath = await InitializationService.prepareDataPath();
  final prefs = await SharedPreferences.getInstance();
  final vaultService = VaultService(dataPath, prefs: prefs);

  runApp(
    VaultGateApp(
      vaultService: vaultService,
      prefs: prefs,
    ),
  );
}
