import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Outcome of requesting Android device-credential authentication (PIN,
/// pattern, password, or biometric) before a destructive action such as
/// wiping the local vault (H7).
enum DeviceCredentialAuthResult {
  /// User successfully authenticated with device PIN, pattern, password, or
  /// biometric.
  authenticated,

  /// The device has no screen lock configured (`KeyguardManager.isDeviceSecure`
  /// is `false`), so device-credential auth cannot be enforced.
  noDeviceLock,

  /// Authentication was cancelled, failed, or errored on a device that supports
  /// the check (fail closed).
  cancelled,

  /// Platform channel is unavailable (non-Android host or unmocked test).
  unsupported,
}

/// Platform channel bridge for Android window security controls (`FLAG_SECURE`),
/// monotonic boot time, on-device STT checks, and device-credential auth.
///
/// Calls fail soft and return `false` / `unsupported` on non-Android platforms
/// or in test environments where no native channel handler is registered.
class AndroidSecurityChannel {
  /// Method channel name implemented on Android.
  static const String channelName = 'com.nativetavern/security';

  /// Method name used to toggle `WindowManager.LayoutParams.FLAG_SECURE`.
  static const String setFlagSecureMethod = 'setFlagSecure';

  /// Method name used to query `SystemClock.elapsedRealtime()` (milliseconds
  /// since boot including deep sleep, R19).
  static const String elapsedRealtimeMsMethod = 'elapsedRealtimeMs';

  /// Method name used to query whether Android offers an on-device-only
  /// speech recognizer (`SpeechRecognizer.isOnDeviceRecognitionAvailable`,
  /// API 31+). System speech-to-text is refused unless this is `true`.
  static const String isOnDeviceSpeechRecognitionAvailableMethod =
      'isOnDeviceSpeechRecognitionAvailable';

  /// Method name used to prompt for Android device credentials (PIN/pattern/
  /// password/biometric) before destructive actions such as vault wipe (H7).
  static const String authenticateDeviceCredentialsMethod =
      'authenticateDeviceCredentials';

  /// Default shared channel instance.
  static const AndroidSecurityChannel instance = AndroidSecurityChannel();

  final MethodChannel _channel;

  const AndroidSecurityChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  /// Enables or disables Android `FLAG_SECURE` to prevent screenshots, screen
  /// recordings, and recent-apps thumbnail captures.
  ///
  /// Returns `true` when the platform acknowledged the update, or `false` if
  /// the channel is unavailable or reports a platform error.
  Future<bool> setFlagSecure(bool enabled) async {
    if (kIsWeb) {
      return false;
    }
    try {
      final result = await _channel.invokeMethod<bool>(
        setFlagSecureMethod,
        <String, Object>{'enabled': enabled},
      );
      return result ?? true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Returns whether Android can run speech recognition fully on-device.
  ///
  /// Fails closed: returns `false` when the channel is unavailable, the
  /// platform reports an error, or the device is below Android 12 (API 31).
  Future<bool> isOnDeviceSpeechRecognitionAvailable() async {
    if (kIsWeb) {
      return false;
    }
    try {
      final result = await _channel.invokeMethod<bool>(
        isOnDeviceSpeechRecognitionAvailableMethod,
      );
      return result == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Queries Android `SystemClock.elapsedRealtime()` (milliseconds since boot,
  /// INCLUDING time spent in deep sleep / Doze) so vault auto-lock cannot be
  /// bypassed by letting the device sleep (R19).
  ///
  /// Returns `null` when unavailable (e.g., non-Android platforms or host tests).
  Future<int?> getElapsedRealtimeMs() async {
    if (kIsWeb) {
      return null;
    }
    try {
      final result = await _channel.invokeMethod<Object?>(
        elapsedRealtimeMsMethod,
      );
      if (result is int) return result;
      if (result is num) return result.toInt();
      return null;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Prompts the user to authenticate with their Android device credentials
  /// (PIN, pattern, password, or biometric) before a destructive action (H7).
  ///
  /// Fails closed (`cancelled`) on platform errors when the handler exists, and
  /// returns `unsupported` when no native handler is registered (non-Android
  /// only; on Android a missing handler fails closed as `cancelled`).
  Future<DeviceCredentialAuthResult> authenticateDeviceCredentials({
    required String title,
    required String reason,
  }) async {
    if (kIsWeb) {
      return DeviceCredentialAuthResult.unsupported;
    }
    try {
      final result = await _channel.invokeMethod<String>(
        authenticateDeviceCredentialsMethod,
        <String, Object>{
          'title': title,
          'reason': reason,
        },
      );
      return switch (result) {
        'authenticated' => DeviceCredentialAuthResult.authenticated,
        'noDeviceLock' => DeviceCredentialAuthResult.noDeviceLock,
        'cancelled' => DeviceCredentialAuthResult.cancelled,
        _ => DeviceCredentialAuthResult.cancelled,
      };
    } on MissingPluginException {
      // On Android the handler must exist (MainActivity); a missing handler
      // (e.g. a secondary engine) must not let a wipe skip authentication.
      return Platform.isAndroid
          ? DeviceCredentialAuthResult.cancelled
          : DeviceCredentialAuthResult.unsupported;
    } on PlatformException {
      return DeviceCredentialAuthResult.cancelled;
    }
  }
}
