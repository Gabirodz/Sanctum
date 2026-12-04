import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Platform channel bridge for Android window security controls (`FLAG_SECURE`).
///
/// Calls fail soft and return `false` on non-Android platforms or in test
/// environments where no native channel handler is registered.
class AndroidSecurityChannel {
  /// Method channel name implemented on Android.
  static const String channelName = 'com.nativetavern/security';

  /// Method name used to toggle `WindowManager.LayoutParams.FLAG_SECURE`.
  static const String setFlagSecureMethod = 'setFlagSecure';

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
}
