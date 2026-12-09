import 'package:flutter/material.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';

/// Thrown when an automatic background side feature (such as Moments image
/// generation) is intentionally suppressed because Venice E2EE is active (UC1-4).
class PlaintextEgressBlockedException implements Exception {
  final String message;

  const PlaintextEgressBlockedException(this.message);

  @override
  String toString() => 'VenicePlaintextEgressBlockedException: $message';
}

/// Returns `true` when [rawUrl] targets a loopback endpoint (e.g. localhost /
/// 127.0.0.1 / ::1) that does not leave the device.
bool isLoopbackEndpointUrl(String? rawUrl) {
  final trimmed = rawUrl?.trim();
  if (trimmed == null || trimmed.isEmpty) return false;
  final uri = Uri.tryParse(trimmed);
  if (uri == null || uri.host.isEmpty) return false;
  return EndpointSecurityPolicy.isLoopbackHost(uri.host);
}

/// Returns `true` when the active chat provider is Venice AI (E2EE mode) (S11).
bool isE2eeProviderActive(LLMConfig config) => config.provider.isE2ee;

bool isVeniceE2eeActive(LLMConfig config) =>
    config.provider == LLMProvider.venice;

/// Returns `true` when automatic background plaintext egress (such as Moments
/// auto-image generation) must be suppressed because Venice E2EE is active and
/// the user did not explicitly allow plaintext egress for that run (S11).
bool shouldBlockAutomaticPlaintextEgress({
  required LLMConfig llmConfig,
  required bool userExplicitlyAllowedEgress,
}) {
  return isE2eeProviderActive(llmConfig) && !userExplicitlyAllowedEgress;
}

/// Builds a prominent amber warning banner disclosing that an opt-in side
/// feature sends text in plaintext outside the Venice TEE (S11).
Widget buildE2eeEgressWarningBanner({
  Key? key,
  required String featureName,
  String providerLabel = 'Venice',
  String? destinationLabel,
  EdgeInsetsGeometry margin = const EdgeInsets.only(bottom: 16),
}) {
  const warningColor = Color(0xFFF59E0B);
  final dest = destinationLabel?.trim();
  final destinationSuffix =
      (dest != null && dest.isNotEmpty) ? ' Destination: $dest.' : '';

  return Container(
    key: key ?? const Key('venice-egress-warning-banner'),
    margin: margin,
    padding: const EdgeInsets.all(12),
    decoration: BoxDecoration(
      color: warningColor.withValues(alpha: 0.14),
      borderRadius: BorderRadius.circular(12),
      border: Border.all(color: warningColor.withValues(alpha: 0.5)),
    ),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Icon(Icons.shield_outlined, color: warningColor, size: 20),
        const SizedBox(width: 10),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                '$providerLabel E2EE Plaintext Egress Warning',
                style: const TextStyle(
                  fontWeight: FontWeight.bold,
                  fontSize: 12,
                  color: warningColor,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                '$providerLabel E2EE is active for chat, but $featureName sends text '
                'in plaintext outside the $providerLabel TEE.$destinationSuffix',
                style: const TextStyle(
                  fontSize: 12,
                  color: AppTheme.textSecondary,
                  height: 1.35,
                ),
              ),
            ],
          ),
        ),
      ],
    ),
  );
}

/// Prompts the user to confirm before sending chat/scene-derived text to a
/// plaintext side feature while Venice E2EE is active (S11).
Future<bool> confirmE2eePlaintextEgress(
  BuildContext context, {
  required String featureName,
  String providerLabel = 'Venice',
  String? destinationLabel,
}) async {
  final dest = destinationLabel?.trim();
  final destinationLine =
      (dest != null && dest.isNotEmpty) ? '\n\nDestination: $dest' : '';

  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      key: const Key('venice-egress-confirm-dialog'),
      title: const Row(
        children: [
          Icon(Icons.warning_amber_rounded, color: Color(0xFFF59E0B)),
          SizedBox(width: 8),
          Expanded(child: Text('Plaintext Egress Warning')),
        ],
      ),
      content: Text(
        '$providerLabel E2EE is active for chat, but $featureName sends text in '
        'plaintext outside the $providerLabel TEE.$destinationLine\n\n'
        'Continue anyway?',
      ),
      actions: [
        TextButton(
          key: const Key('venice-egress-cancel-button'),
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('venice-egress-confirm-button'),
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: const Text('Send in Plaintext'),
        ),
      ],
    ),
  );
  return confirmed == true;
}

/// Formats a normalized `host` or `host:port` identifier suitable for
/// [LanHttpAllowlistStore.allowHost].
String formatLanHostPort(Uri uri, {String? normalizedHost}) {
  final host = (normalizedHost ?? uri.host).trim().toLowerCase();
  if (!uri.hasPort) return host;
  return host.contains(':') ? '[$host]:${uri.port}' : '$host:${uri.port}';
}

/// Shared S5 endpoint validator and per-host LAN cleartext HTTP opt-in dialog
/// used across AI, TTS, STT, Image Generation, and Vector Storage settings.
///
/// - Allows empty strings only when [allowEmpty] is `true` (meaning "use the
///   provider's built-in default endpoint").
/// - Blocks public `http://` and unsupported schemes and returns the validation
///   failure so the caller can display an inline error message.
/// - For private LAN numeric IP `http://` endpoints (`validation.canOptInLanHttp`),
///   shows an explicit confirmation dialog and, if confirmed, records the host
///   in [LanHttpAllowlistStore] before returning `allowed: true`.
Future<EndpointValidationResult> confirmAndValidateApiEndpoint(
  BuildContext context,
  String rawUrl, {
  bool allowEmpty = false,
  LanHttpAllowlistStore? allowlistStore,
}) async {
  final trimmed = rawUrl.trim();
  if (trimmed.isEmpty) {
    if (allowEmpty) {
      return const EndpointValidationResult(
        allowed: true,
        decision: EndpointCleartextDecision.allowedHttps,
      );
    }
    return const EndpointValidationResult(
      allowed: false,
      decision: EndpointCleartextDecision.invalidUrl,
      errorMessage: 'Endpoint URL cannot be empty.',
    );
  }

  final store = allowlistStore ?? LanHttpAllowlistStore.instance;
  final validation = EndpointSecurityPolicy.validateApiEndpointString(
    trimmed,
    allowedLanHttpHosts: store.allowedHosts,
  );
  if (validation.allowed) {
    return validation;
  }

  if (validation.canOptInLanHttp) {
    final uri = Uri.tryParse(trimmed);
    if (uri == null) return validation;
    final hostPort = formatLanHostPort(
      uri,
      normalizedHost: validation.normalizedHost,
    );
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        key: const Key('lan-http-opt-in-dialog'),
        title: const Row(
          children: [
            Icon(Icons.warning_amber_rounded, color: Color(0xFFF59E0B)),
            SizedBox(width: 8),
            Expanded(child: Text('Allow LAN HTTP Host?')),
          ],
        ),
        content: Text(
          'Allow cleartext HTTP to LAN host "$hostPort"?\n\n'
          'API keys and content sent over http:// are not encrypted with TLS. '
          'Only allow this host on a local network you trust.',
        ),
        actions: [
          TextButton(
            key: const Key('lan-http-opt-in-cancel'),
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const Key('lan-http-opt-in-confirm'),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: const Text('Allow LAN HTTP'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      final added = await store.allowHost(hostPort);
      if (added) {
        return EndpointSecurityPolicy.validateApiEndpointString(
          trimmed,
          allowedLanHttpHosts: store.allowedHosts,
        );
      }
    }
  }

  return validation;
}

typedef VenicePlaintextEgressBlockedException = PlaintextEgressBlockedException;

Widget buildVeniceEgressWarningBanner({
  Key? key,
  required String featureName,
  String? destinationLabel,
  EdgeInsetsGeometry margin = const EdgeInsets.only(bottom: 16),
}) =>
    buildE2eeEgressWarningBanner(
      key: key,
      featureName: featureName,
      destinationLabel: destinationLabel,
      margin: margin,
    );

Future<bool> confirmVenicePlaintextEgress(
  BuildContext context, {
  required String featureName,
  String? destinationLabel,
}) =>
    confirmE2eePlaintextEgress(
      context,
      featureName: featureName,
      destinationLabel: destinationLabel,
    );
