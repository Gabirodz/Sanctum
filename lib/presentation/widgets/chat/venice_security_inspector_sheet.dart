import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:native_tavern/domain/services/venice/venice_tee_service.dart';
import 'package:native_tavern/presentation/providers/venice_security_providers.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';

VeniceTofuPinStatus _effectiveTofuStatus(VeniceConnectionSecurityState state) {
  if (state.tofuStatus != VeniceTofuPinStatus.none) {
    return state.tofuStatus;
  }
  return state.attestation?.tofuStatus ?? VeniceTofuPinStatus.none;
}

VeniceEnclaveMeasurements? _effectiveTofuPinned(
  VeniceConnectionSecurityState state,
) =>
    state.tofuPinnedMeasurements ?? state.attestation?.tofuPinnedMeasurements;

VeniceEnclaveMeasurements? _effectiveTofuObserved(
  VeniceConnectionSecurityState state,
) =>
    state.tofuObservedMeasurements ??
    state.attestation?.tofuObservedMeasurements;

/// Compact tappable pill displaying the live Venice E2EE / TEE security
/// posture in the ChatScreen AppBar or AI Config screen.
class VeniceSecurityBadge extends ConsumerWidget {
  final VoidCallback? onTap;
  final bool? isE2eeModelHint;

  const VeniceSecurityBadge({
    super.key = const Key('venice-security-badge'),
    this.onTap,
    this.isE2eeModelHint,
  });

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final securityState = ref.watch(veniceSecurityStateProvider);
    final presentation = _badgePresentation(securityState, isE2eeModelHint);

    return Tooltip(
      message: presentation.tooltip,
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          borderRadius: BorderRadius.circular(16),
          onTap: onTap,
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
            decoration: BoxDecoration(
              color: presentation.color.withValues(alpha: 0.16),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(
                color: presentation.color.withValues(alpha: 0.5),
                width: 1,
              ),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (securityState.status == VeniceSecurityStatus.verifying)
                  SizedBox(
                    width: 12,
                    height: 12,
                    child: CircularProgressIndicator(
                      strokeWidth: 1.8,
                      valueColor:
                          AlwaysStoppedAnimation<Color>(presentation.color),
                    ),
                  )
                else
                  Icon(
                    presentation.icon,
                    size: 14,
                    color: presentation.color,
                  ),
                const SizedBox(width: 4),
                Text(
                  presentation.label,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: presentation.color,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  _BadgePresentation _badgePresentation(
    VeniceConnectionSecurityState state,
    bool? e2eeHint,
  ) {
    final tofuStatus = _effectiveTofuStatus(state);

    // TOFU enclave code fingerprint change always takes highest visual priority.
    if (tofuStatus == VeniceTofuPinStatus.changed) {
      return const _BadgePresentation(
        label: 'Code Changed',
        tooltip:
            'ALERT: Venice enclave code fingerprint changed since first use (fail-closed) — tap to inspect',
        color: Color(0xFFEF4444),
        icon: Icons.gpp_bad,
      );
    }

    // Response signature failure always takes high visual priority.
    if (state.signatureStatus == VeniceSignatureStatus.failed) {
      return const _BadgePresentation(
        label: 'Signature Failed',
        tooltip:
            'Venice response EIP-191 signature verification failed — tap for details',
        color: Color(0xFFEF4444),
        icon: Icons.gpp_bad,
      );
    }

    // The enclave signed hashes that Venice's proxy reports but that cannot be
    // recomputed locally, so the signature does not bind this reply's content.
    if (_isContentUnboundSignature(state)) {
      return const _BadgePresentation(
        label: 'Signed (Unbound)',
        tooltip:
            'Enclave signature verified, but it covers provider-reported hashes '
            'that cannot be matched to this reply locally — tap for details',
        color: Color(0xFFF59E0B),
        icon: Icons.warning_amber_rounded,
      );
    }

    if (state.status == VeniceSecurityStatus.e2eeUnverifiedResponse ||
        state.signatureStatus == VeniceSignatureStatus.unverified ||
        (state.signatureStatus == VeniceSignatureStatus.error &&
            (state.status == VeniceSecurityStatus.e2eeVerified ||
                state.status == VeniceSecurityStatus.e2eeActive)) ||
        (state.lastRequestId != null &&
            state.signatureStatus != VeniceSignatureStatus.verified &&
            (state.status == VeniceSecurityStatus.e2eeVerified ||
                state.status == VeniceSecurityStatus.e2eeActive))) {
      return const _BadgePresentation(
        label: 'Unverified Response',
        tooltip:
            'Venice response signature has not been verified — tap to inspect or verify',
        color: Color(0xFFF59E0B),
        icon: Icons.warning_amber_rounded,
      );
    }

    switch (state.status) {
      case VeniceSecurityStatus.e2eeVerified:
        if (state.trustLevel ==
            VeniceAttestationTrustLevel.locallyVerifiedChain) {
          final pinned = state.attestation?.measurementsPinnedAndVerified == true;
          if (pinned) {
            return const _BadgePresentation(
              label: 'E2EE Verified',
              tooltip:
                  'Venice E2EE Verified (Intel PCK chain & pinned enclave measurements verified locally) — tap to inspect',
              color: Color(0xFF22C55E),
              icon: Icons.verified_user,
            );
          }
          if (tofuStatus == VeniceTofuPinStatus.firstUsePinned ||
              tofuStatus == VeniceTofuPinStatus.matched) {
            return const _BadgePresentation(
              label: 'TDX Attested (TOFU)',
              tooltip:
                  'Genuine Intel TDX hardware verified locally and enclave code fingerprint remembered via TOFU (vendor allowlist not pinned) — tap to inspect',
              color: Color(0xFF38BDF8),
              icon: Icons.verified_user_outlined,
            );
          }
          return const _BadgePresentation(
            label: 'TDX Attested',
            tooltip:
                'Genuine Intel TDX hardware verified locally, but Venice enclave code identity (MRTD/RTMR) is NOT pinned — tap to inspect',
            color: Color(0xFF38BDF8),
            icon: Icons.verified_user_outlined,
          );
        }
        return const _BadgePresentation(
          label: 'E2EE Active',
          tooltip:
              'Venice E2EE Active — ${VeniceTeeService.unchainedAttestationScopeNote}',
          color: Color(0xFF38BDF8),
          icon: Icons.lock,
        );
      case VeniceSecurityStatus.e2eeActive:
        return const _BadgePresentation(
          label: 'E2EE Active',
          tooltip:
              'Venice E2EE Active — ${VeniceTeeService.unchainedAttestationScopeNote}',
          color: Color(0xFF38BDF8),
          icon: Icons.lock,
        );
      case VeniceSecurityStatus.e2eeUnverifiedResponse:
        return const _BadgePresentation(
          label: 'Unverified Response',
          tooltip:
              'Venice response signature has not been verified — tap to inspect or verify',
          color: Color(0xFFF59E0B),
          icon: Icons.warning_amber_rounded,
        );
      case VeniceSecurityStatus.verifying:
        return const _BadgePresentation(
          label: 'Verifying',
          tooltip: 'Verifying Venice TEE enclave attestation...',
          color: Color(0xFFF59E0B),
          icon: Icons.sync,
        );
      case VeniceSecurityStatus.teeOnlyPlaintext:
        return const _BadgePresentation(
          label: 'TEE',
          tooltip: 'TEE Only (Plaintext) — tap to inspect Venice security',
          color: Color(0xFFF59E0B),
          icon: Icons.shield_outlined,
        );
      case VeniceSecurityStatus.failed:
        return const _BadgePresentation(
          label: 'E2EE Failed',
          tooltip:
              'Venice E2EE verification failed (fail-closed) — tap for details',
          color: Color(0xFFEF4444),
          icon: Icons.gpp_bad,
        );
      case VeniceSecurityStatus.standardTls:
        return const _BadgePresentation(
          label: 'TLS',
          tooltip: 'Standard TLS — tap to inspect Venice security',
          color: Color(0xFF9CA3AF),
          icon: Icons.lock_outline,
        );
      case VeniceSecurityStatus.inactive:
        final looksE2ee = e2eeHint ??
            (state.modelCapabilities?.supportsE2EE == true ||
                (state.modelId?.toLowerCase().contains('e2ee') ?? false));
        if (looksE2ee) {
          return const _BadgePresentation(
            label: 'E2EE',
            tooltip:
                'Venice E2EE not yet attested — tap to verify enclave security',
            color: Color(0xFFF59E0B),
            icon: Icons.shield_outlined,
          );
        }
        return const _BadgePresentation(
          label: 'TLS',
          tooltip: 'Venice AI — tap to inspect enclave security',
          color: Color(0xFF9CA3AF),
          icon: Icons.lock_outline,
        );
    }
  }
}

class _BadgePresentation {
  final String label;
  final String tooltip;
  final Color color;
  final IconData icon;

  const _BadgePresentation({
    required this.label,
    required this.tooltip,
    required this.color,
    required this.icon,
  });
}

enum _ChecklistItemStatus { pass, warn, fail, pending }

/// Modal bottom sheet showing live Venice AI E2EE / TEE cryptographic evidence,
/// an honest local verification checklist, manual verification controls, and
/// explicit privacy boundary disclosures.
class VeniceSecurityInspectorSheet extends ConsumerWidget {
  const VeniceSecurityInspectorSheet({super.key});

  static Future<void> show(BuildContext context) {
    return showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Theme.of(context).scaffoldBackgroundColor,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (_) => const VeniceSecurityInspectorSheet(),
    );
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final securityState = ref.watch(veniceSecurityStateProvider);
    final actions = ref.watch(veniceSecurityControllerProvider);
    final capabilitiesMap = ref.watch(veniceModelCapabilitiesProvider);
    final config = ref.watch(veniceActiveLlmConfigProvider);

    final effectiveModelId = securityState.modelId ?? config.model;
    final cap =
        securityState.modelCapabilities ?? capabilitiesMap[effectiveModelId];
    final att = securityState.attestation;
    final quote = att?.parsedTdxQuote;
    final sig = securityState.lastSignatureVerification;
    final nras = securityState.nrasResult;
    final tofuStatus = _effectiveTofuStatus(securityState);
    final tofuPinned = _effectiveTofuPinned(securityState);
    final tofuObserved = _effectiveTofuObserved(securityState);

    // The Venice provider is E2EE-only (always strict, no plaintext path).
    final isE2eeConfigured = config.provider == LLMProvider.venice;

    final banner = _buildBannerInfo(
      securityState,
      isE2eeConfigured: isE2eeConfigured,
    );

    final derivedSigningAddress = (att?.signingKey != null
            ? VeniceE2eeCrypto.deriveSigningAddressFromKey(att!.signingKey!)
            : null) ??
        att?.signingAddress;

    // 1. Model capability catalog check.
    final check1Status = cap == null
        ? _ChecklistItemStatus.pending
        : (cap.supportsE2EE && cap.supportsTeeAttestation
            ? _ChecklistItemStatus.pass
            : _ChecklistItemStatus.fail);

    // 2. Local client nonce binding in TDX REPORTDATA[32..64].
    final localNonceBound = att != null &&
        att.clientNonce.isNotEmpty &&
        att.nonce.toLowerCase() == att.clientNonce.toLowerCase() &&
        (att.nonceBoundLocally ||
            (quote != null &&
                VeniceE2eeCrypto.verifyNonceBinding(
                  att.clientNonce,
                  quote.reportData,
                )));
    final check2Status = att == null
        ? _ChecklistItemStatus.pending
        : (localNonceBound
            ? _ChecklistItemStatus.pass
            : _ChecklistItemStatus.fail);

    // 3. Intel TDX quote local parse + quote ECDSA P-256 signature.
    final check3Status = att == null
        ? _ChecklistItemStatus.pending
        : (quote != null &&
                quote.teeType == VeniceTeeService.tdxTeeType &&
                (quote.version == 4 || quote.version == 5) &&
                quote.hasQuoteSignature &&
                quote.tdxQuoteSignatureVerified == true
            ? _ChecklistItemStatus.pass
            : _ChecklistItemStatus.fail);

    // 4. Intel PCK certificate chain & QE report binding.
    final _ChecklistItemStatus check4ChainStatus;
    if (att == null) {
      check4ChainStatus = _ChecklistItemStatus.pending;
    } else if (quote?.qeReportBindingVerified == false ||
        quote?.qeReportSignatureVerified == false ||
        quote?.certChainSignatureInvalid == true ||
        quote?.pckCertChainVerified == false) {
      check4ChainStatus = _ChecklistItemStatus.fail;
    } else if (att.pckCertChainVerified &&
        att.qeReportBindingVerified &&
        att.tdxQuoteSignatureVerified) {
      check4ChainStatus = _ChecklistItemStatus.pass;
    } else {
      check4ChainStatus = _ChecklistItemStatus.warn;
    }

    // 4b. Enclave code measurements (MRTD/RTMR) vendor allowlist pinning (R2).
    final _ChecklistItemStatus check4bMeasurementPinStatus;
    if (att == null) {
      check4bMeasurementPinStatus = _ChecklistItemStatus.pending;
    } else if (att.measurementsPinnedAndVerified) {
      check4bMeasurementPinStatus = _ChecklistItemStatus.pass;
    } else if (att.policyFailures.any(
      (f) => f.contains('MRTD/RTMR') || f.contains('measurement pinning'),
    )) {
      check4bMeasurementPinStatus = _ChecklistItemStatus.fail;
    } else {
      check4bMeasurementPinStatus = _ChecklistItemStatus.warn;
    }

    // 4c. Enclave code fingerprint (TOFU) (S6).
    final check4cTofuStatus = switch (tofuStatus) {
      VeniceTofuPinStatus.changed => _ChecklistItemStatus.fail,
      VeniceTofuPinStatus.matched ||
      VeniceTofuPinStatus.firstUsePinned =>
        _ChecklistItemStatus.pass,
      VeniceTofuPinStatus.none => _ChecklistItemStatus.pending,
    };

    // 4d. Intel PCS PCK & Root CA CRL revocation check (H1 / R2 / S6).
    final _ChecklistItemStatus check4dCrlStatus;
    if (att == null || att.intelCrlChecked == null) {
      check4dCrlStatus = _ChecklistItemStatus.pending;
    } else if (att.intelCrlChecked == true) {
      check4dCrlStatus = _ChecklistItemStatus.pass;
    } else {
      check4dCrlStatus = _ChecklistItemStatus.fail;
    }

    // 5. Enclave debug mode disabled.
    final check5DebugStatus = quote == null
        ? _ChecklistItemStatus.pending
        : (!quote.isDebugMode
            ? _ChecklistItemStatus.pass
            : _ChecklistItemStatus.fail);

    // 6. Local signing key binding in REPORTDATA[0..20] & zero padding [20..32] (T-6).
    final localKeyBound = att != null &&
        (att.keyBoundLocally ||
            (att.signingKey != null &&
                quote != null &&
                VeniceE2eeCrypto.verifyKeyBinding(
                  att.signingKey!,
                  quote.reportData,
                ) &&
                VeniceTeeService.hasZeroReportDataPadding(quote.reportData)));
    final check6KeyStatus = att == null
        ? _ChecklistItemStatus.pending
        : (localKeyBound
            ? _ChecklistItemStatus.pass
            : _ChecklistItemStatus.fail);

    // 7. Ephemeral secp256k1 ECDH + HKDF-SHA256 + AES-256-GCM transport.
    final check7CryptoStatus = switch (securityState.status) {
      VeniceSecurityStatus.e2eeVerified ||
      VeniceSecurityStatus.e2eeActive ||
      VeniceSecurityStatus.e2eeUnverifiedResponse =>
        _ChecklistItemStatus.pass,
      VeniceSecurityStatus.failed => _ChecklistItemStatus.fail,
      _ => _ChecklistItemStatus.pending,
    };

    // 8. Last response EIP-191 ECDSA signature verification.
    final check8SigStatus = switch (securityState.signatureStatus) {
      VeniceSignatureStatus.verified => sig != null && !sig.hashesVerifiedLocally
          ? _ChecklistItemStatus.warn
          : _ChecklistItemStatus.pass,
      VeniceSignatureStatus.failed => _ChecklistItemStatus.fail,
      VeniceSignatureStatus.error ||
      VeniceSignatureStatus.unverified =>
        _ChecklistItemStatus.warn,
      VeniceSignatureStatus.none => sig == null
          ? _ChecklistItemStatus.pending
          : (sig.verified
              ? (sig.hashesVerifiedLocally
                  ? _ChecklistItemStatus.pass
                  : _ChecklistItemStatus.warn)
              : _ChecklistItemStatus.fail),
    };

    // 9. NVIDIA GPU NRAS remote attestation (JWKS + client nonce).
    final check9NrasStatus = nras == null
        ? _ChecklistItemStatus.pending
        : (nras.verified
            ? _ChecklistItemStatus.pass
            : _ChecklistItemStatus.fail);

    return DraggableScrollableSheet(
      initialChildSize: 0.78,
      minChildSize: 0.45,
      maxChildSize: 0.95,
      expand: false,
      builder: (context, scrollController) => SafeArea(
        child: Column(
          children: [
            // Drag handle & title bar
            Padding(
              padding: const EdgeInsets.only(top: 10, bottom: 4),
              child: Container(
                width: 40,
                height: 4,
                decoration: BoxDecoration(
                  color: AppTheme.textMuted.withValues(alpha: 0.45),
                  borderRadius: BorderRadius.circular(2),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 6, 12, 8),
              child: Row(
                children: [
                  const Icon(
                    Icons.verified_user_outlined,
                    color: AppTheme.accentColor,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      'Venice Enclave Security',
                      style: Theme.of(context).textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.bold,
                          ),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close),
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                ],
              ),
            ),
            const Divider(height: 1),
            Expanded(
              child: ListView(
                controller: scrollController,
                padding: const EdgeInsets.fromLTRB(16, 16, 16, 24),
                children: [
                  // Top Status Banner
                  _StatusBanner(
                    key: const Key('venice-security-status-banner'),
                    title: banner.title,
                    subtitle: banner.subtitle,
                    color: banner.color,
                    icon: banner.icon,
                    isLoading:
                        securityState.status == VeniceSecurityStatus.verifying,
                  ),
                  if (tofuStatus == VeniceTofuPinStatus.changed &&
                      tofuObserved != null) ...[
                    const SizedBox(height: 12),
                    _TofuChangedAlertCard(
                      key: const Key('venice-tofu-changed-alert-card'),
                      pinned: tofuPinned,
                      observed: tofuObserved,
                      isAccepting: actions.isAcceptingFingerprint,
                      onAcceptPressed: () => _confirmAcceptChangedFingerprint(
                        context,
                        ref,
                        modelId: effectiveModelId,
                        pinned: tofuPinned,
                        observed: tofuObserved,
                      ),
                    ),
                  ],
                  if (securityState.hasUnverifiedReasoning) ...[
                    const SizedBox(height: 12),
                    _WarningBannerCard(
                      key: const Key('venice-unverified-reasoning-warning'),
                      title: 'Reasoning Tokens Not Covered by Signature',
                      message: sig != null && !sig.hashesVerifiedLocally
                          ? 'Model reasoning tokens were decrypted via AES-256-GCM, '
                              'but Venice\'s /tee/signature uses proxy-reported hashes '
                              'that cannot be independently recomputed for answer or reasoning tokens.'
                          : 'Model reasoning tokens were decrypted via AES-256-GCM, '
                              'but Venice\'s /tee/signature verified the answer content '
                              'only and did not cryptographically cover the reasoning tokens.',
                    ),
                  ],
                  if (!securityState.hasUnverifiedReasoning &&
                      sig != null &&
                      sig.verified &&
                      !sig.hashesVerifiedLocally) ...[
                    const SizedBox(height: 12),
                    const _WarningBannerCard(
                      key: Key('venice-unbound-content-warning'),
                      title: 'Reply Content Not Bound by Signature',
                      message:
                          'The reply was decrypted via AES-256-GCM and the attested '
                          'enclave signed this request, but Venice\'s /tee/signature '
                          'uses proxy-reported hashes that cannot be recomputed '
                          'from the reply you received.',
                    ),
                  ],
                  if (securityState.hasPlaintextAssistantHistory) ...[
                    const SizedBox(height: 12),
                    const _WarningBannerCard(
                      key: Key('venice-plaintext-history-warning'),
                      title: 'Plaintext Assistant History Warning',
                      message:
                          'Prior assistant turns were sent unencrypted per Venice\'s protocol because "Zero-Plaintext History (Fold Assistant Turns)" is turned off in AI Config.',
                    ),
                  ],
                  if (securityState.signatureStatus ==
                          VeniceSignatureStatus.error &&
                      sig != null) ...[
                    const SizedBox(height: 12),
                    _WarningBannerCard(
                      key: const Key('venice-signature-warning-card'),
                      title: 'Response Signature Check Incomplete',
                      message: sig.error ??
                          'Could not fetch /tee/signature from Venice. Tap "Verify Last Signature" to retry.',
                    ),
                  ],
                  if (att != null && att.policyFailures.isNotEmpty) ...[
                    const SizedBox(height: 12),
                    _PolicyFailureCard(failures: att.policyFailures),
                  ],
                  if (actions.lastActionError != null) ...[
                    const SizedBox(height: 12),
                    _PolicyFailureCard(
                      failures: <String>[actions.lastActionError!],
                    ),
                  ],
                  const SizedBox(height: 16),

                  // Action Buttons
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      _ActionButton(
                        key: const Key('venice-reverify-enclave-button'),
                        icon: Icons.security_update_good,
                        label: 'Re-verify Enclave',
                        isLoading: actions.isVerifyingEnclave,
                        onPressed: actions.isVerifyingEnclave
                            ? null
                            : () => ref
                                .read(veniceSecurityControllerProvider.notifier)
                                .reverifyEnclave(),
                      ),
                      _ActionButton(
                        key: const Key('venice-verify-signature-button'),
                        icon: Icons.draw_outlined,
                        label: 'Verify Last Signature',
                        isLoading: actions.isVerifyingSignature,
                        onPressed: actions.isVerifyingSignature
                            ? null
                            : () => ref
                                .read(veniceSecurityControllerProvider.notifier)
                                .verifyLastSignature(),
                      ),
                      _ActionButton(
                        key: const Key('venice-verify-nras-button'),
                        icon: Icons.memory,
                        label: 'Verify GPU via NVIDIA NRAS',
                        isLoading: actions.isVerifyingNras,
                        onPressed: actions.isVerifyingNras
                            ? null
                            : () => ref
                                .read(veniceSecurityControllerProvider.notifier)
                                .verifyNvidiaNras(),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),

                  // Cryptographic Verification Checklist
                  Text(
                    'Cryptographic Verification Checklist',
                    style: Theme.of(context).textTheme.titleSmall?.copyWith(
                          color: AppTheme.accentColor,
                          fontWeight: FontWeight.bold,
                        ),
                  ),
                  const SizedBox(height: 8),
                  Card(
                    margin: EdgeInsets.zero,
                    child: Column(
                      children: [
                        _ChecklistRow(
                          status: check1Status,
                          title:
                              'Model advertises supportsE2EE & supportsTeeAttestation',
                          subtitle: cap == null
                              ? 'Pending model capability catalog check'
                              : 'supportsE2EE: ${cap.supportsE2EE}, supportsTeeAttestation: ${cap.supportsTeeAttestation}',
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check2Status,
                          title:
                              'Fresh 32-byte client nonce bound in TDX REPORTDATA[32..64]',
                          subtitle: att == null
                              ? 'Pending remote attestation'
                              : (check2Status == _ChecklistItemStatus.pass
                                  ? 'Locally bound via ${att.nonceBindingMethod} (${att.clientNonce.substring(0, att.clientNonce.length.clamp(0, 12))}...)'
                                  : 'Client nonce missing or not locally bound in REPORTDATA[32..64]'),
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check3Status,
                          title:
                              'Intel TDX quote (v4/v5) parsed locally (teeType == 0x81)',
                          subtitle: quote == null
                              ? (att == null
                                  ? 'Pending Intel TDX quote'
                                  : 'Quote missing or failed client-side parse')
                              : (quote.tdxQuoteSignatureVerified == true
                                  ? 'TDX v${quote.version} parsed & P-256 quote ECDSA signature verified locally'
                                  : quote.tdxQuoteSignatureVerified == false
                                      ? (quote.cryptoVerificationError ??
                                          'TDX quote ECDSA P-256 signature invalid')
                                      : 'TDX v${quote.version} quote parsed (teeType 0x${quote.teeType.toRadixString(16)}; no embedded quote signature)'),
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check4ChainStatus,
                          title:
                              'Intel PCK certificate chain & QE report binding',
                          subtitle: switch (check4ChainStatus) {
                            _ChecklistItemStatus.pending =>
                              'Pending Intel TDX quote inspection',
                            _ChecklistItemStatus.pass =>
                              att?.qeIdentityVerified == true
                                  ? 'QE report binding, Intel TD_QE identity, & X.509 PCK chain verified to pinned Intel Root CA'
                                  : 'QE report binding & X.509 PCK chain verified to pinned Intel Root CA',
                            _ChecklistItemStatus.fail =>
                              quote?.cryptoVerificationError ??
                                  'QE report binding or PCK certificate chain verification failed',
                            _ChecklistItemStatus.warn =>
                              VeniceTeeService.unchainedAttestationScopeNote,
                          },
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check4bMeasurementPinStatus,
                          title:
                              'Enclave code measurements (MRTD/RTMR) pinned',
                          subtitle: switch (check4bMeasurementPinStatus) {
                            _ChecklistItemStatus.pending =>
                              'Pending Intel TDX quote inspection',
                            _ChecklistItemStatus.pass =>
                              'TDX MRTD/RTMR measurements matched configured Venice allowlist',
                            _ChecklistItemStatus.fail =>
                              'TDX MRTD/RTMR measurements did not match the configured allowlist',
                            _ChecklistItemStatus.warn =>
                              'Not configured — proves genuine Intel TDX hardware only, NOT Venice\'s specific code identity',
                          },
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check4cTofuStatus,
                          title: 'Enclave code fingerprint (TOFU)',
                          subtitle: switch (tofuStatus) {
                            VeniceTofuPinStatus.changed =>
                              'ALERT: Enclave code changed! Remembered ${tofuPinned?.shortFingerprint ?? 'n/a'} -> Observed ${tofuObserved?.shortFingerprint ?? 'n/a'}',
                            VeniceTofuPinStatus.matched =>
                              'Matches remembered fingerprint (${tofuObserved?.shortFingerprint ?? tofuPinned?.shortFingerprint ?? ''})',
                            VeniceTofuPinStatus.firstUsePinned =>
                              'First-use pinned (${tofuObserved?.shortFingerprint ?? tofuPinned?.shortFingerprint ?? ''}) — future changes will alert and block',
                            VeniceTofuPinStatus.none =>
                              'Pending Intel TDX quote inspection',
                          },
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check4dCrlStatus,
                          title: 'Intel PCK & Root CA revocation (CRL)',
                          subtitle: switch (check4dCrlStatus) {
                            _ChecklistItemStatus.pending =>
                              'Pending Intel PCS CRL check',
                            _ChecklistItemStatus.pass =>
                              'PCK (${att?.intelCrlCaType ?? 'intel'}) & Intel Root CA CRLs verified locally'
                                  '${att?.intelCrlFromCache == true ? ' (cached)' : ''}'
                                  '${att?.intelCrlNextUpdate != null ? '; valid until ${att!.intelCrlNextUpdate!.toUtc().toIso8601String()}' : ''}',
                            _ChecklistItemStatus.fail =>
                              'Certificate revoked or Intel PCS CRL check failed (fail-closed)',
                            _ChecklistItemStatus.warn =>
                              'Intel PCS CRL check incomplete',
                          },
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check5DebugStatus,
                          title:
                              'Enclave debug mode disabled (tdAttributes & 0x01 == 0)',
                          subtitle: quote == null
                              ? 'Pending TDX quote'
                              : (!quote.isDebugMode
                                  ? 'Production confidential TD (tdAttributes ${quote.tdAttributes})'
                                  : 'TDX debug mode bit is set — untrusted enclave'),
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check6KeyStatus,
                          title:
                              'Signing public key bound to TDX REPORTDATA (local Keccak-256 match)',
                          subtitle: att == null
                              ? 'Pending enclave key binding check'
                              : (check6KeyStatus == _ChecklistItemStatus.pass
                                  ? 'Keccak-256(signing_key) matches REPORTDATA[0..20]'
                                  : 'Signing key does not match TDX REPORTDATA binding'),
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check7CryptoStatus,
                          title:
                              'Ephemeral secp256k1 ECDH + HKDF-SHA256 + AES-256-GCM active',
                          subtitle: securityState.encryptedChunksDecrypted > 0
                              ? '${securityState.encryptedChunksDecrypted} encrypted chunks decrypted${securityState.hasPlaintextAssistantHistory ? ' (prior assistant turns unencrypted)' : ' (zero-plaintext history)'}'
                              : 'Per-request ephemeral keypair zeroed in memory after stream',
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check8SigStatus,
                          title:
                              'Last response EIP-191 ECDSA signature verified against signing_address',
                          subtitle: sig == null
                              ? (securityState.lastRequestId != null
                                  ? 'Tap "Verify Last Signature" to verify ${securityState.lastRequestId}'
                                  : 'Awaiting an E2EE completion')
                              : (sig.verified
                                  ? 'Verified signer ${sig.recoveredAddress ?? ''} for ${sig.requestId}'
                                      '${!sig.hashesVerifiedLocally ? ' (provider-reported hashes — Venice proxy rewrites outer envelope)' : ''}'
                                      '${securityState.hasUnverifiedReasoning && sig.hashesVerifiedLocally ? ' (answer content verified; reasoning tokens not covered)' : ''}'
                                  : sig.error ??
                                      'Signature verification failed'),
                        ),
                        const Divider(height: 1),
                        _ChecklistRow(
                          status: check9NrasStatus,
                          title:
                              'NVIDIA GPU NRAS attestation (optional — unbound)',
                          subtitle: nras == null
                              ? 'Optional manual check via NVIDIA NRAS JWKS (unpinned; not bound to CPU TDX quote or E2EE signing key)'
                              : (nras.verified
                                  ? 'Optional NVIDIA NRAS JWKS & nonce check passed${nras.gpuArch != null ? ' (${nras.gpuArch})' : ''} — note: unpinned JWKS and not bound to CPU TDX quote or E2EE key'
                                  : nras.error ??
                                      'NVIDIA NRAS attestation did not pass'),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),

                  // Expandable Technical Evidence
                  Card(
                    margin: EdgeInsets.zero,
                    child: ExpansionTile(
                      key: const Key('venice-technical-evidence-tile'),
                      leading: const Icon(Icons.fingerprint),
                      title: const Text(
                        'Technical Evidence',
                        style: TextStyle(fontWeight: FontWeight.w600),
                      ),
                      subtitle: const Text(
                        'Tap any value to copy hardware measurements & keys',
                        style: TextStyle(fontSize: 12),
                      ),
                      children: [
                        _EvidenceRow(
                          label: 'Local Trust Tier',
                          value: securityState.trustLevel.name,
                        ),
                        _EvidenceRow(
                          label: 'Local Nonce Binding',
                          value: att != null
                              ? '${att.nonceBoundLocally ? 'bound' : 'unbound'} (${att.nonceBindingMethod})'
                              : null,
                        ),
                        _EvidenceRow(
                          label: 'TDX Quote ECDSA',
                          value: quote == null
                              ? null
                              : (quote.tdxQuoteSignatureVerified == true
                                  ? 'Verified locally (P-256)'
                                  : quote.tdxQuoteSignatureVerified == false
                                      ? 'Failed'
                                      : 'Not present'),
                        ),
                        _EvidenceRow(
                          label: 'QE Report & PCK Chain',
                          value: quote == null
                              ? null
                              : 'QE binding: ${quote.qeReportBindingVerified ?? 'n/a'}, '
                                  'PCK chain: ${quote.pckCertChainVerified ?? 'n/a'}',
                        ),
                        if (quote?.rootCaFingerprint != null)
                          _EvidenceRow(
                            label: 'PCK Root CA SHA-256',
                            value: quote!.rootCaFingerprint,
                          ),
                        if (quote?.qeMrSigner != null)
                          _EvidenceRow(
                            label: 'QE MRSIGNER',
                            value: quote!.qeMrSigner,
                          ),
                        if (quote?.qeIsvProdId != null ||
                            quote?.qeIsvSvn != null)
                          _EvidenceRow(
                            label: 'QE Identity (ISVPRODID / ISVSVN)',
                            value:
                                'ISVPRODID=${quote?.qeIsvProdId ?? 'n/a'}, '
                                'ISVSVN=${quote?.qeIsvSvn ?? 'n/a'} '
                                '(latest Intel TD_QE: ${VeniceTeeService.intelTdxQeLatestIsvSvn})',
                          ),
                        if (att?.intelCrlNextUpdate != null)
                          _EvidenceRow(
                            label: 'Intel CRL Valid Until',
                            value:
                                '${att!.intelCrlNextUpdate!.toUtc().toIso8601String()}'
                                '${att.intelCrlCaType != null ? ' (${att.intelCrlCaType})' : ''}',
                          ),
                        _EvidenceRow(
                          label: 'TOFU Pin Status',
                          value: tofuStatus.name,
                        ),
                        if (tofuObserved != null)
                          _EvidenceRow(
                            label: 'Enclave Fingerprint (SHA-256)',
                            value: tofuObserved.fingerprint,
                          ),
                        if (tofuPinned != null &&
                            tofuStatus == VeniceTofuPinStatus.changed)
                          _EvidenceRow(
                            label: 'Remembered Fingerprint (SHA-256)',
                            value: tofuPinned.fingerprint,
                          ),
                        _EvidenceRow(
                          label: 'TEE Provider',
                          value: att?.teeProvider,
                        ),
                        _EvidenceRow(
                          label: 'Model ID',
                          value: effectiveModelId.isNotEmpty
                              ? effectiveModelId
                              : null,
                        ),
                        _EvidenceRow(
                          label: 'TDX Version',
                          value: quote != null
                              ? 'v${quote.version} (teeType 0x${quote.teeType.toRadixString(16)})'
                              : null,
                        ),
                        _EvidenceRow(label: 'MRTD', value: quote?.mrtd),
                        _EvidenceRow(label: 'RTMR0', value: quote?.rtmr0),
                        _EvidenceRow(label: 'RTMR1', value: quote?.rtmr1),
                        _EvidenceRow(label: 'RTMR2', value: quote?.rtmr2),
                        _EvidenceRow(label: 'RTMR3', value: quote?.rtmr3),
                        _EvidenceRow(
                          label: 'Signing Address',
                          value: derivedSigningAddress,
                        ),
                        _EvidenceRow(
                          label: 'Signing Key',
                          value: att?.signingKey,
                        ),
                        _EvidenceRow(
                          label: 'Last Request ID',
                          value: securityState.lastRequestId,
                        ),
                        _EvidenceRow(
                          label: 'Last Verified At',
                          value: att?.fetchedAt.toUtc().toIso8601String(),
                        ),
                        if (att?.serverVerification != null)
                          _EvidenceRow(
                            label: 'Server Self-Report (informational)',
                            value:
                                'tdx=${att!.serverVerification!.tdxValid}, '
                                'nvidia=${att.serverVerification!.nvidiaValid}, '
                                'nonceBound=${att.serverVerification!.nonceBound}',
                          ),
                        if (nras?.rawSummary != null)
                          _EvidenceRow(
                            label: 'NVIDIA NRAS Summary',
                            value: nras!.rawSummary,
                          ),
                        const SizedBox(height: 8),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),

                  // Explicit Privacy Boundary Note
                  Container(
                    key: const Key('venice-privacy-boundary-note'),
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: AppTheme.darkCard.withValues(alpha: 0.7),
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(
                        color: AppTheme.accentColor.withValues(alpha: 0.35),
                      ),
                    ),
                    child: const Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Icon(
                              Icons.info_outline,
                              size: 18,
                              color: AppTheme.accentColor,
                            ),
                            SizedBox(width: 8),
                            Text(
                              'Privacy Boundary & Attestation Scope',
                              style: TextStyle(
                                fontWeight: FontWeight.bold,
                                fontSize: 13,
                              ),
                            ),
                          ],
                        ),
                        SizedBox(height: 8),
                        Text(
                          'Venice AI infrastructure still observes routing metadata '
                          '(account/API key, requested model ID, timestamps, token counts, '
                          'and encrypted payload lengths). Prior assistant turns are '
                          'always folded into encrypted context so 100% '
                          'of message content on the wire is AES-256-GCM ciphertext. '
                          'Native tool calling and multimodal attachments are blocked in '
                          'E2EE mode. Enclave code measurements (MRTD/RTMR) are remembered '
                          'on first use (TOFU) and any change blocks requests with an alert; '
                          'unless vendor MRTD/RTMR allowlist pins are configured, '
                          'local TDX verification proves genuine Intel TDX hardware and '
                          'Intel TD_QE identity — NOT Venice\'s published reference code — '
                          'and Intel PCK & Root CA CRL revocation lists are verified locally '
                          'and cached in the vault until nextUpdate (online Intel TCB-info '
                          'collateral is not fetched). '
                          'NVIDIA GPU NRAS is an optional manual '
                          'check using an unpinned HTTPS JWKS and is not cryptographically '
                          'bound to the Intel TDX quote or E2EE signing key.',
                          style: TextStyle(
                            fontSize: 12,
                            color: AppTheme.textSecondary,
                            height: 1.4,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _confirmAcceptChangedFingerprint(
    BuildContext context,
    WidgetRef ref, {
    required String modelId,
    required VeniceEnclaveMeasurements? pinned,
    required VeniceEnclaveMeasurements observed,
  }) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Row(
          children: [
            Icon(Icons.warning_amber_rounded, color: Color(0xFFEF4444)),
            SizedBox(width: 8),
            Expanded(child: Text('Accept New Enclave Fingerprint?')),
          ],
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'The Intel TDX code measurements for "$modelId" changed since first use. '
              'Only accept this new fingerprint if you verified that Venice rolled out '
              'a legitimate model or enclave update.',
              style: const TextStyle(fontSize: 13),
            ),
            const SizedBox(height: 12),
            if (pinned != null)
              Text(
                'Remembered: ${pinned.shortFingerprint}',
                style: const TextStyle(
                  fontSize: 11,
                  fontFamily: 'monospace',
                  color: AppTheme.textSecondary,
                ),
              ),
            const SizedBox(height: 4),
            Text(
              'Observed:   ${observed.shortFingerprint}',
              style: const TextStyle(
                fontSize: 11,
                fontFamily: 'monospace',
                color: Color(0xFFEF4444),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const Key('venice-confirm-accept-tofu-button'),
            style: FilledButton.styleFrom(
              backgroundColor: const Color(0xFFEF4444),
            ),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: const Text('Accept New Fingerprint'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await ref
          .read(veniceSecurityControllerProvider.notifier)
          .acceptChangedFingerprint();
    }
  }

  _BannerInfo _buildBannerInfo(
    VeniceConnectionSecurityState state, {
    required bool isE2eeConfigured,
  }) {
    final tofuStatus = _effectiveTofuStatus(state);

    if (tofuStatus == VeniceTofuPinStatus.changed) {
      return _BannerInfo(
        title: 'Enclave Code Changed',
        subtitle: state.errorMessage ??
            'The Venice enclave code fingerprint (MRTD/RTMR) changed since first use. '
                'Requests are blocked until you review and explicitly accept the new fingerprint.',
        color: const Color(0xFFEF4444),
        icon: Icons.gpp_bad,
      );
    }

    if (state.signatureStatus == VeniceSignatureStatus.failed) {
      return _BannerInfo(
        title: 'Signature Failed',
        subtitle: state.lastSignatureVerification?.error ??
            state.errorMessage ??
            'Response EIP-191 signature did not match the attested enclave signing key.',
        color: const Color(0xFFEF4444),
        icon: Icons.gpp_bad,
      );
    }

    if (_isContentUnboundSignature(state)) {
      return const _BannerInfo(
        title: 'Signed, Content Not Bound',
        subtitle:
            'The attested enclave signed this request, but the signed hashes are '
            'reported by Venice\'s proxy and cannot be recomputed from the reply '
            'you received. The reply is encrypted, but its content is not proven '
            'to be what the enclave produced.',
        color: Color(0xFFF59E0B),
        icon: Icons.warning_amber_rounded,
      );
    }

    if (state.status == VeniceSecurityStatus.e2eeUnverifiedResponse ||
        state.signatureStatus == VeniceSignatureStatus.unverified ||
        (state.lastRequestId != null &&
            state.signatureStatus != VeniceSignatureStatus.verified &&
            (state.status == VeniceSecurityStatus.e2eeVerified ||
                state.status == VeniceSecurityStatus.e2eeActive))) {
      return _BannerInfo(
        title: 'Unverified Response',
        subtitle: state.lastSignatureVerification?.error ??
            state.errorMessage ??
            'Response was decrypted, but its EIP-191 enclave signature has not been verified.',
        color: const Color(0xFFF59E0B),
        icon: Icons.warning_amber_rounded,
      );
    }

    switch (state.status) {
      case VeniceSecurityStatus.e2eeVerified:
        if (state.trustLevel ==
            VeniceAttestationTrustLevel.locallyVerifiedChain) {
          final pinned =
              state.attestation?.measurementsPinnedAndVerified == true;
          if (pinned) {
            return const _BannerInfo(
              title: 'E2EE Verified',
              subtitle: VeniceTeeService.pinnedMeasurementsAttestationScopeNote,
              color: Color(0xFF22C55E),
              icon: Icons.verified_user,
            );
          }
          final tofuNote = tofuStatus == VeniceTofuPinStatus.firstUsePinned ||
                  tofuStatus == VeniceTofuPinStatus.matched
              ? 'Genuine Intel TDX hardware verified locally and enclave code fingerprint remembered via TOFU. '
                  'Vendor MRTD/RTMR allowlist pins and online Intel TCB-info collateral are not configured.'
              : VeniceTeeService.verifiedChainAttestationScopeNote;
          return _BannerInfo(
            title: 'Hardware TDX Attested (Code Unpinned)',
            subtitle: tofuNote,
            color: const Color(0xFF38BDF8),
            icon: Icons.verified_user_outlined,
          );
        }
        return const _BannerInfo(
          title: 'E2EE Active',
          subtitle: VeniceTeeService.unchainedAttestationScopeNote,
          color: Color(0xFF38BDF8),
          icon: Icons.lock,
        );
      case VeniceSecurityStatus.e2eeActive:
        return const _BannerInfo(
          title: 'E2EE Active',
          subtitle: VeniceTeeService.unchainedAttestationScopeNote,
          color: Color(0xFF38BDF8),
          icon: Icons.lock,
        );
      case VeniceSecurityStatus.e2eeUnverifiedResponse:
        return const _BannerInfo(
          title: 'Unverified Response',
          subtitle:
              'Response was decrypted, but its EIP-191 enclave signature has not been verified.',
          color: Color(0xFFF59E0B),
          icon: Icons.warning_amber_rounded,
        );
      case VeniceSecurityStatus.verifying:
        return const _BannerInfo(
          title: 'Verifying Enclave...',
          subtitle:
              'Fetching fresh 32-byte nonce attestation and validating Intel TDX quote locally.',
          color: Color(0xFFF59E0B),
          icon: Icons.sync,
        );
      case VeniceSecurityStatus.teeOnlyPlaintext:
        return const _BannerInfo(
          title: 'TEE Only — Plaintext',
          subtitle:
              'Model runs inside a TEE, but client-side end-to-end encryption is not active for this request.',
          color: Color(0xFFF59E0B),
          icon: Icons.shield_outlined,
        );
      case VeniceSecurityStatus.failed:
        return _BannerInfo(
          title: 'Verification Failed',
          subtitle: state.errorMessage ??
              'Fail-closed: E2EE attestation or ciphertext verification failed.',
          color: const Color(0xFFEF4444),
          icon: Icons.gpp_bad,
        );
      case VeniceSecurityStatus.standardTls:
        return const _BannerInfo(
          title: 'Standard TLS',
          subtitle:
              'Encrypted in transit over HTTPS without client-side E2EE enclave attestation.',
          color: Color(0xFF9CA3AF),
          icon: Icons.lock_outline,
        );
      case VeniceSecurityStatus.inactive:
        if (isE2eeConfigured) {
          return const _BannerInfo(
            title: 'Not Yet Attested',
            subtitle:
                'Tap "Re-verify Enclave" or send a message to attest this E2EE model enclave.',
            color: Color(0xFFF59E0B),
            icon: Icons.shield_outlined,
          );
        }
        return const _BannerInfo(
          title: 'Standard TLS',
          subtitle:
              'Selected model uses standard HTTPS transport without E2EE hardware attestation.',
          color: Color(0xFF9CA3AF),
          icon: Icons.lock_outline,
        );
    }
  }
}

class _BannerInfo {
  final String title;
  final String subtitle;
  final Color color;
  final IconData icon;

  const _BannerInfo({
    required this.title,
    required this.subtitle,
    required this.color,
    required this.icon,
  });
}

class _StatusBanner extends StatelessWidget {
  final String title;
  final String subtitle;
  final Color color;
  final IconData icon;
  final bool isLoading;

  const _StatusBanner({
    super.key,
    required this.title,
    required this.subtitle,
    required this.color,
    required this.icon,
    required this.isLoading,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (isLoading)
            Padding(
              padding: const EdgeInsets.only(top: 2),
              child: SizedBox(
                width: 24,
                height: 24,
                child: CircularProgressIndicator(
                  strokeWidth: 2.4,
                  valueColor: AlwaysStoppedAnimation<Color>(color),
                ),
              ),
            )
          else
            Icon(icon, color: color, size: 28),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.bold,
                    color: color,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  subtitle,
                  style: const TextStyle(
                    fontSize: 12,
                    color: AppTheme.textSecondary,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _TofuChangedAlertCard extends StatelessWidget {
  final VeniceEnclaveMeasurements? pinned;
  final VeniceEnclaveMeasurements observed;
  final bool isAccepting;
  final VoidCallback onAcceptPressed;

  const _TofuChangedAlertCard({
    super.key,
    required this.pinned,
    required this.observed,
    required this.isAccepting,
    required this.onAcceptPressed,
  });

  static String _shortHex(String value) {
    if (value.length <= 20) return value;
    return '${value.substring(0, 10)}...${value.substring(value.length - 8)}';
  }

  @override
  Widget build(BuildContext context) {
    const red = Color(0xFFEF4444);
    final diffRows = <(String, String, String)>[];
    if (pinned != null) {
      if (pinned!.mrtd != observed.mrtd) {
        diffRows.add(('MRTD', pinned!.mrtd, observed.mrtd));
      }
      if (pinned!.rtmr0 != observed.rtmr0) {
        diffRows.add(('RTMR0', pinned!.rtmr0, observed.rtmr0));
      }
      if (pinned!.rtmr1 != observed.rtmr1) {
        diffRows.add(('RTMR1', pinned!.rtmr1, observed.rtmr1));
      }
      if (pinned!.rtmr2 != observed.rtmr2) {
        diffRows.add(('RTMR2', pinned!.rtmr2, observed.rtmr2));
      }
      if (pinned!.rtmr3 != observed.rtmr3) {
        diffRows.add(('RTMR3', pinned!.rtmr3, observed.rtmr3));
      }
    }

    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: red.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: red.withValues(alpha: 0.55)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Row(
            children: [
              Icon(Icons.gpp_bad, color: red, size: 20),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Enclave Code Fingerprint Changed (Blocked)',
                  style: TextStyle(
                    fontWeight: FontWeight.bold,
                    fontSize: 13,
                    color: red,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          const Text(
            'The hardware measurements (MRTD/RTMR) reported by this enclave differ '
            'from the fingerprint remembered on first use. Verify whether Venice '
            'deployed an intentional update before accepting.',
            style: TextStyle(
              fontSize: 12,
              color: AppTheme.textSecondary,
              height: 1.35,
            ),
          ),
          const SizedBox(height: 8),
          if (pinned != null)
            Text(
              'Remembered: ${pinned!.shortFingerprint}',
              style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
            ),
          Text(
            'Observed:   ${observed.shortFingerprint}',
            style: const TextStyle(
              fontSize: 11,
              fontFamily: 'monospace',
              color: red,
            ),
          ),
          if (diffRows.isNotEmpty) ...[
            const SizedBox(height: 8),
            for (final (name, oldVal, newVal) in diffRows)
              Padding(
                padding: const EdgeInsets.only(bottom: 3),
                child: Text(
                  '$name: ${_shortHex(oldVal)} -> ${_shortHex(newVal)}',
                  style: const TextStyle(
                    fontSize: 10.5,
                    fontFamily: 'monospace',
                    color: AppTheme.textSecondary,
                  ),
                ),
              ),
          ],
          const SizedBox(height: 10),
          OutlinedButton.icon(
            key: const Key('venice-accept-tofu-fingerprint-button'),
            style: OutlinedButton.styleFrom(
              foregroundColor: red,
              side: BorderSide(color: red.withValues(alpha: 0.7)),
            ),
            onPressed: isAccepting ? null : onAcceptPressed,
            icon: isAccepting
                ? const SizedBox(
                    width: 14,
                    height: 14,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      valueColor: AlwaysStoppedAnimation<Color>(red),
                    ),
                  )
                : const Icon(Icons.fingerprint, size: 16),
            label: const Text(
              'Accept New Fingerprint',
              style: TextStyle(fontSize: 12),
            ),
          ),
        ],
      ),
    );
  }
}

class _WarningBannerCard extends StatelessWidget {
  final String title;
  final String message;

  const _WarningBannerCard({
    super.key,
    required this.title,
    required this.message,
  });

  @override
  Widget build(BuildContext context) {
    const amber = Color(0xFFF59E0B);
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: amber.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: amber.withValues(alpha: 0.45)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.warning_amber_rounded, color: amber, size: 20),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    fontWeight: FontWeight.bold,
                    fontSize: 12,
                    color: amber,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  message,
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
}

class _PolicyFailureCard extends StatelessWidget {
  final List<String> failures;

  const _PolicyFailureCard({required this.failures});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: const Color(0xFFEF4444).withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: const Color(0xFFEF4444).withValues(alpha: 0.4),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Verification Details',
            style: TextStyle(
              fontWeight: FontWeight.bold,
              fontSize: 12,
              color: Color(0xFFEF4444),
            ),
          ),
          const SizedBox(height: 6),
          for (final failure in failures)
            Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Text(
                '• $failure',
                style: const TextStyle(fontSize: 12),
              ),
            ),
        ],
      ),
    );
  }
}

class _ActionButton extends StatelessWidget {
  final IconData icon;
  final String label;
  final bool isLoading;
  final VoidCallback? onPressed;

  const _ActionButton({
    super.key,
    required this.icon,
    required this.label,
    required this.isLoading,
    required this.onPressed,
  });

  @override
  Widget build(BuildContext context) {
    return OutlinedButton.icon(
      onPressed: onPressed,
      icon: isLoading
          ? const SizedBox(
              width: 14,
              height: 14,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : Icon(icon, size: 16),
      label: Text(label, style: const TextStyle(fontSize: 12)),
    );
  }
}

class _ChecklistRow extends StatelessWidget {
  final _ChecklistItemStatus status;
  final String title;
  final String subtitle;

  const _ChecklistRow({
    required this.status,
    required this.title,
    required this.subtitle,
  });

  @override
  Widget build(BuildContext context) {
    final (icon, color) = switch (status) {
      _ChecklistItemStatus.pass => (
          Icons.check_circle,
          const Color(0xFF22C55E),
        ),
      _ChecklistItemStatus.warn => (
          Icons.warning_amber_rounded,
          const Color(0xFFF59E0B),
        ),
      _ChecklistItemStatus.fail => (
          Icons.cancel,
          const Color(0xFFEF4444),
        ),
      _ChecklistItemStatus.pending => (
          Icons.radio_button_unchecked,
          AppTheme.textMuted,
        ),
    };

    return ListTile(
      dense: true,
      leading: Icon(icon, color: color, size: 20),
      title: Text(
        title,
        style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w500),
      ),
      subtitle: Text(
        subtitle,
        style: const TextStyle(fontSize: 11, color: AppTheme.textMuted),
      ),
    );
  }
}

class _EvidenceRow extends StatelessWidget {
  final String label;
  final String? value;

  const _EvidenceRow({
    required this.label,
    required this.value,
  });

  @override
  Widget build(BuildContext context) {
    final hasValue = value != null && value!.isNotEmpty;
    return ListTile(
      dense: true,
      title: Text(
        label,
        style: const TextStyle(fontSize: 12, color: AppTheme.textSecondary),
      ),
      subtitle: Text(
        hasValue ? value! : '—',
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(
          fontSize: 11,
          fontFamily: 'monospace',
        ),
      ),
      trailing: hasValue
          ? const Icon(Icons.copy, size: 15, color: AppTheme.textMuted)
          : null,
      onTap: hasValue
          ? () {
              Clipboard.setData(ClipboardData(text: value!));
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  content: Text('Copied $label'),
                  duration: const Duration(seconds: 2),
                ),
              );
            }
          : null,
    );
  }
}

/// True when the last response signature was verified only against
/// provider-reported hashes (Venice proxy path), not the local reply content.
/// Only applies while the connection itself is in an active/verified E2EE
/// state so a later attestation or verification failure is never masked.
bool _isContentUnboundSignature(VeniceConnectionSecurityState state) {
  if (state.status != VeniceSecurityStatus.e2eeVerified &&
      state.status != VeniceSecurityStatus.e2eeActive) {
    return false;
  }
  final sig = state.lastSignatureVerification;
  return state.signatureStatus == VeniceSignatureStatus.verified &&
      sig != null &&
      sig.verified &&
      !sig.hashesVerifiedLocally;
}
