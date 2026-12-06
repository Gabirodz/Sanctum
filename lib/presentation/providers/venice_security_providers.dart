import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';

/// Bridges [LLMService.veniceSecurityState] into Riverpod state.
class VeniceSecurityStateNotifier
    extends StateNotifier<VeniceConnectionSecurityState> {
  final ValueNotifier<VeniceConnectionSecurityState> _source;

  VeniceSecurityStateNotifier(this._source) : super(_source.value) {
    _source.addListener(_onSourceChanged);
  }

  void _onSourceChanged() {
    if (mounted) {
      state = _source.value;
    }
  }

  /// Resets the live Venice security state back to inactive.
  void reset() {
    final initial = VeniceConnectionSecurityState.initial();
    _source.value = initial;
    if (mounted) {
      state = initial;
    }
  }

  @override
  void dispose() {
    _source.removeListener(_onSourceChanged);
    super.dispose();
  }
}

/// Live Venice AI cryptographic and attestation state.
///
/// Automatically clears the attestation cache and resets badge state whenever
/// provider, API URL, model, or API key changes so stale verification badges
/// never persist across configuration changes.
final veniceSecurityStateProvider = StateNotifierProvider<
    VeniceSecurityStateNotifier, VeniceConnectionSecurityState>((ref) {
  final llmService = ref.watch(llmServiceProvider);
  final notifier = VeniceSecurityStateNotifier(llmService.veniceSecurityState);

  try {
    ref.listen<(LLMProvider, String, String, String)>(
      veniceActiveLlmConfigProvider.select(
        (c) => (c.provider, c.apiUrl.trim(), c.model, c.apiKey),
      ),
      (previous, next) {
        if (previous != null && previous != next) {
          llmService.clearVeniceAttestationCache(resetSecurityState: true);
          notifier.reset();
        }
      },
      onError: (_, __) {},
    );
  } on UnimplementedError {
    // Isolated widget tests that only override llmServiceProvider without
    // sharedPreferencesProvider / databaseProvider skip config listening.
  }

  return notifier;
});

/// Bridges [LLMService.veniceModelCapabilitiesNotifier] into Riverpod state.
class VeniceModelCapabilitiesNotifier
    extends StateNotifier<Map<String, VeniceModelCapabilities>> {
  final ValueNotifier<Map<String, VeniceModelCapabilities>> _source;

  VeniceModelCapabilitiesNotifier(this._source) : super(_source.value) {
    _source.addListener(_onSourceChanged);
  }

  void _onSourceChanged() {
    if (mounted) {
      state = _source.value;
    }
  }

  @override
  void dispose() {
    _source.removeListener(_onSourceChanged);
    super.dispose();
  }
}

/// Cached Venice model capabilities keyed by model ID.
final veniceModelCapabilitiesProvider = StateNotifierProvider<
    VeniceModelCapabilitiesNotifier, Map<String, VeniceModelCapabilities>>(
  (ref) {
    final llmService = ref.watch(llmServiceProvider);
    return VeniceModelCapabilitiesNotifier(
      llmService.veniceModelCapabilitiesNotifier,
    );
  },
);

/// Active [LLMConfig] read by Venice security verification UI/controller.
/// Exposed as a thin [Provider] so tests can override config cleanly without
/// initializing database/preferences backing stores.
final veniceActiveLlmConfigProvider = Provider<LLMConfig>((ref) {
  return ref.watch(llmConfigProvider);
});

/// Loading and error state for manual Venice verification actions.
class VeniceSecurityActionsState {
  final bool isVerifyingEnclave;
  final bool isVerifyingSignature;
  final bool isVerifyingNras;
  final bool isAcceptingFingerprint;
  final String? lastActionError;

  const VeniceSecurityActionsState({
    this.isVerifyingEnclave = false,
    this.isVerifyingSignature = false,
    this.isVerifyingNras = false,
    this.isAcceptingFingerprint = false,
    this.lastActionError,
  });

  bool get isBusy =>
      isVerifyingEnclave ||
      isVerifyingSignature ||
      isVerifyingNras ||
      isAcceptingFingerprint;

  VeniceSecurityActionsState copyWith({
    bool? isVerifyingEnclave,
    bool? isVerifyingSignature,
    bool? isVerifyingNras,
    bool? isAcceptingFingerprint,
    String? lastActionError,
    bool clearError = false,
  }) {
    return VeniceSecurityActionsState(
      isVerifyingEnclave: isVerifyingEnclave ?? this.isVerifyingEnclave,
      isVerifyingSignature: isVerifyingSignature ?? this.isVerifyingSignature,
      isVerifyingNras: isVerifyingNras ?? this.isVerifyingNras,
      isAcceptingFingerprint:
          isAcceptingFingerprint ?? this.isAcceptingFingerprint,
      lastActionError:
          clearError ? null : (lastActionError ?? this.lastActionError),
    );
  }
}

/// Controller for triggering on-demand Venice enclave, response signature,
/// and NVIDIA NRAS GPU verification checks from the UI.
class VeniceSecurityController
    extends StateNotifier<VeniceSecurityActionsState> {
  final Ref _ref;

  VeniceSecurityController(this._ref)
      : super(const VeniceSecurityActionsState());

  Future<VeniceAttestationResult?> reverifyEnclave() async {
    if (state.isVerifyingEnclave) return null;
    state = state.copyWith(isVerifyingEnclave: true, clearError: true);
    try {
      final config = _ref.read(veniceActiveLlmConfigProvider);
      final llmService = _ref.read(llmServiceProvider);
      if (!llmService.veniceModelCapabilities.containsKey(config.model) &&
          config.apiKey.isNotEmpty) {
        try {
          await llmService.fetchVeniceModelCapabilities(config);
        } catch (_) {
          // Proceed with direct enclave attestation even if /models failed.
        }
      }
      final result = await llmService.verifyVeniceEnclave(config);
      if (mounted) {
        state = state.copyWith(isVerifyingEnclave: false);
      }
      return result;
    } catch (e) {
      if (mounted) {
        state = state.copyWith(
          isVerifyingEnclave: false,
          lastActionError: e.toString(),
        );
      }
      return null;
    }
  }

  Future<VeniceSignatureVerificationResult?> verifyLastSignature() async {
    if (state.isVerifyingSignature) return null;
    state = state.copyWith(isVerifyingSignature: true, clearError: true);
    try {
      final config = _ref.read(veniceActiveLlmConfigProvider);
      final llmService = _ref.read(llmServiceProvider);
      final result = await llmService.verifyLastVeniceSignature(config);
      if (mounted) {
        state = state.copyWith(isVerifyingSignature: false);
      }
      return result;
    } catch (e) {
      if (mounted) {
        state = state.copyWith(
          isVerifyingSignature: false,
          lastActionError: e.toString(),
        );
      }
      return null;
    }
  }

  Future<NvidiaNrasVerificationResult?> verifyNvidiaNras() async {
    if (state.isVerifyingNras) return null;
    state = state.copyWith(isVerifyingNras: true, clearError: true);
    try {
      final llmService = _ref.read(llmServiceProvider);
      final result = await llmService.verifyVeniceNvidiaNras();
      if (mounted) {
        state = state.copyWith(isVerifyingNras: false);
      }
      return result;
    } catch (e) {
      if (mounted) {
        state = state.copyWith(
          isVerifyingNras: false,
          lastActionError: e.toString(),
        );
      }
      return null;
    }
  }

  /// Explicitly accepts the newly observed Venice enclave code fingerprint
  /// after the user reviews a TOFU-change alert (S6).
  Future<void> acceptChangedFingerprint() async {
    if (state.isAcceptingFingerprint) return;
    state = state.copyWith(isAcceptingFingerprint: true, clearError: true);
    try {
      final config = _ref.read(veniceActiveLlmConfigProvider);
      final llmService = _ref.read(llmServiceProvider);
      await llmService.acceptChangedVeniceEnclaveFingerprint(config);
      if (mounted) {
        state = state.copyWith(isAcceptingFingerprint: false);
      }
    } catch (e) {
      if (mounted) {
        state = state.copyWith(
          isAcceptingFingerprint: false,
          lastActionError: e.toString(),
        );
      }
    }
  }
}

/// Provider for [VeniceSecurityController].
final veniceSecurityControllerProvider = StateNotifierProvider<
    VeniceSecurityController, VeniceSecurityActionsState>((ref) {
  return VeniceSecurityController(ref);
});
