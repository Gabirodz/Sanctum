import 'dart:async';
import 'dart:convert';
import 'dart:developer' as developer;
import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:native_tavern/domain/models/chutes_e2ee.dart';
import 'package:native_tavern/domain/models/tool_calling.dart';
import 'package:native_tavern/domain/services/chutes/chutes_e2ee_transport.dart';
import 'package:native_tavern/domain/services/chutes/chutes_tee_service.dart';
import 'package:native_tavern/domain/services/tee/tee_http.dart';
import 'package:native_tavern/domain/services/tee/nvidia_nras_service.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/domain/services/context_window_service.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/tool_calling/tool_calling_adapter.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:native_tavern/domain/services/venice/venice_intel_crl_service.dart';
import 'package:native_tavern/domain/services/venice/venice_tee_service.dart';
import 'package:native_tavern/domain/services/venice/venice_tofu_pin_store.dart';

/// LLM Provider enum
enum LLMProvider {
  openAICompatible,
  claude,
  gemini,
  openai,
  deepSeek,
  qwen,
  openRouter,
  ollama,
  koboldCpp,
  siliconFlow,
  moonshot,
  zai,
  miniMax,
  venice,
  chutes;

  bool get isE2ee => this == venice || this == chutes;

  String get e2eeProviderLabel => this == chutes ? 'Chutes' : 'Venice';
}

/// LLM Response with content and optional reasoning/thinking
class LLMResponse {
  final String content;
  final String? reasoning;

  const LLMResponse({
    required this.content,
    this.reasoning,
  });

  bool get hasReasoning => reasoning != null && reasoning!.isNotEmpty;
}

/// Stream chunk with content and optional reasoning
class LLMStreamChunk {
  final String? content;
  final String? reasoning;
  final bool isReasoningChunk;

  const LLMStreamChunk({
    this.content,
    this.reasoning,
    this.isReasoningChunk = false,
  });
}

/// Incrementally extracts inline `<think>`-style blocks from streamed text.
///
/// Models like DeepSeek R1 served through OpenAI-compatible/local endpoints
/// embed their chain-of-thought as `<think>...</think>` at the start of the
/// content instead of using a structured reasoning field. This parser splits
/// such blocks out as reasoning so they render in the collapsible reasoning
/// UI instead of the message body.
///
/// Parsing only activates when the first non-whitespace output is an opening
/// tag - a tag appearing mid-message is treated as regular content.
class ThinkTagParser {
  static const List<String> _tagNames = [
    'thinking',
    'think',
    'thought',
    'reasoning',
  ];

  String _buffer = '';
  bool _inThink = false;
  String _activeTag = '';
  bool _decided = false; // Whether we know if this message starts with a tag
  bool _passthrough = false; // No leading tag: emit everything as content

  /// Feed a content delta; returns (content, reasoning) to emit now.
  (String, String) feed(String delta) {
    _buffer += delta;
    final content = StringBuffer();
    final reasoning = StringBuffer();

    while (_buffer.isNotEmpty) {
      if (_passthrough) {
        content.write(_buffer);
        _buffer = '';
        break;
      }

      if (!_decided) {
        // Decide whether the message starts with an opening tag
        final trimmed = _buffer.trimLeft();
        if (trimmed.isEmpty) break; // Only whitespace so far - wait
        String? matchedTag;
        var isPrefix = false;
        for (final tag in _tagNames) {
          final open = '<$tag>';
          if (trimmed.toLowerCase().startsWith(open)) {
            matchedTag = tag;
            break;
          }
          if (open.startsWith(trimmed.toLowerCase())) {
            isPrefix = true;
          }
        }
        if (matchedTag != null) {
          _decided = true;
          _inThink = true;
          _activeTag = matchedTag;
          final tagStart = _buffer.toLowerCase().indexOf('<$matchedTag>');
          _buffer = _buffer.substring(tagStart + matchedTag.length + 2);
          continue;
        }
        if (isPrefix) break; // Could still become a tag - wait for more
        _decided = true;
        _passthrough = true;
        continue;
      }

      if (_inThink) {
        final close = '</$_activeTag>';
        final idx = _buffer.toLowerCase().indexOf(close);
        if (idx >= 0) {
          reasoning.write(_buffer.substring(0, idx));
          _buffer = _buffer.substring(idx + close.length);
          // Drop a single leading newline after the block
          if (_buffer.startsWith('\n')) _buffer = _buffer.substring(1);
          _inThink = false;
          continue;
        }
        // Hold back a possible partial closing tag at the end
        final holdback = _partialSuffixLength(_buffer, close);
        if (_buffer.length > holdback) {
          reasoning.write(_buffer.substring(0, _buffer.length - holdback));
          _buffer = _buffer.substring(_buffer.length - holdback);
        }
        break;
      }

      // After the think block closed: everything is content
      content.write(_buffer);
      _buffer = '';
    }

    return (content.toString(), reasoning.toString());
  }

  /// Flush any held-back text at end of stream.
  (String, String) flush() {
    final rest = _buffer;
    _buffer = '';
    if (rest.isEmpty) return ('', '');
    return _inThink ? ('', rest) : (rest, '');
  }

  /// Length of the longest suffix of [text] that is a prefix of [token]
  int _partialSuffixLength(String text, String token) {
    final max = token.length - 1;
    for (var len = max < text.length ? max : text.length; len > 0; len--) {
      if (token.startsWith(text.substring(text.length - len).toLowerCase())) {
        return len;
      }
    }
    return 0;
  }

  /// Non-streaming variant: extract a leading think block from full text.
  /// Returns (content, reasoning) where reasoning is null if no block found.
  static (String, String?) extract(String text) {
    final match = RegExp(
      r'^\s*<(thinking|think|thought|reasoning)>([\s\S]*?)</\1>\s*',
      caseSensitive: false,
    ).firstMatch(text);
    if (match == null) return (text, null);
    return (text.substring(match.end), match.group(2)!.trim());
  }
}

/// Incrementally consumes the top-level objects in a streamed JSON array.
///
/// Gemini splits its response at arbitrary byte boundaries. Keeping parsed
/// objects in the input buffer would emit them again whenever the next network
/// chunk arrives, so this decoder removes each object as soon as it completes.
class _GeminiJsonArrayObjectDecoder {
  final StringBuffer _object = StringBuffer();
  var _depth = 0;
  var _capturing = false;
  var _inString = false;
  var _escaped = false;

  Iterable<Map<String, dynamic>> add(String chunk) sync* {
    for (final codeUnit in chunk.codeUnits) {
      if (!_capturing) {
        if (codeUnit != 0x7b) continue; // {
        _capturing = true;
        _depth = 1;
        _object.writeCharCode(codeUnit);
        continue;
      }

      _object.writeCharCode(codeUnit);
      if (_inString) {
        if (_escaped) {
          _escaped = false;
        } else if (codeUnit == 0x5c) {
          _escaped = true;
        } else if (codeUnit == 0x22) {
          _inString = false;
        }
        continue;
      }

      if (codeUnit == 0x22) {
        _inString = true;
      } else if (codeUnit == 0x7b || codeUnit == 0x5b) {
        _depth++;
      } else if (codeUnit == 0x7d || codeUnit == 0x5d) {
        _depth--;
      }

      if (_depth != 0) continue;

      final decoded = jsonDecode(_object.toString());
      _object.clear();
      _capturing = false;
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException(
          'Gemini stream array element must be a JSON object.',
        );
      }
      yield decoded;
    }
  }
}

/// Reasoning effort levels (aligned with SillyTavern's REASONING_EFFORT)
class ReasoningEffort {
  static const String auto = 'auto';
  static const String min = 'min';
  static const String low = 'low';
  static const String medium = 'medium';
  static const String high = 'high';
  static const String max = 'max';

  static const List<String> values = [auto, min, low, medium, high, max];
}

/// Canonical request-body keys for sampler parameters the user can include in
/// or omit from provider requests. Providers differ in which fields they
/// accept (for example, the xAI API rejects `presence_penalty`), so the app
/// never sends a parameter the user unchecked.
abstract final class SamplerParameters {
  static const maxTokens = 'max_tokens';
  static const temperature = 'temperature';
  static const topP = 'top_p';
  static const topK = 'top_k';
  static const minP = 'min_p';
  static const typicalP = 'typical_p';
  static const topA = 'top_a';
  static const tailFreeSampling = 'tfs_z';
  static const repetitionPenalty = 'repetition_penalty';
  static const repetitionPenaltyRange = 'rep_pen_range';
  static const frequencyPenalty = 'frequency_penalty';
  static const presencePenalty = 'presence_penalty';
  static const stop = 'stop';
  static const seed = 'seed';
  static const mirostat = 'mirostat';

  /// Every parameter exposed by the settings UI.
  static const all = <String>{
    maxTokens,
    temperature,
    topP,
    topK,
    minP,
    typicalP,
    topA,
    tailFreeSampling,
    repetitionPenalty,
    repetitionPenaltyRange,
    frequencyPenalty,
    presencePenalty,
    stop,
    seed,
    mirostat,
  };
}

/// LLM Configuration
class LLMConfig {
  final LLMProvider provider;
  final String model;
  final String apiKey;
  final String apiUrl;
  final int maxTokens;
  final int contextLength;
  final double temperature;
  final double topP;
  final int topK;
  final double frequencyPenalty;
  final double presencePenalty;
  final bool streamEnabled;

  // Advanced sampler parameters
  final double typicalP;
  final double minP;
  final double repetitionPenalty;
  final int repetitionPenaltyRange;
  final double tailFreeSampling;
  final double topA;
  final int mirostatMode;
  final double mirostatTau;
  final double mirostatEta;
  final List<String> stopSequences;
  final int seed;

  // Auto-summarization settings
  final bool autoSummarizeEnabled;
  final double autoSummarizeThreshold;

  // Reasoning/thinking effort: auto, min, low, medium, high, max
  final String reasoningEffort;

  // Claude prompt caching: caches system prompt + chat history prefix
  // to cut input token costs on subsequent turns
  final bool promptCacheEnabled;

  // Merge consecutive same-role messages (prompt post-processing).
  // Required by endpoints that enforce strict user/assistant alternation
  // (e.g. deepseek-reasoner and some proxies)
  final bool mergeConsecutiveRoles;

  /// Optional OpenRouter upstream provider. Empty means automatic routing.
  final String openRouterProvider;

  /// Request-body parameters the user chose not to send. Empty (the default)
  /// means every parameter is eligible, which preserves existing behavior for
  /// configurations saved before this option existed.
  final Set<String> disabledParameters;

  // Venice AI E2EE & TEE verification policy.
  //
  // The Venice provider is E2EE-only and always strict: a locally verified
  // Intel PCK chain, response-signature verification before any decrypted
  // text is shown, assistant-history folding, and no plaintext fallback.
  // These are invariants, not settings, so a restored backup, imported
  // profile, or stale saved config can never weaken them. Stored values are
  // ignored on load; they are still written out as `true` so older builds
  // that read the same JSON stay strict.
  bool get veniceE2eeEnabled => true;
  bool get veniceStrictE2ee => true;
  bool get veniceAutoVerifySignatures => true;
  bool get veniceRequireE2ee => true;
  bool get veniceFoldAssistantHistory => true;

  const LLMConfig({
    required this.provider,
    required this.model,
    required this.apiKey,
    required this.apiUrl,
    this.maxTokens = 8192,
    this.contextLength = 1000000,
    this.temperature = 1,
    this.topP = 0.95,
    this.topK = 40,
    this.frequencyPenalty = 0.0,
    this.presencePenalty = 0.0,
    this.streamEnabled = true,
    // Advanced defaults
    this.typicalP = 1.0,
    this.minP = 0.0,
    this.repetitionPenalty = 1.0,
    this.repetitionPenaltyRange = 0,
    this.tailFreeSampling = 1.0,
    this.topA = 0.0,
    this.mirostatMode = 0,
    this.mirostatTau = 5.0,
    this.mirostatEta = 0.1,
    this.stopSequences = const [],
    this.seed = -1,
    // Auto-summarization defaults
    this.autoSummarizeEnabled = true,
    this.autoSummarizeThreshold = 0.8,
    this.reasoningEffort = ReasoningEffort.auto,
    this.promptCacheEnabled = false,
    this.mergeConsecutiveRoles = false,
    this.openRouterProvider = '',
    this.disabledParameters = const <String>{},
  });

  /// Whether [key] should be written into the provider request body.
  bool sendsParameter(String key) => !disabledParameters.contains(key);

  LLMConfig copyWith({
    LLMProvider? provider,
    String? model,
    String? apiKey,
    String? apiUrl,
    int? maxTokens,
    int? contextLength,
    double? temperature,
    double? topP,
    int? topK,
    double? frequencyPenalty,
    double? presencePenalty,
    bool? streamEnabled,
    double? typicalP,
    double? minP,
    double? repetitionPenalty,
    int? repetitionPenaltyRange,
    double? tailFreeSampling,
    double? topA,
    int? mirostatMode,
    double? mirostatTau,
    double? mirostatEta,
    List<String>? stopSequences,
    int? seed,
    bool? autoSummarizeEnabled,
    double? autoSummarizeThreshold,
    String? reasoningEffort,
    bool? promptCacheEnabled,
    bool? mergeConsecutiveRoles,
    String? openRouterProvider,
    Set<String>? disabledParameters,
  }) {
    return LLMConfig(
      provider: provider ?? this.provider,
      model: model ?? this.model,
      apiKey: apiKey ?? this.apiKey,
      apiUrl: apiUrl ?? this.apiUrl,
      maxTokens: maxTokens ?? this.maxTokens,
      contextLength: contextLength ?? this.contextLength,
      temperature: temperature ?? this.temperature,
      topP: topP ?? this.topP,
      topK: topK ?? this.topK,
      frequencyPenalty: frequencyPenalty ?? this.frequencyPenalty,
      presencePenalty: presencePenalty ?? this.presencePenalty,
      streamEnabled: streamEnabled ?? this.streamEnabled,
      typicalP: typicalP ?? this.typicalP,
      minP: minP ?? this.minP,
      repetitionPenalty: repetitionPenalty ?? this.repetitionPenalty,
      repetitionPenaltyRange:
          repetitionPenaltyRange ?? this.repetitionPenaltyRange,
      tailFreeSampling: tailFreeSampling ?? this.tailFreeSampling,
      topA: topA ?? this.topA,
      mirostatMode: mirostatMode ?? this.mirostatMode,
      mirostatTau: mirostatTau ?? this.mirostatTau,
      mirostatEta: mirostatEta ?? this.mirostatEta,
      stopSequences: stopSequences ?? this.stopSequences,
      seed: seed ?? this.seed,
      autoSummarizeEnabled: autoSummarizeEnabled ?? this.autoSummarizeEnabled,
      autoSummarizeThreshold:
          autoSummarizeThreshold ?? this.autoSummarizeThreshold,
      reasoningEffort: reasoningEffort ?? this.reasoningEffort,
      promptCacheEnabled: promptCacheEnabled ?? this.promptCacheEnabled,
      mergeConsecutiveRoles:
          mergeConsecutiveRoles ?? this.mergeConsecutiveRoles,
      openRouterProvider: openRouterProvider ?? this.openRouterProvider,
      disabledParameters: disabledParameters ?? this.disabledParameters,
    );
  }

  Map<String, dynamic> toJson() => {
        'provider': provider.name,
        'model': model,
        'apiKey': apiKey,
        'apiUrl': apiUrl,
        'maxTokens': maxTokens,
        'contextLength': contextLength,
        'temperature': temperature,
        'topP': topP,
        'topK': topK,
        'frequencyPenalty': frequencyPenalty,
        'presencePenalty': presencePenalty,
        'streamEnabled': streamEnabled,
        'typicalP': typicalP,
        'minP': minP,
        'repetitionPenalty': repetitionPenalty,
        'repetitionPenaltyRange': repetitionPenaltyRange,
        'tailFreeSampling': tailFreeSampling,
        'topA': topA,
        'mirostatMode': mirostatMode,
        'mirostatTau': mirostatTau,
        'mirostatEta': mirostatEta,
        'stopSequences': stopSequences,
        'seed': seed,
        'autoSummarizeEnabled': autoSummarizeEnabled,
        'autoSummarizeThreshold': autoSummarizeThreshold,
        'reasoningEffort': reasoningEffort,
        'promptCacheEnabled': promptCacheEnabled,
        'mergeConsecutiveRoles': mergeConsecutiveRoles,
        'openRouterProvider': openRouterProvider,
        'disabledParameters': disabledParameters.toList(),
        'veniceE2eeEnabled': veniceE2eeEnabled,
        'veniceStrictE2ee': veniceStrictE2ee,
        'veniceAutoVerifySignatures': veniceAutoVerifySignatures,
        'veniceRequireE2ee': veniceRequireE2ee,
        'veniceFoldAssistantHistory': veniceFoldAssistantHistory,
      };

  /// Canonical default API base URL for each [LLMProvider] (S27).
  static String defaultApiUrlForProvider(LLMProvider provider) {
    return switch (provider) {
      LLMProvider.openai => 'https://api.openai.com/v1',
      LLMProvider.claude => 'https://api.anthropic.com',
      LLMProvider.openRouter => 'https://openrouter.ai/api/v1',
      LLMProvider.gemini => 'https://generativelanguage.googleapis.com/v1',
      LLMProvider.ollama => 'http://localhost:11434',
      LLMProvider.koboldCpp => 'http://localhost:5001',
      LLMProvider.deepSeek => 'https://api.deepseek.com/v1',
      LLMProvider.qwen => 'https://dashscope.aliyuncs.com/compatible-mode/v1',
      LLMProvider.siliconFlow => 'https://api.siliconflow.cn/v1',
      LLMProvider.moonshot => 'https://api.moonshot.cn/v1',
      LLMProvider.zai => 'https://open.bigmodel.cn/api/paas/v4',
      LLMProvider.miniMax => 'https://api.minimaxi.com/v1',
      LLMProvider.venice => 'https://api.venice.ai/api/v1',
      LLMProvider.chutes => chutesControlEndpoint,
      LLMProvider.openAICompatible => 'http://localhost:8080/v1',
    };
  }

  factory LLMConfig.fromJson(Map<String, dynamic> json) {
    final provider = LLMProvider.values.firstWhere(
      (p) => p.name == json['provider'],
      orElse: () => LLMProvider.openai,
    );
    final rawApiUrl = json['apiUrl'] as String?;
    final resolvedApiUrl = (rawApiUrl != null && rawApiUrl.trim().isNotEmpty)
        ? rawApiUrl
        : defaultApiUrlForProvider(provider);
    return LLMConfig(
      provider: provider,
      model: json['model'] as String? ?? 'claude-sonnet-4.5',
      apiKey: json['apiKey'] as String? ?? '',
      apiUrl: resolvedApiUrl,
      maxTokens: json['maxTokens'] as int? ?? 8192,
      contextLength: json['contextLength'] as int? ?? 1000000,
      temperature: (json['temperature'] as num?)?.toDouble() ?? 0.8,
      topP: (json['topP'] as num?)?.toDouble() ?? 0.95,
      topK: json['topK'] as int? ?? 40,
      frequencyPenalty: (json['frequencyPenalty'] as num?)?.toDouble() ?? 0.0,
      presencePenalty: (json['presencePenalty'] as num?)?.toDouble() ?? 0.0,
      streamEnabled: json['streamEnabled'] as bool? ?? true,
      typicalP: (json['typicalP'] as num?)?.toDouble() ?? 1.0,
      minP: (json['minP'] as num?)?.toDouble() ?? 0.0,
      repetitionPenalty:
          (json['repetitionPenalty'] as num?)?.toDouble() ?? 1.0,
      repetitionPenaltyRange: json['repetitionPenaltyRange'] as int? ?? 0,
      tailFreeSampling: (json['tailFreeSampling'] as num?)?.toDouble() ?? 1.0,
      topA: (json['topA'] as num?)?.toDouble() ?? 0.0,
      mirostatMode: json['mirostatMode'] as int? ?? 0,
      mirostatTau: (json['mirostatTau'] as num?)?.toDouble() ?? 5.0,
      mirostatEta: (json['mirostatEta'] as num?)?.toDouble() ?? 0.1,
      stopSequences:
          (json['stopSequences'] as List<dynamic>?)?.cast<String>() ?? const [],
      seed: json['seed'] as int? ?? -1,
      autoSummarizeEnabled: json['autoSummarizeEnabled'] as bool? ?? true,
      autoSummarizeThreshold:
          (json['autoSummarizeThreshold'] as num?)?.toDouble() ?? 0.8,
      reasoningEffort:
          json['reasoningEffort'] as String? ?? ReasoningEffort.auto,
      promptCacheEnabled: json['promptCacheEnabled'] as bool? ?? false,
      mergeConsecutiveRoles: json['mergeConsecutiveRoles'] as bool? ?? false,
      openRouterProvider: json['openRouterProvider'] as String? ?? '',
      disabledParameters: (json['disabledParameters'] as List<dynamic>?)
              ?.whereType<String>()
              .toSet() ??
          const <String>{},
    );
  }
}

/// Refusal shown when a Venice model does not advertise E2EE support.
const String _veniceModelNotE2eeMessage =
    'The Venice provider is end-to-end encrypted only, and the selected model '
    'does not advertise E2EE support. Choose an E2EE model, or use the '
    'OpenAI-compatible provider for non-private Venice models. Refusing to '
    'send plaintext.';

/// LLM Service for generating responses
class LLMService {
  final Dio _dio;
  late final ChutesE2eeTransport _chutes;
  int _chutesGeneration = 0;
  final _chutesTokens = <CancelToken>{};
  final chutesSecurityState =
      ValueNotifier<ChutesSecurityState>(const ChutesSecurityState());
  final ContextWindowService _contextWindowService = ContextWindowService();

  /// Live cryptographic & attestation state for Venice AI connections.
  final ValueNotifier<VeniceConnectionSecurityState> veniceSecurityState =
      ValueNotifier<VeniceConnectionSecurityState>(
    VeniceConnectionSecurityState.initial(),
  );

  /// Reactive cache of Venice model capabilities fetched from `GET /models`.
  final ValueNotifier<Map<String, VeniceModelCapabilities>>
      veniceModelCapabilitiesNotifier =
      ValueNotifier<Map<String, VeniceModelCapabilities>>(
    const <String, VeniceModelCapabilities>{},
  );

  final Map<String, VeniceModelCapabilities> _veniceModelCapabilities =
      <String, VeniceModelCapabilities>{};
  String? _veniceCapabilitiesBaseUrl;
  final Map<String, VeniceAttestationResult> _veniceAttestationCache =
      <String, VeniceAttestationResult>{};
  /// Attestation cache TTL (T-7): shortened to 60 seconds for fresher nonces
  /// with minimal latency overhead across rapid turns.
  @visibleForTesting
  static const Duration veniceAttestationTtl = Duration(seconds: 60);
  static const Duration _veniceAttestationTtl = veniceAttestationTtl;

  /// Optional test hooks for overriding trusted Intel SGX Root CA fingerprints,
  /// verification timestamp, or enclave measurement/TCB/QE pin policy.
  /// Production defaults to Intel SGX Root CA, wall-clock UTC time, and
  /// [VeniceAttestationPinPolicy.unpinned].
  final Set<String>? _veniceTrustedRootFingerprints;
  final DateTime? Function()? _veniceVerificationClock;
  final VeniceAttestationPinPolicy _venicePinPolicy;
  final VeniceTofuPinStore _veniceTofuPinStore;
  final VeniceIntelCrlStore _veniceIntelCrlStore;
  final bool _enforceIntelCrl;

  VeniceTofuPinStore get veniceTofuPinStore => _veniceTofuPinStore;

  int _veniceRequestSeq = 0;
  final Map<String, _VeniceRequestVerificationRecord> _veniceCompletedRequests =
      <String, _VeniceRequestVerificationRecord>{};
  _VeniceRequestVerificationRecord? _latestVeniceRequestRecord;
  static const int _maxStoredVeniceRequestRecords = 8;
  String? _lastVeniceStateEndpoint;
  final Set<String> _seenVeniceCompletionIds = <String>{};
  static const int _maxSeenVeniceCompletionIds = 1024;

  Map<String, VeniceModelCapabilities> get veniceModelCapabilities =>
      Map<String, VeniceModelCapabilities>.unmodifiable(
        _veniceModelCapabilities,
      );

  LLMService({
    Dio? dio,
    ExternalCallAuditRepository auditRepository =
        const NoopExternalCallAuditRepository(),
    AiDataSharingConsentRepository consentRepository =
        const AllowAllAiDataSharingConsentRepository(),
    Set<String>? veniceTrustedRootFingerprints,
    DateTime? Function()? veniceVerificationClock,
    VeniceAttestationPinPolicy venicePinPolicy =
        VeniceAttestationPinPolicy.unpinned,
    VeniceTofuPinStore? veniceTofuPinStore,
    VeniceIntelCrlStore? veniceIntelCrlStore,
    bool? enforceIntelCrl,
    VeniceTofuPinStore? chutesTofuPinStore,
    @visibleForTesting ChutesTeeService? chutesTeeService,
  })  : _dio = dio ?? Dio(BaseOptions(followRedirects: false)),
        _veniceTrustedRootFingerprints = veniceTrustedRootFingerprints,
        _veniceVerificationClock = veniceVerificationClock,
        _venicePinPolicy = venicePinPolicy,
        _veniceTofuPinStore = veniceTofuPinStore ?? MemoryVeniceTofuPinStore(),
        _veniceIntelCrlStore =
            veniceIntelCrlStore ?? MemoryVeniceIntelCrlStore(),
        _enforceIntelCrl =
            enforceIntelCrl ?? (veniceTrustedRootFingerprints == null) {
    final clock = () => DateTime.now().toUtc();
    _chutes = ChutesE2eeTransport(
      _dio,
      chutesTeeService ??
          ChutesTeeService(
            _dio,
            _veniceIntelCrlStore,
            chutesTofuPinStore ?? MemoryVeniceTofuPinStore(),
            clock,
          ),
      clock,
    );
    _dio.interceptors.add(ExternalCallAuditInterceptor(
      repository: auditRepository,
      capabilityId: 'llm',
      classifyData: (request) {
        final host = request.uri.host.toLowerCase();
        if (host == 'nras.attestation.nvidia.com' ||
            host == 'api.trustedservices.intel.com' ||
            host == 'certificates.trustedservices.intel.com') {
          return const {ExternalDataType.metadata};
        }
        return metadataForGet(
          request,
          const {ExternalDataType.prompt, ExternalDataType.chatText},
        );
      },
      consentRepository: consentRepository,
    ));
  }

  String _normalizeBaseUrl(String apiUrl) {
    return apiUrl.trim().replaceAll(RegExp(r'/+$'), '');
  }

  String _veniceAttestationCacheKey(
    String apiUrl,
    String model, {
    required bool requireVerifiedChain,
    required bool isE2eeTarget,
  }) {
    return '${_normalizeBaseUrl(apiUrl)}|$model|strict=$requireVerifiedChain|e2ee=$isE2eeTarget';
  }

  /// Clears cached Venice TEE attestations and per-request signing records.
  /// When [resetSecurityState] is true, also resets [veniceSecurityState] to
  /// inactive so stale security badges never persist across config changes.
  void clearVeniceAttestationCache({bool resetSecurityState = false}) {
    _veniceAttestationCache.clear();
    _veniceCompletedRequests.clear();
    _latestVeniceRequestRecord = null;
    if (resetSecurityState) {
      _lastVeniceStateEndpoint = null;
      veniceSecurityState.value = VeniceConnectionSecurityState.initial();
    }
  }

  /// Resets the live Venice security badge state to inactive.
  void resetVeniceSecurityState() {
    _lastVeniceStateEndpoint = null;
    veniceSecurityState.value = VeniceConnectionSecurityState.initial();
  }

  VeniceModelCapabilities? _cachedVeniceCapability(LLMConfig config) {
    final baseUrl = _normalizeBaseUrl(config.apiUrl);
    if (_veniceCapabilitiesBaseUrl != baseUrl) {
      return null;
    }
    return _veniceModelCapabilities[config.model];
  }

  VeniceSecurityStatus _statusForVeniceAttestation(
    VeniceAttestationResult attestation, {
    required bool isE2eeTarget,
  }) {
    if (!attestation.policyPassed) {
      return VeniceSecurityStatus.failed;
    }
    if (!isE2eeTarget) {
      return VeniceSecurityStatus.teeOnlyPlaintext;
    }
    return attestation.trustLevel ==
            VeniceAttestationTrustLevel.locallyVerifiedChain
        ? VeniceSecurityStatus.e2eeVerified
        : VeniceSecurityStatus.e2eeActive;
  }

  /// Fetches and caches Venice model capabilities from `GET /models`.
  Future<List<VeniceModelCapabilities>> fetchVeniceModelCapabilities(
    LLMConfig config, {
    CancelToken? cancelToken,
  }) async {
    final baseUrl = _normalizeBaseUrl(config.apiUrl);
    final models = await VeniceTeeService.fetchModelCapabilities(
      _dio,
      apiUrl: config.apiUrl,
      apiKey: config.apiKey,
      cancelToken: cancelToken,
    );
    if (_veniceCapabilitiesBaseUrl != baseUrl) {
      _veniceModelCapabilities.clear();
      _veniceCapabilitiesBaseUrl = baseUrl;
    }
    for (final cap in models) {
      _veniceModelCapabilities[cap.id] = cap;
    }
    veniceModelCapabilitiesNotifier.value =
        Map<String, VeniceModelCapabilities>.unmodifiable(
      _veniceModelCapabilities,
    );
    final activeCap = _veniceModelCapabilities[config.model];
    if (activeCap != null &&
        (veniceSecurityState.value.modelId == null ||
            veniceSecurityState.value.modelId == config.model)) {
      veniceSecurityState.value = veniceSecurityState.value.copyWith(
        modelId: config.model,
        modelCapabilities: activeCap,
        updatedAt: DateTime.now().toUtc(),
      );
    }
    return models;
  }

  /// Fetches a fresh 32-byte client-nonce TEE attestation for [config.model],
  /// verifies it locally (including Intel TD_QE identity and TOFU measurement
  /// pinning), updates [veniceSecurityState], and caches passing attestations
  /// keyed by `(baseUrl, model, strict, e2ee)`.
  Future<VeniceAttestationResult> verifyVeniceEnclave(
    LLMConfig config, {
    bool updateSharedState = true,
    CancelToken? cancelToken,
  }) async {
    // Venice E2EE is always strict: only a locally verified chain passes.
    const requireVerifiedChain = true;
    final isE2eeTarget = config.provider == LLMProvider.venice;
    final cacheKey = _veniceAttestationCacheKey(
      config.apiUrl,
      config.model,
      requireVerifiedChain: requireVerifiedChain,
      isE2eeTarget: isE2eeTarget,
    );
    final cap = _cachedVeniceCapability(config);
    // A different endpoint counts as a change too: an earlier reply's
    // signature state must not carry over to another Venice endpoint, even if
    // the previous request failed and had no retained completion record.
    final normalizedEndpoint = _normalizedVeniceEndpoint(config.apiUrl);
    final lastRecord = _latestVeniceRequestRecord;
    final endpointChanged = (_lastVeniceStateEndpoint != null &&
            _lastVeniceStateEndpoint != normalizedEndpoint) ||
        (lastRecord != null &&
            _normalizedVeniceEndpoint(lastRecord.apiUrl) !=
                normalizedEndpoint);
    final modelChanged = (veniceSecurityState.value.modelId != null &&
            veniceSecurityState.value.modelId != config.model) ||
        endpointChanged;
    if (updateSharedState) {
      _lastVeniceStateEndpoint = normalizedEndpoint;
      if (modelChanged) {
        _veniceCompletedRequests.clear();
        _latestVeniceRequestRecord = null;
      }
      // T-9: Re-verifying the enclave for the same model must not wipe an
      // earlier reply's unverified/failed signature state.
      veniceSecurityState.value = veniceSecurityState.value.copyWith(
        status: VeniceSecurityStatus.verifying,
        modelId: config.model,
        modelCapabilities: cap,
        clearModelCapabilities: cap == null && modelChanged,
        signatureStatus: modelChanged ? VeniceSignatureStatus.none : null,
        clearLastSignatureVerification: modelChanged,
        clearLastRequestId: modelChanged,
        hasUnverifiedReasoning: modelChanged ? false : null,
        clearErrorMessage: true,
        updatedAt: DateTime.now().toUtc(),
      );
    }

    try {
      final rawAttestation = await VeniceTeeService.fetchAndVerifyAttestation(
        _dio,
        apiUrl: config.apiUrl,
        apiKey: config.apiKey,
        modelId: config.model,
        trustedRootFingerprints: _veniceTrustedRootFingerprints,
        verificationTime: _veniceVerificationClock?.call(),
        requireVerifiedChain: requireVerifiedChain,
        pinPolicy: _venicePinPolicy,
        cancelToken: cancelToken,
      );
      VeniceAttestationResult attestation;
      if (isE2eeTarget) {
        attestation = rawAttestation;
      } else {
        final teeEval = VeniceTeeService.evaluateTeeAttestationPolicy(
          rawAttestation,
          config.model,
          trustedRootFingerprints: _veniceTrustedRootFingerprints,
          verificationTime: _veniceVerificationClock?.call(),
          requireVerifiedChain: requireVerifiedChain,
          pinPolicy: _venicePinPolicy,
        );
        attestation = rawAttestation.copyWith(
          keyBoundLocally: teeEval.keyBoundLocally,
          nonceBoundLocally: teeEval.nonceBoundLocally,
          nonceBindingMethod: teeEval.nonceBindingMethod,
          tdxQuoteSignatureVerified: teeEval.tdxQuoteSignatureVerified,
          qeReportBindingVerified: teeEval.qeReportBindingVerified,
          pckCertChainVerified: teeEval.pckCertChainVerified,
          measurementsPinnedAndVerified: teeEval.measurementsPinnedAndVerified,
          qeIdentityVerified: teeEval.qeIdentityVerified,
          tcbPolicyVerified: teeEval.tcbPolicyVerified,
          trustLevel: teeEval.trustLevel,
          policyPassed: teeEval.passed,
          policyFailures: teeEval.failures,
        );
      }

      if (attestation.policyPassed && attestation.parsedTdxQuote != null) {
        // H1 / R2 / S6: Verify Intel PCK CRL & Root CA CRL revocation before
        // accepting or TOFU-pinning the enclave. Cached in SQLCipher until
        // nextUpdate; fails closed on revoked, expired, or unverified CRLs.
        if (_enforceIntelCrl) {
          final crlInfo = attestation.parsedTdxQuote!.pckChainCrlInfo;
          final IntelCrlVerificationResult crlResult;
          if (crlInfo == null) {
            crlResult = const IntelCrlVerificationResult(
              passed: false,
              error:
                  'PCK certificate serial numbers are missing; cannot verify Intel CRL revocation.',
            );
          } else {
            crlResult = await VeniceIntelCrlService.verifyPckChainRevocation(
              _dio,
              chainInfo: crlInfo,
              store: _veniceIntelCrlStore,
              verificationTime: _veniceVerificationClock?.call(),
            );
          }
          if (!crlResult.passed) {
            final crlReason = crlResult.error ??
                'Intel PCK/Root CA CRL revocation verification failed.';
            attestation = attestation.copyWith(
              policyPassed: false,
              trustLevel: VeniceAttestationTrustLevel.failed,
              intelCrlChecked: false,
              intelCrlFromCache: crlResult.fromCache,
              intelCrlNextUpdate: crlResult.nextUpdate,
              intelCrlCaType: crlResult.caType,
              policyFailures: List<String>.unmodifiable(<String>[
                ...attestation.policyFailures,
                crlReason,
              ]),
            );
            _veniceAttestationCache.remove(cacheKey);
            if (updateSharedState) {
              veniceSecurityState.value = veniceSecurityState.value.copyWith(
                status: VeniceSecurityStatus.failed,
                modelId: config.model,
                modelCapabilities: cap,
                attestation: attestation,
                tofuStatus: VeniceTofuPinStatus.none,
                clearTofuMeasurements: true,
                hasUnverifiedReasoning: false,
                clearNrasResult: true,
                errorMessage: crlReason,
                updatedAt: DateTime.now().toUtc(),
              );
            }
            return attestation;
          }
          attestation = attestation.copyWith(
            intelCrlChecked: true,
            intelCrlFromCache: crlResult.fromCache,
            intelCrlNextUpdate: crlResult.nextUpdate,
            intelCrlCaType: crlResult.caType,
          );
        }

        // S6 TOFU measurement pinning: remember first-use MRTD/RTMR set and
        // fail closed on any subsequent change until explicitly accepted.
        if (cancelToken?.cancelError case final error?) throw error;
        final observed = VeniceEnclaveMeasurements.fromParsedQuote(
          attestation.parsedTdxQuote!,
        );
        final tofuResult = await _veniceTofuPinStore.verifyOrPin(
          apiUrl: config.apiUrl,
          modelId: config.model,
          observed: observed,
          now: _veniceVerificationClock?.call(),
        );
        if (tofuResult.status == VeniceTofuPinStatus.changed) {
          final alertReason = tofuResult.message ??
              'Venice enclave code fingerprint changed since first use. '
                  'Refusing to proceed until you inspect and explicitly accept the new fingerprint.';
          attestation = attestation.copyWith(
            policyPassed: false,
            trustLevel: VeniceAttestationTrustLevel.failed,
            policyFailures: List<String>.unmodifiable(<String>[
              ...attestation.policyFailures,
              alertReason,
            ]),
            tofuStatus: VeniceTofuPinStatus.changed,
            tofuPinnedMeasurements: tofuResult.pinned?.measurements,
            tofuObservedMeasurements: tofuResult.observed,
          );
          _veniceAttestationCache.remove(cacheKey);
          if (updateSharedState) {
            veniceSecurityState.value = veniceSecurityState.value.copyWith(
              status: VeniceSecurityStatus.failed,
              modelId: config.model,
              modelCapabilities: cap,
              attestation: attestation,
              tofuStatus: VeniceTofuPinStatus.changed,
              tofuPinnedMeasurements: tofuResult.pinned?.measurements,
              tofuObservedMeasurements: tofuResult.observed,
              hasUnverifiedReasoning: false,
              clearNrasResult: true,
              errorMessage: alertReason,
              updatedAt: DateTime.now().toUtc(),
            );
          }
          return attestation;
        }

        attestation = attestation.copyWith(
          tofuStatus: tofuResult.status,
          tofuPinnedMeasurements: tofuResult.pinned?.measurements,
          tofuObservedMeasurements: tofuResult.observed,
        );
        _veniceAttestationCache[cacheKey] = attestation;
        if (updateSharedState) {
          final currentState = veniceSecurityState.value;
          final nextStatus = _statusAfterEnclaveReverify(
            attestation: attestation,
            isE2eeTarget: isE2eeTarget,
            currentState: currentState,
            modelChanged: modelChanged,
          );
          veniceSecurityState.value = currentState.copyWith(
            status: nextStatus,
            modelId: config.model,
            modelCapabilities: cap,
            attestation: attestation,
            tofuStatus: tofuResult.status,
            tofuPinnedMeasurements: tofuResult.pinned?.measurements,
            tofuObservedMeasurements: tofuResult.observed,
            hasUnverifiedReasoning: modelChanged ? false : null,
            clearLastRequestId: modelChanged,
            clearNrasResult: true,
            clearErrorMessage: true,
            updatedAt: DateTime.now().toUtc(),
          );
        }
      } else if (attestation.policyPassed) {
        _veniceAttestationCache[cacheKey] = attestation;
        if (updateSharedState) {
          final currentState = veniceSecurityState.value;
          final nextStatus = _statusAfterEnclaveReverify(
            attestation: attestation,
            isE2eeTarget: isE2eeTarget,
            currentState: currentState,
            modelChanged: modelChanged,
          );
          veniceSecurityState.value = currentState.copyWith(
            status: nextStatus,
            modelId: config.model,
            modelCapabilities: cap,
            attestation: attestation,
            tofuStatus: VeniceTofuPinStatus.none,
            clearTofuMeasurements: true,
            hasUnverifiedReasoning: modelChanged ? false : null,
            clearLastRequestId: modelChanged,
            clearNrasResult: true,
            clearErrorMessage: true,
            updatedAt: DateTime.now().toUtc(),
          );
        }
      } else {
        _veniceAttestationCache.remove(cacheKey);
        if (updateSharedState) {
          final reason = attestation.policyFailures.isNotEmpty
              ? attestation.policyFailures.join(' ')
              : 'Venice TEE attestation verification failed.';
          veniceSecurityState.value = veniceSecurityState.value.copyWith(
            status: VeniceSecurityStatus.failed,
            modelId: config.model,
            modelCapabilities: cap,
            attestation: attestation,
            tofuStatus: VeniceTofuPinStatus.none,
            clearTofuMeasurements: true,
            hasUnverifiedReasoning: false,
            clearNrasResult: true,
            errorMessage: reason,
            updatedAt: DateTime.now().toUtc(),
          );
        }
      }
      return attestation;
    } catch (e) {
      _veniceAttestationCache.remove(cacheKey);
      if (updateSharedState) {
        veniceSecurityState.value = veniceSecurityState.value.copyWith(
          status: VeniceSecurityStatus.failed,
          modelId: config.model,
          modelCapabilities: cap,
          hasUnverifiedReasoning: false,
          errorMessage: 'Enclave attestation request failed: $e',
          updatedAt: DateTime.now().toUtc(),
        );
      }
      rethrow;
    }
  }

  /// Explicitly accepts the newly observed Venice enclave measurements from
  /// the current [veniceSecurityState] TOFU-changed alert for [config.model],
  /// persists the new pin, clears cached attestations, and optionally
  /// re-verifies the enclave (S6).
  Future<void> acceptChangedVeniceEnclaveFingerprint(
    LLMConfig config, {
    bool reverify = true,
  }) async {
    final current = veniceSecurityState.value;
    final effectiveStatus = current.tofuStatus != VeniceTofuPinStatus.none
        ? current.tofuStatus
        : (current.attestation?.tofuStatus ?? VeniceTofuPinStatus.none);
    final observed = current.tofuObservedMeasurements ??
        current.attestation?.tofuObservedMeasurements;
    if (effectiveStatus != VeniceTofuPinStatus.changed || observed == null) {
      throw const VeniceE2eeSecurityException(
        'no_changed_tofu_fingerprint',
        'There is no pending Venice enclave code fingerprint change to accept.',
      );
    }
    if (current.modelId != null &&
        current.modelId!.isNotEmpty &&
        current.modelId != config.model) {
      throw VeniceE2eeSecurityException(
        'tofu_model_mismatch',
        'Observed enclave fingerprint change belongs to model "${current.modelId}", not "${config.model}".',
      );
    }
    final normalizedEndpoint = _normalizedVeniceEndpoint(config.apiUrl);
    if (_lastVeniceStateEndpoint != null &&
        _lastVeniceStateEndpoint != normalizedEndpoint) {
      throw const VeniceE2eeSecurityException(
        'tofu_endpoint_mismatch',
        'Observed enclave fingerprint change belongs to a different Venice endpoint.',
      );
    }
    await _veniceTofuPinStore.acceptNewMeasurements(
      apiUrl: config.apiUrl,
      modelId: config.model,
      observed: observed,
      now: _veniceVerificationClock?.call(),
    );
    clearVeniceAttestationCache(resetSecurityState: true);
    if (reverify && config.apiKey.isNotEmpty) {
      await verifyVeniceEnclave(config);
    }
  }

  static String _normalizedVeniceEndpoint(String apiUrl) {
    var value = apiUrl.trim().toLowerCase();
    while (value.endsWith('/')) {
      value = value.substring(0, value.length - 1);
    }
    return value;
  }

  void _recordVeniceCompletedRequest(_VeniceRequestVerificationRecord record) {
    _veniceCompletedRequests[record.requestId] = record;
    while (_veniceCompletedRequests.length > _maxStoredVeniceRequestRecords) {
      _veniceCompletedRequests.remove(_veniceCompletedRequests.keys.first);
    }
    if (record.requestSeq >= (_latestVeniceRequestRecord?.requestSeq ?? 0)) {
      _latestVeniceRequestRecord = record;
    }
  }

  VeniceSecurityStatus _statusAfterEnclaveReverify({
    required VeniceAttestationResult attestation,
    required bool isE2eeTarget,
    required VeniceConnectionSecurityState currentState,
    required bool modelChanged,
  }) {
    if (!modelChanged) {
      if (currentState.signatureStatus == VeniceSignatureStatus.failed) {
        return VeniceSecurityStatus.failed;
      }
      final hasUnverifiedReply =
          currentState.signatureStatus == VeniceSignatureStatus.unverified ||
              currentState.signatureStatus == VeniceSignatureStatus.error ||
              (currentState.lastRequestId != null &&
                  currentState.signatureStatus !=
                      VeniceSignatureStatus.verified);
      if (hasUnverifiedReply) {
        return VeniceSecurityStatus.e2eeUnverifiedResponse;
      }
    }
    return _statusForVeniceAttestation(
      attestation,
      isE2eeTarget: isE2eeTarget,
    );
  }

  Future<VeniceSignatureVerificationResult> _verifyRequestRecordSignature(
    _VeniceRequestVerificationRecord record, {
    required String apiKey,
    required bool updateSharedState,
    bool allowSameRequestReverify = false,
    bool Function()? isStillLatest,
    CancelToken? cancelToken,
  }) async {
    VeniceSignatureVerificationResult result;
    try {
      result = await VeniceTeeService.verifyCompletionSignatureByHashes(
        _dio,
        apiUrl: record.apiUrl,
        apiKey: apiKey,
        modelId: record.modelId,
        requestId: record.requestId,
        expectedSigningAddress: record.signingAddress,
        expectedRequestHash: record.expectedRequestHash,
        expectedContentHash: record.expectedContentHash,
        expectedCombinedReasoningContentHash:
            record.expectedCombinedReasoningContentHash,
        expectedRawResponseHash: record.expectedRawResponseHash,
        allowSameRequestReverify: allowSameRequestReverify,
        cancelToken: cancelToken,
      );
    } catch (e) {
      result = VeniceSignatureVerificationResult(
        requestId: record.requestId,
        verified: false,
        status: VeniceSignatureStatus.error,
        expectedAddress: record.signingAddress,
        error: 'Venice response signature check threw an error: $e',
        verifiedAt: DateTime.now().toUtc(),
      );
    }

    final hasUnverifiedReasoning =
        record.hasReasoning && result.reasoningCoveredBySignature != true;

    // Re-check after the network await: a newer request may have started, and
    // this older result must not overwrite its state.
    if (updateSharedState && (isStillLatest?.call() ?? true)) {
      if (result.status == VeniceSignatureStatus.verified) {
        veniceSecurityState.value = veniceSecurityState.value.copyWith(
          status: _statusForVeniceAttestation(
            record.attestation,
            isE2eeTarget: true,
          ),
          modelId: record.modelId,
          modelCapabilities: record.modelCapabilities,
          attestation: record.attestation,
          lastRequestId: record.requestId,
          lastSignatureVerification: result,
          signatureStatus: VeniceSignatureStatus.verified,
          encryptedChunksDecrypted: record.encryptedChunksDecrypted,
          hasPlaintextAssistantHistory: record.hasPlaintextAssistantHistory,
          tofuStatus: record.attestation.tofuStatus,
          tofuPinnedMeasurements: record.attestation.tofuPinnedMeasurements,
          tofuObservedMeasurements: record.attestation.tofuObservedMeasurements,
          hasUnverifiedReasoning: hasUnverifiedReasoning,
          clearErrorMessage: true,
          updatedAt: DateTime.now().toUtc(),
        );
      } else if (result.status == VeniceSignatureStatus.failed) {
        veniceSecurityState.value = veniceSecurityState.value.copyWith(
          status: VeniceSecurityStatus.failed,
          modelId: record.modelId,
          modelCapabilities: record.modelCapabilities,
          attestation: record.attestation,
          lastRequestId: record.requestId,
          lastSignatureVerification: result,
          signatureStatus: VeniceSignatureStatus.failed,
          encryptedChunksDecrypted: record.encryptedChunksDecrypted,
          hasPlaintextAssistantHistory: record.hasPlaintextAssistantHistory,
          tofuStatus: record.attestation.tofuStatus,
          tofuPinnedMeasurements: record.attestation.tofuPinnedMeasurements,
          tofuObservedMeasurements: record.attestation.tofuObservedMeasurements,
          hasUnverifiedReasoning: false,
          errorMessage: result.error ??
              'Venice response signature failed verification against attested enclave key.',
          updatedAt: DateTime.now().toUtc(),
        );
      } else {
        veniceSecurityState.value = veniceSecurityState.value.copyWith(
          status: VeniceSecurityStatus.e2eeUnverifiedResponse,
          modelId: record.modelId,
          modelCapabilities: record.modelCapabilities,
          attestation: record.attestation,
          lastRequestId: record.requestId,
          lastSignatureVerification: result,
          signatureStatus: VeniceSignatureStatus.error,
          encryptedChunksDecrypted: record.encryptedChunksDecrypted,
          hasPlaintextAssistantHistory: record.hasPlaintextAssistantHistory,
          tofuStatus: record.attestation.tofuStatus,
          tofuPinnedMeasurements: record.attestation.tofuPinnedMeasurements,
          tofuObservedMeasurements: record.attestation.tofuObservedMeasurements,
          hasUnverifiedReasoning: false,
          errorMessage: result.error,
          updatedAt: DateTime.now().toUtc(),
        );
      }
    }
    return result;
  }

  /// Fetches `/tee/signature` for a specific [requestId] (or the most recent
  /// completed Venice E2EE request) and verifies its EIP-191 signature against
  /// that request's own locally attested enclave signing key and request hash.
  Future<VeniceSignatureVerificationResult> verifyLastVeniceSignature(
    LLMConfig config, {
    String? requestId,
  }) async {
    final now = DateTime.now().toUtc();
    final record = requestId != null
        ? _veniceCompletedRequests[requestId]
        : _latestVeniceRequestRecord;

    final configEndpoint = _normalizedVeniceEndpoint(config.apiUrl);
    final endpointMatches = record != null &&
        _normalizedVeniceEndpoint(record.apiUrl) == configEndpoint &&
        (config.model.isEmpty || record.modelId == config.model);

    if (record == null || !endpointMatches) {
      final missingResult = VeniceSignatureVerificationResult(
        requestId: requestId ?? '',
        verified: false,
        status: VeniceSignatureStatus.error,
        error:
            'No recent Venice completion or attested signing address available to verify.',
        verifiedAt: now,
      );
      veniceSecurityState.value = veniceSecurityState.value.copyWith(
        lastSignatureVerification: missingResult,
        signatureStatus: VeniceSignatureStatus.error,
        errorMessage: missingResult.error,
        updatedAt: now,
      );
      return missingResult;
    }

    final capturedSeq = _veniceRequestSeq;
    final capturedModel = veniceSecurityState.value.modelId;
    final capturedEndpoint = _lastVeniceStateEndpoint;

    return _verifyRequestRecordSignature(
      record,
      apiKey: config.apiKey,
      updateSharedState: true,
      allowSameRequestReverify: true,
      isStillLatest: () =>
          _veniceRequestSeq == capturedSeq &&
          veniceSecurityState.value.modelId == capturedModel &&
          _lastVeniceStateEndpoint == capturedEndpoint &&
          _veniceCompletedRequests.containsKey(record.requestId),
    );
  }

  /// Submits the attested NVIDIA GPU evidence directly to NVIDIA NRAS v3,
  /// verifies the NRAS JWT signature against NVIDIA's JWKS, and binds
  /// `eat_nonce` to the client's attestation nonce.
  Future<NvidiaNrasVerificationResult> verifyVeniceNvidiaNras({
    String jwksUrl = VeniceTeeService.nrasJwksUrl,
    DateTime? verificationTime,
  }) async {
    final now = DateTime.now().toUtc();
    final attestation = veniceSecurityState.value.attestation;
    final nvidiaPayload = attestation?.nvidiaPayload;
    final clientNonce = attestation?.clientNonce ?? '';
    if (nvidiaPayload == null || clientNonce.isEmpty) {
      final missingResult = NvidiaNrasVerificationResult(
        verified: false,
        error: nvidiaPayload == null
            ? 'No NVIDIA GPU attestation payload available. Verify enclave attestation first.'
            : 'Missing client attestation nonce for NVIDIA NRAS verification.',
        checkedAt: now,
      );
      veniceSecurityState.value = veniceSecurityState.value.copyWith(
        nrasResult: missingResult,
        updatedAt: now,
      );
      return missingResult;
    }

    final result = await VeniceTeeService.verifyNvidiaNras(
      _dio,
      nvidiaPayload,
      clientNonce: clientNonce,
      jwksUrl: jwksUrl,
      verificationTime: verificationTime ?? _veniceVerificationClock?.call(),
    );
    veniceSecurityState.value = veniceSecurityState.value.copyWith(
      nrasResult: result,
      updatedAt: DateTime.now().toUtc(),
    );
    return result;
  }

  /// The Venice provider is E2EE-only: every Venice request goes through the
  /// fail-closed E2EE pipeline, and a model without E2EE support is refused
  /// rather than sent in plaintext.
  bool _isVeniceE2eeModel(LLMConfig config) =>
      config.provider == LLMProvider.venice;

  String _stripTrailingSlashes(String url) {
    return _normalizeBaseUrl(url);
  }

  void _setVeniceFailedState({
    required String modelId,
    VeniceModelCapabilities? modelCapabilities,
    VeniceAttestationResult? attestation,
    VeniceSignatureStatus? signatureStatus,
    required String errorMessage,
  }) {
    veniceSecurityState.value = veniceSecurityState.value.copyWith(
      status: VeniceSecurityStatus.failed,
      modelId: modelId,
      modelCapabilities: modelCapabilities,
      attestation: attestation,
      signatureStatus: signatureStatus,
      errorMessage: errorMessage,
      updatedAt: DateTime.now().toUtc(),
    );
  }

  /// Per-request tokens for all in-flight HTTP requests so concurrent calls
  /// never overwrite each other's cancellation handle (E-6).
  final Set<CancelToken> _activeCancelTokens = <CancelToken>{};
  static const int _maxTrackedCancelTokens = 64;

  CancelToken _newCancelToken([CancelToken? provided]) {
    final token = provided ?? CancelToken();
    _activeCancelTokens.add(token);
    while (_activeCancelTokens.length > _maxTrackedCancelTokens) {
      _activeCancelTokens.remove(_activeCancelTokens.first);
    }
    token.whenCancel.whenComplete(() => _activeCancelTokens.remove(token));
    return token;
  }

  void _releaseCancelToken(CancelToken token) {
    _activeCancelTokens.remove(token);
  }

  bool _isGroqCompound(LLMConfig config) {
    final host = Uri.tryParse(config.apiUrl)?.host.toLowerCase();
    return host == 'api.groq.com' &&
        config.model.toLowerCase().contains('compound');
  }

  List<Map<String, dynamic>> _prepareOpenAIMessages(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) {
    if (!_isGroqCompound(config) ||
        messages.isEmpty ||
        messages.last['role'] != 'assistant') {
      return messages;
    }

    return [
      ...messages,
      const {'role': 'user', 'content': 'Continue.'},
    ];
  }

  /// Abort all currently active requests, if any.
  void cancelActiveRequest() {
    clearChutesSecurity();
    final tokens = List<CancelToken>.of(_activeCancelTokens);
    _activeCancelTokens.clear();
    for (final token in tokens) {
      if (!token.isCancelled) {
        token.cancel('Cancelled by user');
      }
    }
  }

  /// Executes one non-streaming provider turn with native tool calling.
  /// Provider-native assistant messages are returned unchanged so signatures
  /// and tool-call identities can be replayed on the next round.
  Future<ToolProviderTurn> generateToolTurn({
    required List<Map<String, dynamic>> baseMessages,
    required List<Map<String, dynamic>> continuationMessages,
    required LLMConfig config,
    required ToolCallingConfiguration toolConfiguration,
    required ToolCallingAdapter adapter,
    required ToolCancellationToken cancellationToken,
  }) async {
    cancellationToken.throwIfCancelled();
    final responseTokens = _contextWindowService.effectiveResponseTokenLimit(
      contextLength: config.contextLength,
      requestedTokens: config.maxTokens,
    );
    config = config.copyWith(maxTokens: responseTokens);
    final fittedBase = _contextWindowService
        .fit(
          baseMessages,
          contextLength: config.contextLength,
          responseTokens: responseTokens,
        )
        .messages;

    return switch (config.provider) {
      LLMProvider.claude => _generateClaudeToolTurn(
          fittedBase,
          continuationMessages,
          config,
          toolConfiguration,
          adapter,
          cancellationToken,
        ),
      LLMProvider.gemini => _generateGeminiToolTurn(
          fittedBase,
          continuationMessages,
          config,
          toolConfiguration,
          adapter,
          cancellationToken,
        ),
      LLMProvider.openAICompatible ||
      LLMProvider.openai ||
      LLMProvider.deepSeek ||
      LLMProvider.qwen ||
      LLMProvider.openRouter ||
      LLMProvider.siliconFlow ||
      LLMProvider.moonshot ||
      LLMProvider.zai ||
      LLMProvider.miniMax ||
      LLMProvider.venice =>
        _generateOpenAiToolTurn(
          fittedBase,
          continuationMessages,
          config,
          toolConfiguration,
          adapter,
          cancellationToken,
        ),
      LLMProvider.chutes ||
      LLMProvider.ollama ||
      LLMProvider.koboldCpp =>
        throw const ToolProtocolException(
          'unsupported_provider',
          'The selected provider does not support the tool loop.',
        ),
    };
  }

  Future<ToolProviderTurn> _generateOpenAiToolTurn(
    List<Map<String, dynamic>> baseMessages,
    List<Map<String, dynamic>> continuationMessages,
    LLMConfig config,
    ToolCallingConfiguration toolConfiguration,
    ToolCallingAdapter adapter,
    ToolCancellationToken cancellationToken,
  ) async {
    if (_isVeniceE2eeModel(config)) {
      throw const ToolProtocolException(
        'e2ee_tools_disabled',
        'Native tool calling is disabled in Venice E2EE mode because tool definitions are sent unencrypted.',
      );
    }
    final endpoint = '${config.apiUrl}/chat/completions';
    final baseRequest = <String, dynamic>{
      'model': config.model,
      'messages': _prepareOpenAIMessages(
        [...baseMessages, ...continuationMessages],
        config,
      ),
      ..._openAiCoreParameters(config),
      ..._openAiOptionalParameters(config),
    };
    _applyOpenRouterRouting(baseRequest, config);
    if (config.provider != LLMProvider.openai) {
      baseRequest.addAll(_openAiExtendedParameters(config));
    }
    _applyOpenAIReasoning(baseRequest, config);
    final data = await _postToolJson(
      endpoint: endpoint,
      data: adapter.decorateRequest(baseRequest, toolConfiguration),
      headers: {
        'Authorization': 'Bearer ${config.apiKey}',
        'Content-Type': 'application/json',
      },
      cancellationToken: cancellationToken,
    );
    final choices = toolObjectList(data['choices']);
    final rawMessage =
        choices.isEmpty ? null : toolObject(choices.first['message']);
    if (rawMessage == null) {
      throw const ToolProtocolException(
        'invalid_provider_response',
        'The provider returned no assistant message.',
      );
    }
    return ToolProviderTurn(
      assistant: adapter.parseResponse(data),
      continuationMessage: rawMessage,
    );
  }

  Future<ToolProviderTurn> _generateClaudeToolTurn(
    List<Map<String, dynamic>> baseMessages,
    List<Map<String, dynamic>> continuationMessages,
    LLMConfig config,
    ToolCallingConfiguration toolConfiguration,
    ToolCallingAdapter adapter,
    ToolCancellationToken cancellationToken,
  ) async {
    final system = baseMessages
        .where((message) => message['role'] == 'system')
        .map((message) => message['content']?.toString() ?? '')
        .where((content) => content.isNotEmpty)
        .join('\n\n');
    final messages = _mergeNativeMessages([
      for (final message in baseMessages)
        if (message['role'] != 'system') _claudeMessage(message),
      ...continuationMessages,
    ]);
    final baseRequest = <String, dynamic>{
      'model': config.model,
      ..._claudeParameters(config),
      if (system.isNotEmpty) 'system': system,
      'messages': messages,
    };
    final data = await _postToolJson(
      endpoint: '${config.apiUrl}/v1/messages',
      data: adapter.decorateRequest(baseRequest, toolConfiguration),
      headers: {
        'x-api-key': config.apiKey,
        'anthropic-version': '2023-06-01',
        'Content-Type': 'application/json',
      },
      cancellationToken: cancellationToken,
    );
    final content = data['content'];
    if (content is! List) {
      throw const ToolProtocolException(
        'invalid_provider_response',
        'Claude returned no assistant content.',
      );
    }
    return ToolProviderTurn(
      assistant: adapter.parseResponse(data),
      continuationMessage: {'role': 'assistant', 'content': content},
    );
  }

  Future<ToolProviderTurn> _generateGeminiToolTurn(
    List<Map<String, dynamic>> baseMessages,
    List<Map<String, dynamic>> continuationMessages,
    LLMConfig config,
    ToolCallingConfiguration toolConfiguration,
    ToolCallingAdapter adapter,
    ToolCancellationToken cancellationToken,
  ) async {
    final system = baseMessages
        .where((message) => message['role'] == 'system')
        .map((message) => message['content']?.toString() ?? '')
        .where((content) => content.isNotEmpty)
        .join('\n\n');
    final generationConfig = <String, dynamic>{
      ..._geminiParameters(config),
    };
    _applyGeminiThinking(generationConfig, config);
    final baseRequest = <String, dynamic>{
      'contents': _mergeNativeMessages([
        for (final message in baseMessages)
          if (message['role'] != 'system') _geminiMessage(message),
        ...continuationMessages,
      ]),
      if (system.isNotEmpty)
        'systemInstruction': {
          'parts': [
            {'text': system},
          ],
        },
      'generationConfig': generationConfig,
    };
    final data = await _postToolJson(
      endpoint:
          '${config.apiUrl}/models/${Uri.encodeComponent(config.model)}:generateContent',
      data: adapter.decorateRequest(baseRequest, toolConfiguration),
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': config.apiKey,
      },
      cancellationToken: cancellationToken,
    );
    final candidates = toolObjectList(data['candidates']);
    final content =
        candidates.isEmpty ? null : toolObject(candidates.first['content']);
    if (content == null) {
      throw const ToolProtocolException(
        'invalid_provider_response',
        'Gemini returned no assistant content.',
      );
    }
    return ToolProviderTurn(
      assistant: adapter.parseResponse(data),
      continuationMessage: {...content, 'role': content['role'] ?? 'model'},
    );
  }

  Future<Map<String, dynamic>> _postToolJson({
    required String endpoint,
    required Map<String, dynamic> data,
    required Map<String, String> headers,
    required ToolCancellationToken cancellationToken,
  }) async {
    final cancelToken = _newCancelToken();
    cancellationToken.whenCancelled((reason) {
      if (!cancelToken.isCancelled) cancelToken.cancel(reason);
    });
    try {
      final response = await _dio.post<Object?>(
        endpoint,
        options: Options(headers: headers, validateStatus: (_) => true),
        data: data,
        cancelToken: cancelToken,
      );
      cancellationToken.throwIfCancelled();
      final status = response.statusCode;
      if (status == null || status < 200 || status >= 300) {
        throw ToolProtocolException(
          'provider_http_error',
          'The tool request failed with HTTP ${status ?? 'unknown'}.',
        );
      }
      final body = response.data;
      if (body is Map<String, dynamic>) return body;
      if (body is Map) return Map<String, dynamic>.from(body);
      throw const ToolProtocolException(
        'invalid_provider_response',
        'The provider returned a non-object response.',
      );
    } on DioException catch (error) {
      final inner = error.error;
      if (inner is CleartextHttpBlockedException) {
        throw ToolProtocolException('policy_blocked', inner.message);
      }
      if (inner is AiDataSharingConsentRequiredException) {
        throw ToolProtocolException(
          'consent_required',
          error.message ??
              'Remote AI data sharing is disabled. Enable it in Settings > Privacy.',
        );
      }
      if (cancellationToken.isCancelled ||
          error.type == DioExceptionType.cancel ||
          CancelToken.isCancel(error)) {
        throw const ToolProtocolException(
          'cancelled',
          'Tool generation was cancelled.',
        );
      }
      throw const ToolProtocolException(
        'provider_request_failed',
        'The tool request could not reach the provider.',
      );
    } finally {
      _releaseCancelToken(cancelToken);
    }
  }

  static Map<String, dynamic> _claudeMessage(Map<String, dynamic> message) {
    final role = message['role'] == 'assistant' ? 'assistant' : 'user';
    final content = message['content'];
    return {
      'role': role,
      'content': content is List
          ? content
          : [
              {'type': 'text', 'text': content?.toString() ?? ''},
            ],
    };
  }

  static Map<String, dynamic> _geminiMessage(Map<String, dynamic> message) {
    final role = message['role'] == 'assistant' ? 'model' : 'user';
    final content = message['content'];
    return {
      'role': role,
      'parts': content is List
          ? content
          : [
              {'text': content?.toString() ?? ''},
            ],
    };
  }

  static List<Map<String, dynamic>> _mergeNativeMessages(
    Iterable<Map<String, dynamic>> source,
  ) {
    final result = <Map<String, dynamic>>[];
    for (final message in source) {
      final role = message['role'];
      final partsKey = message.containsKey('parts') ? 'parts' : 'content';
      final parts = message[partsKey];
      final previous = result.isEmpty ? null : result.last;
      if (previous != null &&
          previous['role'] == role &&
          previous[partsKey] is List &&
          parts is List) {
        previous[partsKey] = [...(previous[partsKey] as List), ...parts];
      } else {
        result.add(Map<String, dynamic>.from(message));
      }
    }
    return result;
  }

  /// Claude models that use adaptive thinking (effort string instead of budget tokens)
  /// Aligned with SillyTavern's isAdaptiveModel detection
  static bool _isClaudeAdaptiveModel(String model) {
    // ST enables adaptive thinking by default only for Opus 4.7+;
    // newer Claude 5 family models are adaptive as well
    return RegExp(r'^claude-(opus-4-7|opus-5|sonnet-5|fable-5)')
        .hasMatch(model);
  }

  /// Apply Claude extended/adaptive thinking based on reasoningEffort.
  /// Ported from SillyTavern's calculateClaudeBudgetTokens.
  void _applyClaudeThinking(
    Map<String, dynamic> requestData,
    LLMConfig config, {
    required bool stream,
  }) {
    final effort = config.reasoningEffort;
    if (effort == ReasoningEffort.auto) return;

    // Thinking mode rejects assistant prefill: convert a trailing
    // assistant message to user (mirrors ST's fixThinkingPrefill)
    final messages = requestData['messages'];
    if (messages is List && messages.isNotEmpty) {
      final last = messages.last;
      if (last is Map && last['role'] == 'assistant') {
        messages[messages.length - 1] = {...last, 'role': 'user'};
      }
    }

    if (_isClaudeAdaptiveModel(config.model)) {
      // Adaptive thinking (Opus 4.6+): effort string, like Gemini 3
      final String level;
      switch (effort) {
        case ReasoningEffort.min:
        case ReasoningEffort.low:
          level = 'low';
          break;
        case ReasoningEffort.medium:
          level = 'medium';
          break;
        case ReasoningEffort.high:
          level = 'high';
          break;
        case ReasoningEffort.max:
          level = 'max';
          break;
        default:
          return;
      }
      requestData['thinking'] = {'type': 'adaptive'};
      requestData['output_config'] = {'effort': level};
      return;
    }

    // Traditional extended thinking: numeric budget tokens
    final maxTokens = requestData['max_tokens'] as int;
    int budget;
    switch (effort) {
      case ReasoningEffort.min:
        budget = 1024;
        break;
      case ReasoningEffort.low:
        budget = (maxTokens * 0.1).floor();
        break;
      case ReasoningEffort.medium:
        budget = (maxTokens * 0.25).floor();
        break;
      case ReasoningEffort.high:
        budget = (maxTokens * 0.5).floor();
        break;
      case ReasoningEffort.max:
        budget = (maxTokens * 0.95).floor();
        break;
      default:
        return;
    }
    if (budget < 1024) budget = 1024;
    if (!stream && budget > 21333) budget = 21333;

    // Claude thinking requires headroom above the budget
    if (maxTokens <= 1024) {
      requestData['max_tokens'] = maxTokens + 1024;
    }
    requestData['thinking'] = {
      'type': 'enabled',
      'budget_tokens': budget,
    };
  }

  /// Apply Gemini thinkingConfig based on reasoningEffort.
  /// Ported from SillyTavern's calculateGoogleBudgetTokens.
  void _applyGeminiThinking(
    Map<String, dynamic> generationConfig,
    LLMConfig config,
  ) {
    final effort = config.reasoningEffort;
    if (effort == ReasoningEffort.auto) return;

    final model = config.model;
    final maxTokens = generationConfig['maxOutputTokens'] as int;
    final thinkingConfig = <String, dynamic>{'includeThoughts': true};

    // Gemini 3.x models use thinkingLevel strings
    if (RegExp(r'gemini-3[.\d]*-pro').hasMatch(model)) {
      thinkingConfig['thinkingLevel'] =
          (effort == ReasoningEffort.high || effort == ReasoningEffort.max)
              ? 'high'
              : 'low';
    } else if (RegExp(r'gemini-3[.\d]*-flash').hasMatch(model)) {
      final String level;
      switch (effort) {
        case ReasoningEffort.min:
          level = 'minimal';
          break;
        case ReasoningEffort.low:
          level = 'low';
          break;
        case ReasoningEffort.medium:
          level = 'medium';
          break;
        default:
          level = 'high';
      }
      thinkingConfig['thinkingLevel'] = level;
    } else if (model.contains('flash') || model.contains('pro')) {
      // Gemini 2.x: numeric thinkingBudget
      final isPro = !model.contains('flash');
      final isFlashLite = model.contains('flash-lite');
      int budget;
      switch (effort) {
        case ReasoningEffort.min:
          budget = isPro ? 128 : 0;
          break;
        case ReasoningEffort.low:
          budget = (maxTokens * 0.1).floor();
          break;
        case ReasoningEffort.medium:
          budget = (maxTokens * 0.25).floor();
          break;
        case ReasoningEffort.high:
          budget = (maxTokens * 0.5).floor();
          break;
        case ReasoningEffort.max:
          budget = maxTokens;
          break;
        default:
          return;
      }
      final cap = isPro ? 32768 : 24576;
      if (budget > cap) budget = cap;
      if (isPro && budget < 128) budget = 128;
      if (isFlashLite && budget < 512) budget = 512;
      thinkingConfig['thinkingBudget'] = budget;
    } else {
      return;
    }

    generationConfig['thinkingConfig'] = thinkingConfig;
  }

  /// Apply Claude prompt caching (cache_control breakpoints).
  ///
  /// Marks the system prompt and the second-to-last user message with
  /// ephemeral cache_control so the stable prefix of the conversation is
  /// cached between turns (mirrors ST's system-prompt cache + cachingAtDepth).
  void _applyClaudePromptCaching(
    Map<String, dynamic> requestData,
    LLMConfig config,
  ) {
    if (!config.promptCacheEnabled) return;

    const cacheControl = {'type': 'ephemeral'};

    // System prompt -> text block with cache_control
    final system = requestData['system'];
    if (system is String && system.isNotEmpty) {
      requestData['system'] = [
        {'type': 'text', 'text': system, 'cache_control': cacheControl},
      ];
    }

    // Mark the second-to-last user message so the history prefix caches
    // incrementally as the chat grows
    final messages = requestData['messages'];
    if (messages is List) {
      final userIndexes = <int>[];
      for (var i = 0; i < messages.length; i++) {
        final msg = messages[i];
        if (msg is Map && msg['role'] == 'user') userIndexes.add(i);
      }
      if (userIndexes.length >= 2) {
        final target = userIndexes[userIndexes.length - 2];
        final msg = Map<String, dynamic>.from(messages[target] as Map);
        final content = msg['content'];
        if (content is String) {
          msg['content'] = [
            {'type': 'text', 'text': content, 'cache_control': cacheControl},
          ];
          messages[target] = msg;
        } else if (content is List && content.isNotEmpty) {
          final lastBlock = Map<String, dynamic>.from(content.last as Map);
          lastBlock['cache_control'] = cacheControl;
          content[content.length - 1] = lastBlock;
        }
      }
    }
  }

  /// Apply reasoning effort for OpenAI-compatible endpoints
  void _applyOpenAIReasoning(
    Map<String, dynamic> requestData,
    LLMConfig config,
  ) {
    final effort = config.reasoningEffort;
    if (effort == ReasoningEffort.auto) return;

    if (config.provider == LLMProvider.openRouter) {
      // OpenRouter uses a nested reasoning object with low/medium/high
      final String level;
      switch (effort) {
        case ReasoningEffort.min:
        case ReasoningEffort.low:
          level = 'low';
          break;
        case ReasoningEffort.medium:
          level = 'medium';
          break;
        default:
          level = 'high';
      }
      requestData['reasoning'] = {'effort': level};
      return;
    }

    // OpenAI-style reasoning_effort: minimal/low/medium/high
    final String value;
    switch (effort) {
      case ReasoningEffort.min:
        value = 'minimal';
        break;
      case ReasoningEffort.max:
        value = 'high';
        break;
      default:
        value = effort;
    }
    requestData['reasoning_effort'] = value;
  }

  /// Log a message to the console
  /// Always calls debugPrint so DebugLogService can capture logs in all build modes
  void _log(String message, {String? error, StackTrace? stackTrace}) {
    if (!kDebugMode) return;
    final timestamp = DateTime.now().toIso8601String();
    final logMessage = '[$timestamp] LLMService: $message';

    debugPrint(logMessage);
    if (error != null) {
      debugPrint('  Error: $error');
    }
    if (stackTrace != null) {
      debugPrint('  StackTrace: $stackTrace');
    }

    // Also log to developer console in debug builds only.
    developer.log(
      message,
      name: 'LLMService',
      error: error,
      stackTrace: stackTrace,
    );
  }

  /// Log request metadata only (never prompt or message content; debug only, R8).
  void _logRequest(
    String endpoint,
    Map<String, dynamic> data,
    LLMConfig config, {
    bool isE2ee = false,
  }) {
    if (!kDebugMode) return;
    final parsedEndpoint = Uri.tryParse(endpoint);
    final endpointHost = parsedEndpoint?.host ?? '(invalid)';
    _log('📤 REQUEST to ${config.provider.name}${isE2ee ? ' [E2EE]' : ''}');
    _log('Endpoint host: $endpointHost | Model: ${config.model} | Stream: ${isE2ee ? true : config.streamEnabled}');

    final messages = data['messages'] as List<dynamic>?;
    if (messages != null) {
      var totalChars = 0;
      for (final raw in messages) {
        if (raw is Map<String, dynamic>) {
          final contentValue = raw['content'];
          if (contentValue is String) {
            totalChars += contentValue.length;
          }
        }
      }
      _log('Messages: count=${messages.length}, totalChars=$totalChars');
    }

    final systemValue = data['system'];
    if (systemValue is String) {
      _log('System length: ${systemValue.length} chars');
    } else if (systemValue is List) {
      _log('System blocks: ${systemValue.length}');
    }

    final prompt = data['prompt'] as String?;
    if (prompt != null) {
      _log('Prompt length: ${prompt.length} chars');
    }
  }

  /// Log response metadata only (never response bodies; debug only, R8).
  void _logResponse(String provider, dynamic responseData,
      {int? statusCode, String? contentPreview}) {
    if (!kDebugMode) return;
    final previewLen = contentPreview?.length ?? 0;
    final payloadSummary = responseData is Map
        ? 'Map(${responseData.length} keys)'
        : responseData is List
            ? 'List(${responseData.length} items)'
            : responseData is String
                ? 'String(${responseData.length} chars)'
                : responseData.runtimeType.toString();
    _log(
      '📥 RESPONSE from $provider | status=${statusCode ?? 'n/a'} | '
      'previewChars=$previewLen | payload=$payloadSummary',
    );
  }

  /// Log streaming lifecycle metadata only (never chunk text; debug only, R8).
  void _logStreamChunk(String provider, String chunk,
      {bool isFirst = false, bool isLast = false}) {
    if (!kDebugMode) return;
    if (isFirst) {
      _log('📥 STREAM START from $provider (firstChunkChars=${chunk.length})');
    }
    if (isLast) {
      _log('📥 STREAM END from $provider');
    }
  }

  /// Log stream completion length only (never full content; debug only, R8).
  void _logStreamComplete(String provider, String fullContent) {
    if (!kDebugMode) return;
    _log(
      '📥 STREAM COMPLETE from $provider | Total Length: ${fullContent.length} characters',
    );
  }

  /// Generate a response (non-streaming) - content only for backward compatibility
  Future<String> generate(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    final response = await generateWithReasoning(messages, config);
    return response.content;
  }

  /// Generate a response with reasoning/thinking support (non-streaming)
  Future<LLMResponse> generateWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    if (config.provider == LLMProvider.chutes) {
      ChutesE2eeTransport.validateTextMessages(messages);
    }
    final response = await _generateWithReasoningRaw(messages, config);
    // Fallback: extract inline <think> blocks for providers without
    // structured reasoning fields (local models, R1 via compatible APIs)
    if (!response.hasReasoning) {
      final (content, reasoning) = ThinkTagParser.extract(response.content);
      if (reasoning != null) {
        return LLMResponse(content: content, reasoning: reasoning);
      }
    }
    return response;
  }

  /// Merge consecutive same-role messages (prompt post-processing).
  /// String contents are joined with double newlines; multimodal (list)
  /// contents are never merged.
  List<Map<String, dynamic>> _mergeConsecutiveRoles(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) {
    if (!config.mergeConsecutiveRoles || messages.isEmpty) return messages;

    final merged = <Map<String, dynamic>>[];
    for (final msg in messages) {
      final prev = merged.isNotEmpty ? merged.last : null;
      if (prev != null &&
          prev['role'] == msg['role'] &&
          prev['content'] is String &&
          msg['content'] is String) {
        merged[merged.length - 1] = {
          ...prev,
          'content': '${prev['content']}\n\n${msg['content']}',
        };
      } else {
        merged.add(msg);
      }
    }
    return merged;
  }

  Future<LLMResponse> _generateWithReasoningRaw(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    final responseTokens = _contextWindowService.effectiveResponseTokenLimit(
      contextLength: config.contextLength,
      requestedTokens: config.maxTokens,
    );
    config = config.copyWith(maxTokens: responseTokens);
    messages = _contextWindowService
        .fit(
          messages,
          contextLength: config.contextLength,
          responseTokens: responseTokens,
        )
        .messages;
    messages = _mergeConsecutiveRoles(messages, config);
    switch (config.provider) {
      case LLMProvider.chutes:
        final chunk = await _generateChutes(messages, config, stream: false).single;
        return LLMResponse(content: chunk.content ?? '', reasoning: chunk.reasoning);
      case LLMProvider.deepSeek:
      case LLMProvider.qwen:
      case LLMProvider.siliconFlow:
      case LLMProvider.moonshot:
      case LLMProvider.zai:
      case LLMProvider.miniMax:
      case LLMProvider.venice:
      case LLMProvider.openAICompatible:
      case LLMProvider.openai:
        return _generateOpenAIWithReasoning(messages, config);
      case LLMProvider.claude:
        return _generateClaudeWithReasoning(messages, config);
      case LLMProvider.openRouter:
        return _generateOpenAIWithReasoning(messages, config);
      case LLMProvider.gemini:
        return _generateGeminiWithReasoning(messages, config);
      case LLMProvider.ollama:
        return _generateOllamaWithReasoning(messages, config);
      case LLMProvider.koboldCpp:
        return _generateKoboldWithReasoning(messages, config);
    }
  }

  /// Generate a streaming response (content only, for backward compatibility)
  Stream<String> generateStream(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    await for (final chunk in generateStreamWithReasoning(messages, config)) {
      if (chunk.content != null) {
        yield chunk.content!;
      }
    }
  }

  /// Generate a streaming response with reasoning/thinking support.
  /// Content deltas are run through [ThinkTagParser] so inline <think>
  /// blocks stream into the reasoning UI instead of the message body.
  Stream<LLMStreamChunk> generateStreamWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    if (config.provider == LLMProvider.chutes) {
      ChutesE2eeTransport.validateTextMessages(messages);
    }
    final parser = ThinkTagParser();
    try {
      await for (final chunk
          in _generateStreamWithReasoningRaw(messages, config)) {
        final text = chunk.content;
        if (text != null && text.isNotEmpty) {
          final (content, reasoning) = parser.feed(text);
          if (reasoning.isNotEmpty) {
            yield LLMStreamChunk(reasoning: reasoning, isReasoningChunk: true);
          }
          if (content.isNotEmpty) {
            yield LLMStreamChunk(content: content);
          }
        } else {
          yield chunk;
        }
      }
    } on DioException catch (e) {
      // Never swallow endpoint-policy or remote-AI consent blocks as user cancel.
      if (e.error is CleartextHttpBlockedException ||
          e.error is AiDataSharingConsentRequiredException) {
        rethrow;
      }
      // User-initiated cancel: end the stream quietly, keep partial output
      if (e.type == DioExceptionType.cancel || CancelToken.isCancel(e)) {
        _log('Stream cancelled by user');
      } else {
        rethrow;
      }
    }
    final (content, reasoning) = parser.flush();
    if (reasoning.isNotEmpty) {
      yield LLMStreamChunk(reasoning: reasoning, isReasoningChunk: true);
    }
    if (content.isNotEmpty) {
      yield LLMStreamChunk(content: content);
    }
  }

  Stream<LLMStreamChunk> _generateStreamWithReasoningRaw(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) {
    final responseTokens = _contextWindowService.effectiveResponseTokenLimit(
      contextLength: config.contextLength,
      requestedTokens: config.maxTokens,
    );
    config = config.copyWith(maxTokens: responseTokens);
    messages = _contextWindowService
        .fit(
          messages,
          contextLength: config.contextLength,
          responseTokens: responseTokens,
        )
        .messages;
    messages = _mergeConsecutiveRoles(messages, config);
    switch (config.provider) {
      case LLMProvider.chutes:
        return _generateChutes(messages, config, stream: true);
      case LLMProvider.deepSeek:
      case LLMProvider.qwen:
      case LLMProvider.siliconFlow:
      case LLMProvider.moonshot:
      case LLMProvider.zai:
      case LLMProvider.miniMax:
      case LLMProvider.venice:
      case LLMProvider.openAICompatible:
      case LLMProvider.openai:
        return _streamOpenAIWithReasoning(messages, config);
      case LLMProvider.claude:
        return _streamClaudeWithReasoning(messages, config);
      case LLMProvider.openRouter:
        return _streamOpenAIWithReasoning(messages, config); // Same as OpenAI
      case LLMProvider.gemini:
        return _streamGeminiWithReasoning(messages, config);
      case LLMProvider.ollama:
        return _streamOllamaWithReasoning(messages, config);
      case LLMProvider.koboldCpp:
        return _streamKoboldWithReasoning(messages, config);
    }
  }

  /// Test connection to the API
  /// Returns a success message or throws an exception with error details
  Future<String> testConnection(LLMConfig config) async {
    if (config.provider != LLMProvider.chutes) {
      _log('Testing connection to ${config.provider.name} at ${config.apiUrl}');
    }

    try {
      switch (config.provider) {
        case LLMProvider.chutes:
          if (config.model.trim().isEmpty) {
            final models = await fetchChutesModelCapabilities(config);
            if (models.isEmpty) {
              throw const ChutesE2eeSecurityException(
                'empty_catalog',
                'No confidential Chutes models are available.',
              );
            }
            return 'Found ${models.length} confidential models. Select a model to verify its enclave.';
          }
          await verifyChutesEnclave(config);
          return 'Chutes Intel TDX enclave verified for ${config.model}.';
        case LLMProvider.venice:
          if (config.apiKey.isEmpty) {
            _log('Error: API key is empty');
            throw Exception('API key is required');
          }
          _log('Sending GET request to ${config.apiUrl}/models');
          final List<VeniceModelCapabilities> models;
          try {
            models = await fetchVeniceModelCapabilities(config);
          } on DioException catch (e) {
            final status = e.response?.statusCode;
            if (status == 401) {
              _log('Error: Invalid API key (401)');
              throw Exception('Invalid API key (401 Unauthorized)');
            } else if (status == 403) {
              _log('Error: Access denied (403)');
              throw Exception('Access denied (403 Forbidden)');
            }
            rethrow;
          }
          final modelCount = models.length;
          final cap = _cachedVeniceCapability(config);
          // The Venice provider is E2EE-only: the connection test requires an
          // E2EE model and a strictly verified enclave.
          if (cap == null || !cap.supportsE2EE) {
            const reason = _veniceModelNotE2eeMessage;
            _setVeniceFailedState(
              modelId: config.model,
              modelCapabilities: cap,
              errorMessage: reason,
            );
            throw const VeniceE2eeSecurityException(
              'e2ee_not_supported',
              reason,
            );
          }
          final attestation = await verifyVeniceEnclave(config);
          if (attestation.tofuStatus == VeniceTofuPinStatus.changed) {
            final reason = attestation.policyFailures.isNotEmpty
                ? attestation.policyFailures.join(' ')
                : 'Venice enclave code fingerprint changed since first use.';
            throw VeniceE2eeSecurityException(
              'tofu_measurement_changed',
              reason,
            );
          }
          if (!attestation.policyPassed ||
              !attestation.keyBoundLocally ||
              attestation.trustLevel !=
                  VeniceAttestationTrustLevel.locallyVerifiedChain) {
            final reason = attestation.policyFailures.isNotEmpty
                ? attestation.policyFailures.join(' ')
                : 'Venice E2EE enclave attestation failed.';
            throw VeniceE2eeSecurityException('attestation_failed', reason);
          }
          final tierSummary = attestation.measurementsPinnedAndVerified
              ? 'E2EE enclave & measurements verified'
              : 'E2EE hardware attested (code unpinned)';
          final result =
              'Connected to Venice AI! Found $modelCount models ($tierSummary)';
          _log('Success: $result');
          return result;

        case LLMProvider.openRouter:
        case LLMProvider.deepSeek:
        case LLMProvider.qwen:
        case LLMProvider.siliconFlow:
        case LLMProvider.moonshot:
        case LLMProvider.zai:
        case LLMProvider.miniMax:
        case LLMProvider.openAICompatible:
        case LLMProvider.openai:
          if (config.apiKey.isEmpty) {
            _log('Error: API key is empty');
            throw Exception('API key is required');
          }
          _log('Sending GET request to ${config.apiUrl}/models');
          final response = await _dio.get(
            '${config.apiUrl}/models',
            options: Options(
              headers: {'Authorization': 'Bearer ${config.apiKey}'},
              validateStatus: (status) => true, // Accept all status codes
            ),
          );
          _log('Response status: ${response.statusCode}');
          _log('Response data: ${response.data}');

          if (response.statusCode == 200) {
            final data = response.data as Map<String, dynamic>?;
            final modelCount = (data?['data'] as List?)?.length ?? 0;
            final result = 'Connected! Found $modelCount models';
            _log('Success: $result');
            return result;
          } else if (response.statusCode == 401) {
            _log('Error: Invalid API key (401)');
            throw Exception('Invalid API key (401 Unauthorized)');
          } else if (response.statusCode == 403) {
            _log('Error: Access denied (403)');
            throw Exception('Access denied (403 Forbidden)');
          } else {
            final errorMsg = _extractErrorMessage(response.data);
            _log('Error: HTTP ${response.statusCode} - $errorMsg');
            throw Exception('HTTP ${response.statusCode}: $errorMsg');
          }

        case LLMProvider.claude:
          if (config.apiKey.isEmpty) {
            _log('Error: API key is empty');
            throw Exception('API key is required');
          }
          // Claude doesn't have a models endpoint, try a minimal messages request
          final url = '${config.apiUrl}/v1/messages';
          _log('Sending POST request to $url');
          final response = await _dio.post(
            url,
            options: Options(
              headers: {
                'x-api-key': config.apiKey,
                'anthropic-version': '2023-06-01',
                'Content-Type': 'application/json',
              },
              validateStatus: (status) => true,
            ),
            data: {
              'model': config.model.isNotEmpty
                  ? config.model
                  : 'claude-sonnet-4-5-20250929',
              'max_tokens': 1,
              'messages': [
                {'role': 'user', 'content': 'Hi'}
              ],
            },
          );
          _log('Response status: ${response.statusCode}');
          _log('Response data: ${response.data}');

          // Claude returns 200 for success, 401 for invalid key
          if (response.statusCode == 200) {
            _log('Success: Connected to Claude API');
            return 'Connected to Claude API!';
          } else if (response.statusCode == 401) {
            _log('Error: Invalid API key (401)');
            throw Exception('Invalid API key (401 Unauthorized)');
          } else if (response.statusCode == 400) {
            // 400 can mean the request worked but had issues - still connected
            _log(
                'Success: Connected to Claude API (400 response but connection works)');
            return 'Connected to Claude API!';
          } else {
            final errorMsg = _extractErrorMessage(response.data);
            _log('Error: HTTP ${response.statusCode} - $errorMsg');
            throw Exception('HTTP ${response.statusCode}: $errorMsg');
          }

        case LLMProvider.gemini:
          if (config.apiKey.isEmpty) {
            _log('Error: API key is empty');
            throw Exception('API key is required');
          }
          final url = '${config.apiUrl}/models';
          _log('Sending GET request to $url');
          final response = await _dio.get(
            url,
            options: Options(
              headers: {'x-goog-api-key': config.apiKey},
              validateStatus: (status) => true,
            ),
          );
          _log('Response status: ${response.statusCode}');
          _log('Response data: ${response.data}');

          if (response.statusCode == 200) {
            final data = response.data as Map<String, dynamic>?;
            final modelCount = (data?['models'] as List?)?.length ?? 0;
            final result = 'Connected! Found $modelCount models';
            _log('Success: $result');
            return result;
          } else if (response.statusCode == 400 || response.statusCode == 403) {
            _log('Error: Invalid API key');
            throw Exception('Invalid API key');
          } else {
            final errorMsg = _extractErrorMessage(response.data);
            _log('Error: HTTP ${response.statusCode} - $errorMsg');
            throw Exception('HTTP ${response.statusCode}: $errorMsg');
          }

        case LLMProvider.ollama:
          final url = '${config.apiUrl}/api/tags';
          _log('Sending GET request to $url');
          final response = await _dio.get(
            url,
            options: Options(validateStatus: (status) => true),
          );
          _log('Response status: ${response.statusCode}');
          _log('Response data: ${response.data}');

          if (response.statusCode == 200) {
            final data = response.data as Map<String, dynamic>?;
            final modelCount = (data?['models'] as List?)?.length ?? 0;
            final result = 'Connected! Found $modelCount local models';
            _log('Success: $result');
            return result;
          } else {
            _log('Error: Cannot connect to Ollama');
            throw Exception('Cannot connect to Ollama at ${config.apiUrl}');
          }

        case LLMProvider.koboldCpp:
          final url = '${config.apiUrl}/api/v1/model';
          _log('Sending GET request to $url');
          final response = await _dio.get(
            url,
            options: Options(validateStatus: (status) => true),
          );
          _log('Response status: ${response.statusCode}');
          _log('Response data: ${response.data}');

          if (response.statusCode == 200) {
            final data = response.data as Map<String, dynamic>?;
            final modelName = data?['result'] as String? ?? 'Unknown';
            final result = 'Connected! Model: $modelName';
            _log('Success: $result');
            return result;
          } else {
            _log('Error: Cannot connect to KoboldCpp');
            throw Exception('Cannot connect to KoboldCpp at ${config.apiUrl}');
          }
      }
    } on DioException catch (e, stackTrace) {
      _log('DioException: ${e.type}', error: e.message, stackTrace: stackTrace);
      _log('DioException details: ${e.error}');
      _log('DioException response: ${e.response?.data}');

      // Use the new formatter for better error messages
      final errorMessage = _formatDioException(e);
      throw Exception(errorMessage);
    } catch (e, stackTrace) {
      if (e is Exception) {
        _log('Exception: $e', stackTrace: stackTrace);
        rethrow;
      }
      _log('Unexpected error: $e', stackTrace: stackTrace);
      throw Exception('Unexpected error: $e');
    }
  }

  /// Extract error message from API response
  String _extractErrorMessage(dynamic data) {
    if (data == null) return 'No response';
    if (data is String) return data;
    if (data is Map<String, dynamic>) {
      // OpenAI format: { "error": { "message": "...", "type": "...", "code": "..." } }
      if (data['error'] is Map) {
        final errorMap = data['error'] as Map;
        final message = errorMap['message']?.toString() ?? 'Unknown error';
        final type = errorMap['type']?.toString();
        final code = errorMap['code']?.toString();

        final parts = [message];
        if (type != null) parts.add('[Type: $type]');
        if (code != null) parts.add('[Code: $code]');

        return parts.join(' ');
      }
      // Generic format
      return data['message']?.toString() ??
          data['error']?.toString() ??
          jsonEncode(data); // Show full JSON if no specific message
    }
    return data.toString();
  }

  /// Format DioException into user-friendly error message
  String _formatDioException(DioException e) {
    final buffer = StringBuffer();

    // Add exception type
    buffer.write('Network Error');

    switch (e.type) {
      case DioExceptionType.connectionTimeout:
        buffer.write(' (Connection Timeout)');
        break;
      case DioExceptionType.sendTimeout:
        buffer.write(' (Send Timeout)');
        break;
      case DioExceptionType.receiveTimeout:
        buffer.write(' (Receive Timeout)');
        break;
      case DioExceptionType.badResponse:
        buffer.write(' (HTTP ${e.response?.statusCode})');
        break;
      case DioExceptionType.cancel:
        buffer.write(' (Request Cancelled)');
        break;
      case DioExceptionType.connectionError:
        buffer.write(' (Connection Error)');
        break;
      case DioExceptionType.unknown:
        buffer.write(' (Unknown)');
        break;
      default:
        buffer.write(' (${e.type})');
    }

    final requestUri = e.requestOptions.uri;
    final sanitizedUri = requestUri.hasScheme
        ? Uri(
            scheme: requestUri.scheme,
            host: requestUri.host,
            port: requestUri.hasPort ? requestUri.port : null,
            path: requestUri.path,
          ).toString()
        : requestUri.path;
    if (sanitizedUri.isNotEmpty) {
      buffer.write('\n\nRequest: $sanitizedUri');
    }

    if (e.response?.statusCode == 404) {
      buffer.write(
        '\n\nCheck the Base URL in provider settings. Use the API root only '
        '(for example, https://host/v1) and remove endpoint suffixes such as '
        '/models or /chat/completions.',
      );
    }

    // Add server response if available
    if (e.response?.data != null) {
      buffer.write('\n\nServer Response:\n');
      buffer.write(_extractErrorMessage(e.response!.data));
    } else if (e.message != null) {
      buffer.write('\n\n');
      buffer.write(e.message!);
    }

    // Add underlying error if available
    if (e.error != null && e.error.toString() != e.message) {
      buffer.write('\n\nDetails: ${e.error}');
    }

    return buffer.toString();
  }

  /// Get available models
  Future<List<String>> getAvailableModels(LLMConfig config) async {
    _log('Fetching available models for ${config.provider.name}');

    try {
      switch (config.provider) {
        case LLMProvider.chutes:
          final models = await fetchChutesModelCapabilities(config);
          return models.map((model) => model.id).toList()..sort();
        case LLMProvider.venice:
          _log(
              'Fetching Venice models and capabilities from ${config.apiUrl}/models');
          final capabilities = await fetchVeniceModelCapabilities(config);
          // The Venice provider is E2EE-only, so only offer models that
          // advertise E2EE support. Non-E2EE Venice models are reachable via
          // the OpenAI-compatible provider, which makes no privacy promise.
          final modelIds = capabilities
              .where((c) => c.supportsE2EE)
              .map((c) => c.id)
              .toList()
            ..sort();
          _log(
            'Returning ${modelIds.length} E2EE Venice models '
            '(of ${capabilities.length})',
          );
          return modelIds;

        case LLMProvider.openRouter:
        case LLMProvider.deepSeek:
        case LLMProvider.qwen:
        case LLMProvider.siliconFlow:
        case LLMProvider.moonshot:
        case LLMProvider.zai:
        case LLMProvider.miniMax:
        case LLMProvider.openAICompatible:
        case LLMProvider.openai:
          _log('Fetching models from ${config.apiUrl}/models');
          final response = await _dio.get(
            '${config.apiUrl}/models',
            options: Options(
              headers: {'Authorization': 'Bearer ${config.apiKey}'},
            ),
          );
          _log('Models response status: ${response.statusCode}');
          final data = response.data as Map<String, dynamic>;
          final models = (data['data'] as List<dynamic>?) ?? [];
          _log('Total models: ${models.length}');
          // Return all models without filtering
          final modelIds = models
              .map((m) => (m as Map<String, dynamic>)['id'] as String)
              .toList();
          modelIds.sort();
          _log('Returning ${modelIds.length} models');
          return modelIds;

        case LLMProvider.claude:
          // Try the Anthropic models endpoint, fall back to known models
          try {
            final response = await _dio.get(
              '${config.apiUrl}/v1/models',
              options: Options(
                headers: {
                  'x-api-key': config.apiKey,
                  'anthropic-version': '2023-06-01',
                },
              ),
            );
            final data = response.data as Map<String, dynamic>;
            final models = (data['data'] as List<dynamic>?) ?? [];
            if (models.isNotEmpty) {
              final modelIds = models
                  .map((m) => (m as Map<String, dynamic>)['id'] as String)
                  .toList();
              _log('Returning ${modelIds.length} Claude models from API');
              return modelIds;
            }
          } catch (e) {
            _log('Claude models endpoint failed, using predefined list: $e');
          }
          _log('Returning predefined Claude models');
          return [
            'claude-opus-4-7',
            'claude-opus-4-6',
            'claude-sonnet-4-6',
            'claude-opus-4-5',
            'claude-sonnet-4-5-20250929',
            'claude-haiku-4-5-20251001',
            'claude-opus-4-1-20250805',
          ];

        case LLMProvider.gemini:
          _log('Fetching Gemini models from ${config.apiUrl}/models');
          final response = await _dio.get(
            '${config.apiUrl}/models',
            options: Options(headers: {'x-goog-api-key': config.apiKey}),
          );
          _log('Gemini models response status: ${response.statusCode}');
          final data = response.data as Map<String, dynamic>;
          final models = (data['models'] as List<dynamic>?) ?? [];
          _log('Gemini total models: ${models.length}');
          // Extract model names without filtering
          final modelIds = models.map((m) {
            final name = (m as Map<String, dynamic>)['name'] as String;
            // Remove 'models/' prefix
            return name.startsWith('models/') ? name.substring(7) : name;
          }).toList();
          modelIds.sort();
          _log('Returning ${modelIds.length} Gemini models');
          return modelIds;

        case LLMProvider.ollama:
          _log('Fetching Ollama models from ${config.apiUrl}/api/tags');
          final response = await _dio.get('${config.apiUrl}/api/tags');
          _log('Ollama models response status: ${response.statusCode}');
          final data = response.data as Map<String, dynamic>;
          final models = (data['models'] as List<dynamic>?) ?? [];
          final modelNames = models
              .map((m) => (m as Map<String, dynamic>)['name'] as String)
              .toList();
          modelNames.sort();
          _log('Ollama models: ${modelNames.length}');
          return modelNames;

        case LLMProvider.koboldCpp:
          // KoboldCpp uses a single loaded model
          _log('Fetching KoboldCpp model from ${config.apiUrl}/api/v1/model');
          try {
            final response = await _dio.get('${config.apiUrl}/api/v1/model');
            _log('KoboldCpp model response status: ${response.statusCode}');
            final data = response.data as Map<String, dynamic>;
            final modelName = data['result'] as String?;
            if (modelName != null && modelName.isNotEmpty) {
              _log('KoboldCpp model: $modelName');
              return [modelName];
            }
          } catch (e) {
            _log('KoboldCpp model fetch error: $e');
          }
          return [];
      }
    } catch (e, stackTrace) {
      _log('Error fetching models: $e', stackTrace: stackTrace);
      return [];
    }
  }

  /// Get upstream providers available for the selected OpenRouter model.
  Future<List<String>> getOpenRouterProviders(LLMConfig config) async {
    if (config.provider != LLMProvider.openRouter || config.model.isEmpty) {
      return const [];
    }
    final encodedModel =
        config.model.split('/').map(Uri.encodeComponent).join('/');
    final endpoint = '${config.apiUrl}/models/$encodedModel/endpoints';
    final response = await _dio.get(
      endpoint,
      options: Options(
        headers: config.apiKey.isEmpty
            ? null
            : {'Authorization': 'Bearer ${config.apiKey}'},
        validateStatus: (status) => true,
      ),
    );
    if (response.statusCode != 200) {
      throw Exception(
        'HTTP ${response.statusCode}: ${_extractErrorMessage(response.data)}',
      );
    }
    final data = response.data as Map<String, dynamic>?;
    final modelData = data?['data'] as Map<String, dynamic>?;
    final endpoints = modelData?['endpoints'] as List<dynamic>? ?? const [];
    final providers = endpoints
        .whereType<Map<String, dynamic>>()
        .map((endpoint) => endpoint['provider_name']?.toString() ?? '')
        .where((name) => name.isNotEmpty)
        .toSet()
        .toList()
      ..sort();
    return providers;
  }

  void _applyOpenRouterRouting(
    Map<String, dynamic> requestData,
    LLMConfig config,
  ) {
    if (config.provider == LLMProvider.openRouter &&
        config.openRouterProvider.isNotEmpty) {
      requestData['provider'] = {
        'order': [config.openRouterProvider],
        'allow_fallbacks': true,
      };
    }
  }

  /// OpenAI-compatible core sampling fields, minus any the user disabled.
  Map<String, dynamic> _openAiCoreParameters(LLMConfig config) => {
        if (config.sendsParameter(SamplerParameters.maxTokens))
          'max_tokens': config.maxTokens,
        if (config.sendsParameter(SamplerParameters.temperature))
          'temperature': config.temperature,
        if (config.sendsParameter(SamplerParameters.topP)) 'top_p': config.topP,
        if (config.sendsParameter(SamplerParameters.frequencyPenalty))
          'frequency_penalty': config.frequencyPenalty,
        if (config.sendsParameter(SamplerParameters.presencePenalty))
          'presence_penalty': config.presencePenalty,
      };

  /// Conditional OpenAI-compatible fields, also honoring the send toggles.
  Map<String, dynamic> _openAiOptionalParameters(LLMConfig config) => {
        if (config.sendsParameter(SamplerParameters.stop) &&
            config.stopSequences.isNotEmpty)
          'stop': config.stopSequences,
        if (config.sendsParameter(SamplerParameters.seed) && config.seed != -1)
          'seed': config.seed,
      };

  /// Extended sampler fields for OpenAI-compatible providers that accept them
  /// (OpenRouter, local servers, and similar). Official OpenAI rejects these,
  /// so callers only merge this map for non-OpenAI providers.
  Map<String, dynamic> _openAiExtendedParameters(LLMConfig config) => {
        if (config.sendsParameter(SamplerParameters.topK) && config.topK > 0)
          'top_k': config.topK,
        if (config.sendsParameter(SamplerParameters.repetitionPenalty) &&
            config.repetitionPenalty != 1.0)
          'repetition_penalty': config.repetitionPenalty,
        if (config.sendsParameter(SamplerParameters.minP) && config.minP > 0.0)
          'min_p': config.minP,
        if (config.sendsParameter(SamplerParameters.topA) && config.topA > 0.0)
          'top_a': config.topA,
        if (config.sendsParameter(SamplerParameters.typicalP) &&
            config.typicalP != 1.0)
          'typical_p': config.typicalP,
        if (config.sendsParameter(SamplerParameters.tailFreeSampling) &&
            config.tailFreeSampling != 1.0)
          'tfs_z': config.tailFreeSampling,
      };

  /// Claude request fields.
  Map<String, dynamic> _claudeParameters(LLMConfig config) => {
        if (config.sendsParameter(SamplerParameters.maxTokens))
          'max_tokens': config.maxTokens,
      };

  /// Gemini generationConfig fields.
  Map<String, dynamic> _geminiParameters(LLMConfig config) => {
        if (config.sendsParameter(SamplerParameters.maxTokens))
          'maxOutputTokens': config.maxTokens,
        if (config.sendsParameter(SamplerParameters.temperature))
          'temperature': config.temperature,
        if (config.sendsParameter(SamplerParameters.topP)) 'topP': config.topP,
        if (config.sendsParameter(SamplerParameters.topK)) 'topK': config.topK,
      };

  /// Ollama request options. [includeExtended] mirrors the historical split
  /// between the non-streaming and streaming call sites.
  Map<String, dynamic> _ollamaOptions(
    LLMConfig config, {
    required bool includeExtended,
  }) =>
      {
        if (config.sendsParameter(SamplerParameters.maxTokens))
          'num_predict': config.maxTokens,
        if (config.sendsParameter(SamplerParameters.temperature))
          'temperature': config.temperature,
        if (config.sendsParameter(SamplerParameters.topP)) 'top_p': config.topP,
        if (config.sendsParameter(SamplerParameters.topK)) 'top_k': config.topK,
        if (includeExtended) ...{
          if (config.sendsParameter(SamplerParameters.repetitionPenalty))
            'repeat_penalty': config.repetitionPenalty,
          if (config.sendsParameter(SamplerParameters.stop))
            'stop': config.stopSequences,
          if (config.sendsParameter(SamplerParameters.seed) &&
              config.seed != -1)
            'seed': config.seed,
          if (config.sendsParameter(SamplerParameters.mirostat)) ...{
            'mirostat': config.mirostatMode,
            'mirostat_tau': config.mirostatTau,
            'mirostat_eta': config.mirostatEta,
          },
          if (config.sendsParameter(SamplerParameters.tailFreeSampling))
            'tfs_z': config.tailFreeSampling,
          if (config.sendsParameter(SamplerParameters.typicalP))
            'typical_p': config.typicalP,
          if (config.sendsParameter(SamplerParameters.minP))
            'min_p': config.minP,
        },
      };

  /// KoboldCpp generation fields. [includeExtended] mirrors the historical
  /// split between the non-streaming and streaming call sites.
  Map<String, dynamic> _koboldParameters(
    LLMConfig config, {
    bool includeExtended = true,
  }) =>
      {
        if (config.sendsParameter(SamplerParameters.maxTokens))
          'max_length': config.maxTokens,
        if (config.sendsParameter(SamplerParameters.temperature))
          'temperature': config.temperature,
        if (config.sendsParameter(SamplerParameters.topP)) 'top_p': config.topP,
        if (config.sendsParameter(SamplerParameters.topK)) 'top_k': config.topK,
        if (includeExtended) ...{
          if (config.sendsParameter(SamplerParameters.repetitionPenalty))
            'rep_pen': config.repetitionPenalty,
          if (config.sendsParameter(SamplerParameters.repetitionPenaltyRange))
            'rep_pen_range': config.repetitionPenaltyRange,
          if (config.sendsParameter(SamplerParameters.typicalP))
            'typical': config.typicalP,
          if (config.sendsParameter(SamplerParameters.tailFreeSampling))
            'tfs': config.tailFreeSampling,
          if (config.sendsParameter(SamplerParameters.mirostat)) ...{
            'mirostat': config.mirostatMode,
            'mirostat_tau': config.mirostatTau,
            'mirostat_eta': config.mirostatEta,
          },
          if (config.sendsParameter(SamplerParameters.stop))
            'stop_sequence': config.stopSequences,
          if (config.sendsParameter(SamplerParameters.seed))
            'seed': config.seed != -1 ? config.seed : -1,
          if (config.sendsParameter(SamplerParameters.minP))
            'min_p': config.minP,
        },
      };

  Future<List<ChutesModelCapabilities>> fetchChutesModelCapabilities(
    LLMConfig config,
  ) async {
    final token = _newCancelToken();
    _chutesTokens.add(token);
    try {
      return await _chutes.models(
        ChutesEndpoints(config.apiUrl),
        config.apiKey,
        cancelToken: token,
      );
    } catch (error) {
      throw _sanitizeChutesError(error);
    } finally {
      if (!token.isCancelled) token.cancel();
      _chutesTokens.remove(token);
      _releaseCancelToken(token);
    }
  }

  void clearChutesSecurity() {
    _chutesGeneration++;
    for (final token in _chutesTokens) {
      token.cancel();
    }
    _chutesTokens.clear();
    _chutes.clear();
    chutesSecurityState.value = const ChutesSecurityState();
  }

  Future<void> verifyChutesEnclave(LLMConfig config) async {
    final generation = ++_chutesGeneration;
    final token = _newCancelToken();
    _chutesTokens.add(token);
    chutesSecurityState.value = const ChutesSecurityState(
      status: ChutesSecurityStatus.verifying,
    );
    ChutesAttestation? attestation;
    try {
      attestation = await _chutes.verify(
        endpoints: ChutesEndpoints(config.apiUrl),
        apiKey: config.apiKey,
        modelId: config.model,
        cancelToken: token,
      );
      if (attestation.pin.status == VeniceTofuPinStatus.changed) {
        throw const ChutesE2eeSecurityException(
          'enclave_code_changed',
          'The Chutes enclave measurements changed. Review the new fingerprint.',
        );
      }
      _setChutesState(generation, ChutesSecurityStatus.attested, attestation);
    } catch (error) {
      final safe = _sanitizeChutesError(error);
      _setChutesState(generation, ChutesSecurityStatus.failed, attestation, error: safe.toString());
      throw safe;
    } finally {
      if (!token.isCancelled) token.cancel();
      _chutesTokens.remove(token);
      _releaseCancelToken(token);
    }
  }

  Future<void> acceptChangedChutesEnclave(
    LLMConfig config,
    ChutesAttestation proposed,
  ) async {
    if (!identical(chutesSecurityState.value.attestation, proposed) ||
        config.provider != LLMProvider.chutes ||
        config.model != proposed.modelId ||
        ChutesEndpoints(config.apiUrl).control != proposed.endpoint ||
        proposed.pin.status != VeniceTofuPinStatus.changed) {
      throw const ChutesE2eeSecurityException(
        'stale_enclave_change',
        'Verify the selected Chutes enclave again before approving a fingerprint.',
      );
    }
    final generation = _chutesGeneration;
    await _chutes.tee.acceptPin(ChutesEndpoints(config.apiUrl), proposed);
    if (_chutesGeneration == generation) await verifyChutesEnclave(config);
  }

  Future<void> verifyChutesGpu() async {
    final current = chutesSecurityState.value;
    final payload = current.attestation?.gpuEvidence;
    if (payload == null) {
      throw const ChutesE2eeSecurityException(
        'missing_gpu_evidence',
        'There is no NVIDIA evidence for this Chutes attestation.',
      );
    }
    final result = await NvidiaNrasService.verify(_dio, payload, clientNonce: payload.nonce);
    if (identical(current, chutesSecurityState.value)) {
      chutesSecurityState.value = ChutesSecurityState(
        status: current.status,
        attestation: current.attestation,
        gpu: result,
        error: current.error,
      );
    }
  }

  void _setChutesState(
    int generation,
    ChutesSecurityStatus status,
    ChutesAttestation? attestation, {
    String? error,
  }) {
    if (_chutesGeneration != generation) return;
    chutesSecurityState.value = ChutesSecurityState(
      status: status, attestation: attestation, error: error,
    );
  }

  Object _chutesNetworkError(DioException error) {
    if (error.error is AiDataSharingConsentRequiredException) return error.error!;
    final status = error.response?.statusCode;
    if (status != null) {
      return ChutesE2eeSecurityException(
        'chutes_network_error',
        'The Chutes request returned HTTP $status.',
      );
    }
    return switch (error.type) {
      DioExceptionType.connectionTimeout => const ChutesE2eeSecurityException(
          'chutes_connection_timeout',
          'Timed out connecting to Chutes.',
        ),
      DioExceptionType.sendTimeout => const ChutesE2eeSecurityException(
          'chutes_send_timeout',
          'Timed out sending the encrypted request to Chutes.',
        ),
      DioExceptionType.receiveTimeout => const ChutesE2eeSecurityException(
          'chutes_receive_timeout',
          'Timed out waiting for a response from Chutes.',
        ),
      DioExceptionType.connectionError => const ChutesE2eeSecurityException(
          'chutes_connection_error',
          'Could not connect to Chutes. Check your network connection.',
        ),
      _ => const ChutesE2eeSecurityException(
          'chutes_network_error',
          'The Chutes request could not be completed.',
        ),
    };
  }

  /// Normalizes validated Chutes text messages so strict chat templates
  /// (e.g. Qwen3.5-397B-A17B-TEE) never receive multiple or non-leading
  /// `system` messages, which trigger HTTP 400.
  static List<Map<String, dynamic>> _prepareChutesMessages(
    List<Map<String, dynamic>> messages,
  ) {
    final systemBlocks = <String>[];
    final dialogue = <Map<String, dynamic>>[];
    var sawSystem = false;
    for (final message in messages) {
      final role = message['role'];
      final content = message['content'] as String;
      if (role == 'system') {
        sawSystem = true;
        if (content.trim().isNotEmpty) {
          systemBlocks.add(content);
        }
      } else {
        dialogue.add({'role': role, 'content': content});
      }
    }
    return [
      if (systemBlocks.isNotEmpty)
        {'role': 'system', 'content': systemBlocks.join('\n\n')}
      else if (sawSystem && dialogue.isEmpty)
        {'role': 'system', 'content': ''},
      ...dialogue,
    ];
  }

  Object _sanitizeChutesError(Object error) => switch (error) {
        DioException() => _chutesNetworkError(error),
        ChutesE2eeSecurityException() => error,
        _ => const ChutesE2eeSecurityException(
            'chutes_security_error',
            'Chutes could not complete a verified encrypted session.',
          ),
      };

  Stream<LLMStreamChunk> _generateChutes(
    List<Map<String, dynamic>> messages,
    LLMConfig config, {
    required bool stream,
  }) async* {
    final generation = ++_chutesGeneration;
    final token = _newCancelToken();
    _chutesTokens.add(token);
    ChutesAttestation? attestation;
    _setChutesState(generation, ChutesSecurityStatus.verifying, null);
    try {
      final request = <String, dynamic>{
        'model': config.model,
        'messages': _prepareChutesMessages(messages),
        'stream': stream,
        ..._openAiCoreParameters(config),
        if (config.stopSequences.isNotEmpty && config.sendsParameter(SamplerParameters.stop))
          'stop': config.stopSequences,
        if (config.seed != -1 && config.sendsParameter(SamplerParameters.seed))
          'seed': config.seed,
      };
      final events = _chutes.invoke(
        endpoints: ChutesEndpoints(config.apiUrl),
        apiKey: config.apiKey,
        modelId: config.model,
        payload: request,
        stream: stream,
        cancelToken: token,
        onAttestation: (value) => attestation = value,
      );
      await for (final event in events) {
        final choices = event['choices'];
        if (stream && choices is List<dynamic> && choices.isEmpty) continue;
        final first = choices is List<dynamic> && choices.length == 1 ? choices.first : null;
        final delta = first is Map<String, dynamic> ? first[stream ? 'delta' : 'message'] : null;
        if (delta is! Map<String, dynamic> ||
            delta['tool_calls'] != null ||
            delta['function_call'] != null) {
          throw const ChutesE2eeSecurityException(
            'invalid_completion',
            'Chutes returned an unsupported encrypted completion.',
          );
        }
        final content = delta['content'];
        final reasoning = delta['reasoning_content'] ?? delta['reasoning'];
        if ((content != null && content is! String) ||
            (reasoning != null && reasoning is! String)) {
          throw const ChutesE2eeSecurityException(
            'invalid_completion',
            'Chutes returned an unsupported encrypted completion.',
          );
        }
        if (!stream) _setChutesState(generation, ChutesSecurityStatus.verified, attestation);
        if (stream && reasoning is String && reasoning.isNotEmpty) {
          yield LLMStreamChunk(reasoning: reasoning, isReasoningChunk: true);
        }
        if (!stream || content is String && content.isNotEmpty) {
          yield LLMStreamChunk(
            content: content as String?,
            reasoning: stream ? null : reasoning as String?,
          );
        }
      }
      _setChutesState(generation, ChutesSecurityStatus.verified, attestation);
    } catch (error) {
      if (token.isCancelled) return;
      final safe = _sanitizeChutesError(error);
      _setChutesState(generation, ChutesSecurityStatus.failed, attestation, error: safe.toString());
      throw safe;
    } finally {
      if (!token.isCancelled) token.cancel();
      _chutesTokens.remove(token);
      _releaseCancelToken(token);
      if (_chutesGeneration == generation &&
          chutesSecurityState.value.status == ChutesSecurityStatus.verifying) {
        _setChutesState(generation, ChutesSecurityStatus.idle, null);
      }
    }
  }

  // OpenAI / OpenAI-compatible with reasoning support
  Future<LLMResponse> _generateOpenAIWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    if (_isVeniceE2eeModel(config)) {
      final contentBuf = StringBuffer();
      final reasoningBuf = StringBuffer();
      await for (final chunk in _streamVeniceE2eeWithReasoning(
        messages,
        config,
      )) {
        if (chunk.reasoning != null) {
          reasoningBuf.write(chunk.reasoning);
        }
        if (chunk.content != null) {
          contentBuf.write(chunk.content);
        }
      }
      final reasoning = reasoningBuf.isNotEmpty ? reasoningBuf.toString() : null;
      return LLMResponse(content: contentBuf.toString(), reasoning: reasoning);
    }

    final endpoint = '${config.apiUrl}/chat/completions';
    final requestData = <String, dynamic>{
      'model': config.model,
      'messages': _prepareOpenAIMessages(messages, config),
      ..._openAiCoreParameters(config),
      ..._openAiOptionalParameters(config),
    };
    _applyOpenRouterRouting(requestData, config);

    // Add extended parameters for compatible providers (OpenRouter, local, etc)
    // Official OpenAI API might reject these, so we exclude them for LLMProvider.openai
    if (config.provider != LLMProvider.openai) {
      requestData.addAll(_openAiExtendedParameters(config));
    }

    _applyOpenAIReasoning(requestData, config);

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post(
      endpoint,
      options: Options(
        headers: {
          'Authorization': 'Bearer ${config.apiKey}',
          'Content-Type': 'application/json',
        },
        validateStatus: (status) => true, // Accept all status codes
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    // Check for HTTP errors
    if (response.statusCode == null ||
        response.statusCode! < 200 ||
        response.statusCode! >= 300) {
      _log('HTTP Error: ${response.statusCode}');
      _log('Response data: ${response.data}');

      final errorMsg = _extractErrorMessage(response.data);
      throw Exception(
        'HTTP ${response.statusCode} at $endpoint. Check the API base URL and selected model.\n$errorMsg',
      );
    }

    final data = response.data as Map<String, dynamic>;
    String content = '';
    String? reasoning;
    final choices = data['choices'] as List<dynamic>?;
    if (choices != null && choices.isNotEmpty) {
      final message = (choices[0] as Map<String, dynamic>)['message']
          as Map<String, dynamic>?;
      content = message?['content'] as String? ?? '';
      // DeepSeek and some providers use reasoning_content for thinking
      reasoning = message?['reasoning_content'] as String?;
      // Also check for thought field (some providers)
      reasoning ??= message?['thought'] as String?;
      // Fallback: inline <think> tags in content (R1 via compatible endpoints)
      if (reasoning == null || reasoning.isEmpty) {
        final (extractedContent, extractedReasoning) =
            ThinkTagParser.extract(content);
        if (extractedReasoning != null) {
          content = extractedContent;
          reasoning = extractedReasoning;
        }
      }
    }

    _logResponse(config.provider.name, data,
        statusCode: response.statusCode,
        contentPreview:
            content.length > 100 ? '${content.substring(0, 100)}...' : content);

    return LLMResponse(content: content, reasoning: reasoning);
  }

  // Claude with thinking support
  Future<LLMResponse> _generateClaudeWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    final systemMessage = messages.firstWhere(
      (m) => m['role'] == 'system',
      orElse: () => {'role': 'system', 'content': ''},
    );
    final chatMessages = messages.where((m) => m['role'] != 'system').toList();

    final endpoint = '${config.apiUrl}/v1/messages';
    final requestData = <String, dynamic>{
      'model': config.model,
      ..._claudeParameters(config),
      'system': systemMessage['content'],
      'messages': chatMessages,
    };
    _applyClaudeThinking(requestData, config, stream: false);
    _applyClaudePromptCaching(requestData, config);

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post(
      endpoint,
      options: Options(
        headers: {
          'x-api-key': config.apiKey,
          'anthropic-version': '2023-06-01',
          'Content-Type': 'application/json',
        },
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final data = response.data as Map<String, dynamic>;
    String content = '';
    String? reasoning;
    final contentList = data['content'] as List<dynamic>?;
    if (contentList != null && contentList.isNotEmpty) {
      // Claude can return multiple content blocks, some may be 'thinking' type
      for (final block in contentList) {
        final blockMap = block as Map<String, dynamic>;
        final blockType = blockMap['type'] as String?;
        if (blockType == 'thinking') {
          // This is a thinking/reasoning block
          reasoning =
              (reasoning ?? '') + (blockMap['thinking'] as String? ?? '');
        } else if (blockType == 'text') {
          // Regular text content
          content += blockMap['text'] as String? ?? '';
        }
      }
      // Fallback: if no text block found, try first block's text
      if (content.isEmpty && contentList.isNotEmpty) {
        content =
            (contentList[0] as Map<String, dynamic>)['text'] as String? ?? '';
      }
    }

    _logResponse(config.provider.name, data,
        statusCode: response.statusCode,
        contentPreview:
            content.length > 100 ? '${content.substring(0, 100)}...' : content);

    return LLMResponse(content: content, reasoning: reasoning);
  }

  Stream<String> _streamClaude(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    final systemMessage = messages.firstWhere(
      (m) => m['role'] == 'system',
      orElse: () => {'role': 'system', 'content': ''},
    );
    final chatMessages = messages.where((m) => m['role'] != 'system').toList();

    final endpoint = '${config.apiUrl}/v1/messages';
    final requestData = <String, dynamic>{
      'model': config.model,
      ..._claudeParameters(config),
      'system': systemMessage['content'],
      'messages': chatMessages,
      'stream': true,
    };
    _applyClaudeThinking(requestData, config, stream: true);
    _applyClaudePromptCaching(requestData, config);

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post<ResponseBody>(
      endpoint,
      options: Options(
        headers: {
          'x-api-key': config.apiKey,
          'anthropic-version': '2023-06-01',
          'Content-Type': 'application/json',
        },
        responseType: ResponseType.stream,
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final stream =
        response.data!.stream.cast<List<int>>().transform(utf8.decoder);
    final buffer = StringBuffer();
    final fullContent = StringBuffer();
    var isFirst = true;

    await for (final chunk in stream) {
      buffer.write(chunk);
      final lines = buffer.toString().split('\n');
      buffer.clear();

      for (int i = 0; i < lines.length - 1; i++) {
        final line = lines[i];
        if (line.startsWith('data: ')) {
          try {
            final json = jsonDecode(line.substring(6)) as Map<String, dynamic>;
            if (json['type'] == 'content_block_delta') {
              final delta = json['delta'] as Map<String, dynamic>?;
              final text = delta?['text'] as String?;
              if (text != null) {
                _logStreamChunk(config.provider.name, text, isFirst: isFirst);
                isFirst = false;
                fullContent.write(text);
                yield text;
              }
            }
          } catch (e) {
            // Skip malformed lines but log them
            _log('Skipping malformed JSON line: $e');
          }
        }
      }
      if (lines.isNotEmpty) {
        buffer.write(lines.last);
      }
    }

    _logStreamComplete(config.provider.name, fullContent.toString());
  }

  // Gemini with thought support
  Future<LLMResponse> _generateGeminiWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    final contents = messages
        .map((m) => {
              'role': m['role'] == 'assistant' ? 'model' : m['role'],
              'parts': [
                {'text': m['content']}
              ],
            })
        .toList();

    final endpoint =
        '${config.apiUrl}/models/${config.model}:generateContent';
    final generationConfig = <String, dynamic>{
      ..._geminiParameters(config),
    };
    _applyGeminiThinking(generationConfig, config);
    final requestData = {
      'contents': contents,
      'generationConfig': generationConfig,
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post(
      endpoint,
      options: Options(
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': config.apiKey,
        },
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final data = response.data as Map<String, dynamic>;
    String content = '';
    String? reasoning;
    final candidates = data['candidates'] as List<dynamic>?;
    if (candidates != null && candidates.isNotEmpty) {
      final contentData = (candidates[0] as Map<String, dynamic>)['content']
          as Map<String, dynamic>?;
      final parts = contentData?['parts'] as List<dynamic>?;
      if (parts != null && parts.isNotEmpty) {
        // Gemini may have thought in separate parts
        for (final part in parts) {
          final partMap = part as Map<String, dynamic>;
          if (partMap.containsKey('thought')) {
            reasoning =
                (reasoning ?? '') + (partMap['thought'] as String? ?? '');
          }
          if (partMap.containsKey('text')) {
            content += partMap['text'] as String? ?? '';
          }
        }
      }
    }

    _logResponse(config.provider.name, data,
        statusCode: response.statusCode,
        contentPreview:
            content.length > 100 ? '${content.substring(0, 100)}...' : content);

    return LLMResponse(content: content, reasoning: reasoning);
  }

  Stream<String> _streamGemini(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    // Gemini streaming is complex, fallback to non-streaming
    final response = await _generateGeminiWithReasoning(messages, config);
    _logStreamComplete(config.provider.name, response.content);
    yield response.content;
  }

  // Ollama with reasoning support
  Future<LLMResponse> _generateOllamaWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    final endpoint = '${config.apiUrl}/api/chat';
    final requestData = {
      'model': config.model,
      'messages': messages,
      'stream': false,
      'options': _ollamaOptions(config, includeExtended: true),
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post(
      endpoint,
      options: Options(
        headers: {'Content-Type': 'application/json'},
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final data = response.data as Map<String, dynamic>;
    final message = data['message'] as Map<String, dynamic>?;
    final content = message?['content'] as String? ?? '';
    // Ollama may return thinking in a separate field for some models
    final reasoning =
        message?['thinking'] as String? ?? message?['reasoning'] as String?;

    _logResponse(config.provider.name, data,
        statusCode: response.statusCode,
        contentPreview:
            content.length > 100 ? '${content.substring(0, 100)}...' : content);

    return LLMResponse(content: content, reasoning: reasoning);
  }

  Stream<String> _streamOllama(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    final endpoint = '${config.apiUrl}/api/chat';
    final requestData = {
      'model': config.model,
      'messages': messages,
      'stream': true,
      'options': _ollamaOptions(config, includeExtended: false),
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post<ResponseBody>(
      endpoint,
      options: Options(
        headers: {'Content-Type': 'application/json'},
        responseType: ResponseType.stream,
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final stream =
        response.data!.stream.cast<List<int>>().transform(utf8.decoder);
    final buffer = StringBuffer();
    final fullContent = StringBuffer();
    var isFirst = true;

    await for (final chunk in stream) {
      buffer.write(chunk);
      final lines = buffer.toString().split('\n');
      buffer.clear();

      for (int i = 0; i < lines.length - 1; i++) {
        final line = lines[i];
        if (line.isNotEmpty) {
          try {
            final json = jsonDecode(line) as Map<String, dynamic>;
            final message = json['message'] as Map<String, dynamic>?;
            final content = message?['content'] as String?;
            if (content != null) {
              _logStreamChunk(config.provider.name, content, isFirst: isFirst);
              isFirst = false;
              fullContent.write(content);
              yield content;
            }
          } catch (e) {
            // Skip malformed lines but log them
            _log('Skipping malformed JSON line: $e');
          }
        }
      }
      if (lines.isNotEmpty) {
        buffer.write(lines.last);
      }
    }

    _logStreamComplete(config.provider.name, fullContent.toString());
  }

  // KoboldCpp (typically doesn't support reasoning)
  Future<LLMResponse> _generateKoboldWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async {
    // Build prompt from messages
    final prompt = _buildKoboldPrompt(messages);

    final endpoint = '${config.apiUrl}/api/v1/generate';
    final requestData = <String, dynamic>{
      'prompt': prompt,
      ..._koboldParameters(config),
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post(
      endpoint,
      options: Options(
        headers: {'Content-Type': 'application/json'},
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final data = response.data as Map<String, dynamic>;
    String content = '';
    final results = data['results'] as List<dynamic>?;
    if (results != null && results.isNotEmpty) {
      content = (results[0] as Map<String, dynamic>)['text'] as String? ?? '';
    }

    _logResponse(config.provider.name, data,
        statusCode: response.statusCode,
        contentPreview:
            content.length > 100 ? '${content.substring(0, 100)}...' : content);

    // KoboldCpp doesn't typically return reasoning content
    return LLMResponse(content: content, reasoning: null);
  }

  Stream<String> _streamKobold(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    // KoboldCpp SSE streaming
    final prompt = _buildKoboldPrompt(messages);

    final endpoint = '${config.apiUrl}/api/extra/generate/stream';
    final requestData = <String, dynamic>{
      'prompt': prompt,
      ..._koboldParameters(config, includeExtended: false),
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post<ResponseBody>(
      endpoint,
      options: Options(
        headers: {'Content-Type': 'application/json'},
        responseType: ResponseType.stream,
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final stream =
        response.data!.stream.cast<List<int>>().transform(utf8.decoder);
    final buffer = StringBuffer();
    final fullContent = StringBuffer();
    var isFirst = true;

    await for (final chunk in stream) {
      buffer.write(chunk);
      final lines = buffer.toString().split('\n');
      buffer.clear();

      for (int i = 0; i < lines.length - 1; i++) {
        final line = lines[i];
        if (line.startsWith('data: ')) {
          try {
            final json = jsonDecode(line.substring(6)) as Map<String, dynamic>;
            final token = json['token'] as String?;
            if (token != null) {
              _logStreamChunk(config.provider.name, token, isFirst: isFirst);
              isFirst = false;
              fullContent.write(token);
              yield token;
            }
          } catch (e) {
            // Skip malformed lines but log them
            _log('Skipping malformed JSON line: $e');
          }
        }
      }
      if (lines.isNotEmpty) {
        buffer.write(lines.last);
      }
    }

    _logStreamComplete(config.provider.name, fullContent.toString());
  }

  String _buildKoboldPrompt(List<Map<String, dynamic>> messages) {
    final buffer = StringBuffer();
    for (final msg in messages) {
      final role = msg['role'];
      final content = msg['content'] ?? '';
      if (role == 'system') {
        buffer.writeln(content);
        buffer.writeln();
      } else if (role == 'user') {
        buffer.writeln('User: $content');
      } else if (role == 'assistant') {
        buffer.writeln('Assistant: $content');
      }
    }
    buffer.write('Assistant:');
    return buffer.toString();
  }

  // ============================================
  // STREAMING WITH REASONING SUPPORT
  // ============================================

  /// Validates, optionally folds assistant history into encrypted system
  /// context, strips every non-allowlisted message field, and encrypts all
  /// `system`/`user` payloads for Venice E2EE.
  ({List<Map<String, dynamic>> messages, bool hasPlaintextAssistantHistory})
      _prepareVeniceE2eeMessages(
    List<Map<String, dynamic>> messages, {
    required String modelPubKey,
    required bool foldAssistantHistory,
  }) {
    final cleaned = <({String role, String content})>[];
    for (final msg in messages) {
      final role = msg['role']?.toString() ?? '';
      if (role != 'system' && role != 'user' && role != 'assistant') {
        throw VeniceE2eeSecurityException(
          'unsupported_role',
          'Role "$role" is not permitted in Venice E2EE mode because non-standard roles cannot be safely encrypted.',
        );
      }
      final rawContent = msg['content'];
      if (rawContent is List || (rawContent != null && rawContent is! String)) {
        throw const VeniceE2eeSecurityException(
          'multimodal_unsupported',
          'Venice E2EE only supports text-only messages. Multimodal attachments are not supported in E2EE mode.',
        );
      }
      cleaned.add((role: role, content: rawContent as String? ?? ''));
    }

    final hasAssistantTurns = cleaned.any((m) => m.role == 'assistant');
    final outgoing = <Map<String, dynamic>>[];

    if (foldAssistantHistory && hasAssistantTurns) {
      // Combine all leading system messages and folded prior dialogue
      // (including all assistant/character turns) into ONE single encrypted
      // system message, followed by the final encrypted user message.
      // Venice's API proxy concatenates multiple `system` messages with
      // "\n\n" before forwarding to the TEE enclave, which corrupts hex
      // ciphertext if more than one `system` message is sent.
      final systemBlocks = <String>[];
      var firstDialogueIndex = 0;
      while (firstDialogueIndex < cleaned.length &&
          cleaned[firstDialogueIndex].role == 'system') {
        final sysText = cleaned[firstDialogueIndex].content.trim();
        if (sysText.isNotEmpty) {
          systemBlocks.add(sysText);
        }
        firstDialogueIndex++;
      }

      var dialogue = cleaned.sublist(firstDialogueIndex);

      // R29: a trailing assistant turn is a prefill ("Start Reply With") or a
      // partial reply being continued. Callers expect only the continuation
      // back, so keep that text and ask for the rest instead of folding it
      // into the history.
      String? partialReply;
      if (dialogue.isNotEmpty &&
          dialogue.last.role == 'assistant' &&
          dialogue.last.content.trim().isNotEmpty) {
        partialReply = dialogue.last.content;
        dialogue = dialogue.sublist(0, dialogue.length - 1);
      }

      // Extract any trailing post-history system messages so the final user
      // turn stays recognizable and we still emit at most one system message.
      final trailingSystemBlocks = <String>[];
      while (dialogue.isNotEmpty && dialogue.last.role == 'system') {
        final sysText = dialogue.last.content.trim();
        if (sysText.isNotEmpty) {
          trailingSystemBlocks.insert(0, sysText);
        }
        dialogue = dialogue.sublist(0, dialogue.length - 1);
      }

      final endsWithUser = dialogue.isNotEmpty && dialogue.last.role == 'user';
      final historyTurns = endsWithUser
          ? dialogue.sublist(0, dialogue.length - 1)
          : dialogue;
      final lastUserContent = endsWithUser ? dialogue.last.content : null;
      final String finalUserContent;
      if (partialReply != null) {
        final continueInstruction =
            'Your reply so far is below. Continue it from exactly where it '
            'stops. Output only the new text that follows, without repeating '
            'any of it.\n\nReply so far:\n$partialReply';
        finalUserContent = lastUserContent == null
            ? continueInstruction
            : '$lastUserContent\n\n---\n$continueInstruction';
      } else {
        finalUserContent =
            lastUserContent ?? 'Continue the conversation naturally as Assistant.';
      }

      if (historyTurns.isNotEmpty) {
        final transcript = StringBuffer(
          'Prior conversation history (encrypted end-to-end). Continue the conversation naturally as Assistant.\n\n',
        );
        for (final turn in historyTurns) {
          final speaker = switch (turn.role) {
            'user' => 'User',
            'assistant' => 'Assistant',
            _ => 'System',
          };
          transcript.writeln('$speaker: ${turn.content}');
        }
        systemBlocks.add(transcript.toString().trimRight());
      }
      systemBlocks.addAll(trailingSystemBlocks);

      if (systemBlocks.isNotEmpty) {
        outgoing.add(<String, dynamic>{
          'role': 'system',
          'content': VeniceE2eeCrypto.encryptMessage(
            systemBlocks.join('\n\n'),
            modelPubKey,
          ),
        });
      }

      outgoing.add(<String, dynamic>{
        'role': 'user',
        'content':
            VeniceE2eeCrypto.encryptMessage(finalUserContent, modelPubKey),
      });

      return (messages: outgoing, hasPlaintextAssistantHistory: false);
    }

    // Strict field allowlist: ONLY {'role', 'content'} ever leave the device.
    // Merge all `system` messages into a single encrypted `system` message
    // before encrypting so Venice's proxy never concatenates separate hex
    // ciphertexts with "\n\n".
    final mergedSystemBlocks = <String>[];
    final nonSystemTurns = <({String role, String content})>[];
    for (final turn in cleaned) {
      if (turn.role == 'system') {
        if (turn.content.trim().isNotEmpty) {
          mergedSystemBlocks.add(turn.content);
        }
      } else {
        nonSystemTurns.add(turn);
      }
    }
    if (mergedSystemBlocks.isNotEmpty) {
      outgoing.add(<String, dynamic>{
        'role': 'system',
        'content': VeniceE2eeCrypto.encryptMessage(
          mergedSystemBlocks.join('\n\n'),
          modelPubKey,
        ),
      });
    }
    for (final turn in nonSystemTurns) {
      if (turn.role == 'user') {
        outgoing.add(<String, dynamic>{
          'role': 'user',
          'content': VeniceE2eeCrypto.encryptMessage(turn.content, modelPubKey),
        });
      } else {
        outgoing.add(<String, dynamic>{
          'role': 'assistant',
          'content': turn.content,
        });
      }
    }

    return (
      messages: outgoing,
      hasPlaintextAssistantHistory: hasAssistantTurns,
    );
  }

  /// Fail-closed Venice AI E2EE streaming pipeline.
  ///
  /// Always strict (the Venice provider has no opt-out):
  /// - Refuses models that do not advertise E2EE support; never falls back
  ///   to plaintext.
  /// - Requires `locallyVerifiedChain` (R1).
  /// - Forces assistant-history folding on (R9).
  /// - Buffers all decrypted
  ///   chunks until `/tee/signature` returns `verified` with request-hash
  ///   binding, and throws [VeniceE2eeSecurityException] (discarding pending
  ///   chunks) on any non-verified outcome (`failed`, `error`, 404, timeout,
  ///   missing completion id) (R3).
  /// - Keeps attestation, signing key, request hash, and verification state
  ///   strictly per-request and only updates the badge after signature
  ///   verification completes (R14).
  Stream<LLMStreamChunk> _streamVeniceE2eeWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    final token = _newCancelToken();
    try {
      yield* _runVeniceE2ee(messages, config, token);
    } finally {
      if (!token.isCancelled) token.cancel();
      _releaseCancelToken(token);
    }
  }

  Stream<LLMStreamChunk> _runVeniceE2ee(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
    CancelToken requestCancelToken,
  ) async* {
    final requestSeq = ++_veniceRequestSeq;
    bool isLatestRequest() => requestSeq == _veniceRequestSeq;

    void setFailedIfLatest({
      VeniceModelCapabilities? modelCapabilities,
      VeniceAttestationResult? attestation,
      VeniceSignatureVerificationResult? lastSignatureVerification,
      VeniceSignatureStatus? signatureStatus,
      String? lastRequestId,
      VeniceTofuPinStatus? tofuStatus,
      VeniceEnclaveMeasurements? tofuPinnedMeasurements,
      VeniceEnclaveMeasurements? tofuObservedMeasurements,
      bool clearTofuMeasurements = false,
      bool hasUnverifiedReasoning = false,
      required String errorMessage,
    }) {
      if (!isLatestRequest()) return;
      veniceSecurityState.value = veniceSecurityState.value.copyWith(
        status: VeniceSecurityStatus.failed,
        modelId: config.model,
        modelCapabilities: modelCapabilities,
        attestation: attestation,
        lastRequestId: lastRequestId,
        lastSignatureVerification: lastSignatureVerification,
        signatureStatus: signatureStatus,
        tofuStatus: tofuStatus,
        tofuPinnedMeasurements: tofuPinnedMeasurements,
        tofuObservedMeasurements: tofuObservedMeasurements,
        clearTofuMeasurements: clearTofuMeasurements,
        hasUnverifiedReasoning: hasUnverifiedReasoning,
        errorMessage: errorMessage,
        updatedAt: DateTime.now().toUtc(),
      );
    }

    if (isLatestRequest()) {
      _lastVeniceStateEndpoint = _normalizedVeniceEndpoint(config.apiUrl);
      veniceSecurityState.value = veniceSecurityState.value.copyWith(
        status: VeniceSecurityStatus.verifying,
        modelId: config.model,
        signatureStatus: VeniceSignatureStatus.none,
        clearLastSignatureVerification: true,
        hasUnverifiedReasoning: false,
        clearErrorMessage: true,
        updatedAt: DateTime.now().toUtc(),
      );
    }

    // 1. Confirm model capabilities from endpoint-scoped cache or GET /models.
    //    The Venice provider is E2EE-only, so any failure here is fatal.
    var cap = _cachedVeniceCapability(config);
    if (cap == null) {
      try {
        await fetchVeniceModelCapabilities(
          config,
          cancelToken: requestCancelToken,
        );
        cap = _cachedVeniceCapability(config);
      } catch (e) {
        if (requestCancelToken.cancelError case final error?) throw error;
        final msg =
            'Failed to fetch Venice model capabilities while E2EE is required: $e';
        setFailedIfLatest(errorMessage: msg);
        throw VeniceE2eeSecurityException('capabilities_fetch_failed', msg);
      }
    }

    if (cap == null || !cap.supportsE2EE) {
      const msg = _veniceModelNotE2eeMessage;
      setFailedIfLatest(modelCapabilities: cap, errorMessage: msg);
      throw const VeniceE2eeSecurityException('e2ee_not_supported', msg);
    }

    // 2. Reject non-standard roles (e.g. tool) and multimodal/non-string
    //    content fail-closed BEFORE any network attestation or encryption.
    for (final msg in messages) {
      final role = msg['role']?.toString() ?? '';
      if (role != 'user' && role != 'system' && role != 'assistant') {
        final ex = VeniceE2eeSecurityException(
          'unsupported_role',
          'Role "$role" is not permitted in Venice E2EE mode because non-standard roles cannot be safely encrypted.',
        );
        setFailedIfLatest(modelCapabilities: cap, errorMessage: ex.message);
        throw ex;
      }
      final content = msg['content'];
      if (content is List || (content != null && content is! String)) {
        const ex = VeniceE2eeSecurityException(
          'multimodal_unsupported',
          'Venice E2EE only supports text-only messages. Multimodal attachments are not supported in E2EE mode.',
        );
        setFailedIfLatest(modelCapabilities: cap, errorMessage: ex.message);
        throw ex;
      }
    }

    // 3. Ensure fresh verified TEE attestation (< 60 seconds old), keyed by
    //    (baseUrl, model, strict, e2ee) so neither different-endpoint nor
    //    non-E2EE TEE entries are ever reused for E2EE sends (S15).
    const requireVerifiedChain = true;
    final cacheKey = _veniceAttestationCacheKey(
      config.apiUrl,
      config.model,
      requireVerifiedChain: requireVerifiedChain,
      isE2eeTarget: true,
    );
    var attestation = _veniceAttestationCache[cacheKey];
    final now = DateTime.now().toUtc();
    final hasFreshAttestation = attestation != null &&
        attestation.policyPassed &&
        attestation.keyBoundLocally &&
        attestation.nonceBoundLocally &&
        attestation.tofuStatus != VeniceTofuPinStatus.changed &&
        attestation.trustLevel ==
            VeniceAttestationTrustLevel.locallyVerifiedChain &&
        attestation.signingKey != null &&
        attestation.signingKey!.isNotEmpty &&
        (!_enforceIntelCrl ||
            attestation.intelCrlNextUpdate?.isAfter(now) == true) &&
        !now.isBefore(attestation.fetchedAt) &&
        now.difference(attestation.fetchedAt) < _veniceAttestationTtl;

    if (!hasFreshAttestation) {
      try {
        // Keep shared badge in `verifying` during an in-flight request (R14);
        // do not flash a green verified badge before response signature passes.
        attestation = await verifyVeniceEnclave(
          config,
          updateSharedState: false,
          cancelToken: requestCancelToken,
        );
      } on VeniceE2eeSecurityException {
        rethrow;
      } catch (e) {
        if (requestCancelToken.cancelError case final error?) throw error;
        final msg = 'Venice enclave attestation request failed: $e';
        setFailedIfLatest(modelCapabilities: cap, errorMessage: msg);
        throw VeniceE2eeSecurityException('attestation_failed', msg);
      }
    } else if (attestation.parsedTdxQuote != null) {
      // Re-check cached attestation against TOFU store so pin changes or
      // resets are reflected even during the 60-second cache window.
      final observed = VeniceEnclaveMeasurements.fromParsedQuote(
        attestation.parsedTdxQuote!,
      );
      final tofuResult = await _veniceTofuPinStore.verifyOrPin(
        apiUrl: config.apiUrl,
        modelId: config.model,
        observed: observed,
        now: _veniceVerificationClock?.call(),
      );
      if (tofuResult.status == VeniceTofuPinStatus.changed) {
        final msg = tofuResult.message ??
            'Venice enclave code fingerprint changed since first use.';
        _veniceAttestationCache.remove(cacheKey);
        final failedAtt = attestation.copyWith(
          policyPassed: false,
          trustLevel: VeniceAttestationTrustLevel.failed,
          policyFailures: List<String>.unmodifiable(<String>[
            ...attestation.policyFailures,
            msg,
          ]),
          tofuStatus: VeniceTofuPinStatus.changed,
          tofuPinnedMeasurements: tofuResult.pinned?.measurements,
          tofuObservedMeasurements: tofuResult.observed,
        );
        setFailedIfLatest(
          modelCapabilities: cap,
          attestation: failedAtt,
          tofuStatus: VeniceTofuPinStatus.changed,
          tofuPinnedMeasurements: tofuResult.pinned?.measurements,
          tofuObservedMeasurements: tofuResult.observed,
          errorMessage: msg,
        );
        throw VeniceE2eeSecurityException('tofu_measurement_changed', msg);
      }
      attestation = attestation.copyWith(
        tofuStatus: tofuResult.status,
        tofuPinnedMeasurements: tofuResult.pinned?.measurements,
        tofuObservedMeasurements: tofuResult.observed,
      );
      _veniceAttestationCache[cacheKey] = attestation;
    }

    if (attestation.tofuStatus == VeniceTofuPinStatus.changed) {
      _veniceAttestationCache.remove(cacheKey);
      final msg = attestation.policyFailures.isNotEmpty
          ? attestation.policyFailures.join(' ')
          : 'Venice enclave code fingerprint changed since first use.';
      setFailedIfLatest(
        modelCapabilities: cap,
        attestation: attestation,
        tofuStatus: VeniceTofuPinStatus.changed,
        tofuPinnedMeasurements: attestation.tofuPinnedMeasurements,
        tofuObservedMeasurements: attestation.tofuObservedMeasurements,
        errorMessage: msg,
      );
      throw VeniceE2eeSecurityException('tofu_measurement_changed', msg);
    }

    final chainSatisfied = attestation.trustLevel ==
        VeniceAttestationTrustLevel.locallyVerifiedChain;
    if (!attestation.policyPassed ||
        !attestation.keyBoundLocally ||
        !attestation.nonceBoundLocally ||
        !chainSatisfied ||
        attestation.signingKey == null ||
        attestation.signingKey!.isEmpty) {
      final msg = attestation.policyFailures.isNotEmpty
          ? attestation.policyFailures.join(' ')
          : (!attestation.keyBoundLocally
              ? 'Venice E2EE requires the enclave signing key to be locally bound in TDX REPORTDATA[0..20].'
              : !attestation.nonceBoundLocally
                  ? 'Venice E2EE requires the client nonce to be locally bound in TDX REPORTDATA[32..64].'
                  : !chainSatisfied
                      ? 'Venice E2EE requires a locally verified Intel PCK certificate chain (locallyVerifiedChain).'
                      : 'Venice TEE attestation verification failed.');
      setFailedIfLatest(
        modelCapabilities: cap,
        attestation: attestation,
        errorMessage: msg,
      );
      throw VeniceE2eeSecurityException('attestation_failed', msg);
    }

    final modelPubKey = attestation.signingKey!;
    final perRequestSigningAddress =
        VeniceE2eeCrypto.deriveSigningAddressFromKey(modelPubKey);
    if (perRequestSigningAddress == null || perRequestSigningAddress.isEmpty) {
      const msg =
          'Attested enclave signing key is not a valid uncompressed secp256k1 point.';
      setFailedIfLatest(
        modelCapabilities: cap,
        attestation: attestation,
        errorMessage: msg,
      );
      throw const VeniceE2eeSecurityException('attestation_failed', msg);
    }

    // 4. Generate fresh session secp256k1 ephemeral keypair, always fold
    //    assistant history (R9), enforce strict message field allowlist, and
    //    encrypt.
    const effectiveFoldAssistantHistory = true;
    final activeKeyPair = VeniceE2eeCrypto.generateEphemeralKeyPair();
    try {
      VeniceE2eeCrypto.validateClientPubkey(activeKeyPair.publicKeyHex);

      final prepared = _prepareVeniceE2eeMessages(
        messages,
        modelPubKey: modelPubKey,
        foldAssistantHistory: effectiveFoldAssistantHistory,
      );
      final encryptedMessages = prepared.messages;
      final hasPlaintextAssistantHistory =
          prepared.hasPlaintextAssistantHistory;

      // 5. Build E2EE request (omit stop, reasoning_effort, tools) and keep
      //    the exact serialized wire JSON so we can bind its SHA-256 hash into
      //    the response signature check (R3).
      final baseUrl = _stripTrailingSlashes(config.apiUrl);
      final endpoint = '$baseUrl/chat/completions';
      final requestData = <String, dynamic>{
        'model': config.model,
        'messages': encryptedMessages,
        ..._openAiCoreParameters(config),
        if (config.sendsParameter(SamplerParameters.seed) && config.seed != -1)
          'seed': config.seed,
        'stream': true,
        'venice_parameters': <String, dynamic>{
          'enable_e2ee': true,
          'include_venice_system_prompt': false,
        },
      };
      final serializedRequestBody = jsonEncode(requestData);

      final headers = <String, String>{
        'Authorization': 'Bearer ${config.apiKey}',
        'Content-Type': 'application/json',
        'X-Venice-TEE-Client-Pub-Key': activeKeyPair.publicKeyHex,
        'X-Venice-TEE-Model-Pub-Key': modelPubKey,
        'X-Venice-TEE-Signing-Algo': 'ecdsa',
      };

      // 6. Suppress plaintext logging: encrypted metadata only.
      _logRequest(endpoint, requestData, config, isE2ee: true);

      final sendAt = DateTime.now().toUtc();
      if (sendAt.isBefore(attestation.fetchedAt) ||
          sendAt.difference(attestation.fetchedAt) >= _veniceAttestationTtl ||
          (_enforceIntelCrl &&
              attestation.intelCrlNextUpdate?.isAfter(sendAt) != true)) {
        const msg =
            'Venice attestation expired before the request could be sent.';
        setFailedIfLatest(
          modelCapabilities: cap,
          attestation: attestation,
          errorMessage: msg,
        );
        throw const VeniceE2eeSecurityException('stale_attestation', msg);
      }

      final response = await _dio.post<ResponseBody>(
        endpoint,
        options: Options(
          headers: headers,
          responseType: ResponseType.stream,
          followRedirects: false,
          receiveTimeout: teeResponseIdleTimeout,
          sendTimeout: teeResponseIdleTimeout,
          validateStatus: (status) => true,
        ),
        data: serializedRequestBody,
        cancelToken: requestCancelToken,
      );

      if (response.statusCode == null ||
          response.statusCode! < 200 ||
          response.statusCode! >= 300) {
        _log('HTTP Error in Venice E2EE stream: ${response.statusCode}');
        final errorMsg = 'Venice E2EE returned HTTP ${response.statusCode}.';
        setFailedIfLatest(
          modelCapabilities: cap,
          attestation: attestation,
          errorMessage: errorMsg,
        );
        throw VeniceE2eeSecurityException('venice_http_error', errorMsg);
      }

      // 7. Strict chunk decryption. In strict mode, buffer decrypted chunks
      //    until the enclave response signature verifies (R3).
      final stream = boundedTeeResponse(
        response.data!.stream,
        maxBytes: teeMaxInferenceBytes,
      ).cast<List<int>>().transform(utf8.decoder);
      final rawSseBody = StringBuffer();
      final fullDecryptedContent = StringBuffer();
      final fullDecryptedReasoning = StringBuffer();
      final pendingChunks = <LLMStreamChunk>[];
      var encryptedChunkCount = 0;
      String? completionId;
      var loggedStart = false;

      String decryptChunkStrict(String rawHex) {
        if (!VeniceE2eeCrypto.isValidEncryptedHex(rawHex)) {
          const ex = VeniceE2eeSecurityException(
            'unencrypted_or_invalid_chunk',
            'Received unencrypted or malformed chunk in Venice E2EE response stream.',
          );
          setFailedIfLatest(
            modelCapabilities: cap,
            attestation: attestation,
            errorMessage: ex.message,
          );
          throw ex;
        }
        try {
          return VeniceE2eeCrypto.decryptChunk(
            rawHex,
            activeKeyPair.privateKey,
          );
        } catch (e) {
          final ex = VeniceE2eeSecurityException(
            'unencrypted_or_invalid_chunk',
            'Failed to authenticate or decrypt Venice E2EE chunk: $e',
          );
          setFailedIfLatest(
            modelCapabilities: cap,
            attestation: attestation,
            errorMessage: ex.message,
          );
          throw ex;
        }
      }

      Iterable<LLMStreamChunk> processSseLine(String rawLine) sync* {
        final line = rawLine.trimRight();
        if (!line.startsWith('data: ')) return;
        final payload = line.substring(6).trim();
        if (payload.isEmpty || payload == '[DONE]') return;

        Map<String, dynamic> json;
        try {
          final decoded = jsonDecode(payload);
          if (decoded is! Map<String, dynamic>) return;
          json = decoded;
        } on FormatException {
          _log('Skipping malformed SSE JSON line in Venice E2EE stream.');
          return;
        }

        final id = json['id']?.toString();
        if (id != null && id.isNotEmpty) {
          completionId = id;
        }

        final choices = json['choices'] as List<dynamic>?;
        if (choices == null || choices.isEmpty) return;

        final choice = choices[0] as Map<String, dynamic>;
        final delta = choice['delta'] as Map<String, dynamic>?;
        final finishReason = choice['finish_reason'];
        if (finishReason != null) {
          _log('🏁 VENICE E2EE STREAM FINISH - finish_reason: $finishReason');
        }

        final rawReasoning = delta?['reasoning_content'] as String?;
        if (rawReasoning != null && rawReasoning.isNotEmpty) {
          final decryptedReasoning = decryptChunkStrict(rawReasoning);
          encryptedChunkCount++;
          if (!loggedStart) {
            _log('📥 E2EE STREAM START from venice');
            loggedStart = true;
          }
          fullDecryptedReasoning.write(decryptedReasoning);
          yield LLMStreamChunk(
            reasoning: decryptedReasoning,
            isReasoningChunk: true,
          );
        }

        final rawContent = delta?['content'] as String?;
        if (rawContent != null && rawContent.isNotEmpty) {
          final decryptedContent = decryptChunkStrict(rawContent);
          encryptedChunkCount++;
          if (!loggedStart) {
            _log('📥 E2EE STREAM START from venice');
            loggedStart = true;
          }
          fullDecryptedContent.write(decryptedContent);
          yield LLMStreamChunk(content: decryptedContent);
        }
      }

      final lines = stream.map((chunk) {
        rawSseBody.write(chunk);
        return chunk;
      }).transform(const LineSplitter());
      await for (final line in lines) {
        // Buffer until the response signature verifies (R3).
        pendingChunks.addAll(processSseLine(line));
      }

      _log(
        '📥 E2EE STREAM COMPLETE from venice '
        '(encrypted chunks decrypted: $encryptedChunkCount, '
        'decrypted chars: ${fullDecryptedContent.length})',
      );

      // 9. Per-request response signature verification (R3 & R14).
      //    Never set a green/active badge before signature verification passes.
      final effectiveCompletionId = completionId;
      if (effectiveCompletionId == null || effectiveCompletionId.isEmpty) {
        const msg =
            'Venice E2EE stream did not include a completion ID required for response signature verification.';
        setFailedIfLatest(
          modelCapabilities: cap,
          attestation: attestation,
          signatureStatus: VeniceSignatureStatus.failed,
          errorMessage: msg,
        );
        pendingChunks.clear();
        throw const VeniceE2eeSecurityException('missing_completion_id', msg);
      }

      // F-1: Reject duplicate SSE completion IDs across distinct completions so
      // a malicious proxy cannot bypass the proxy-signature replay guard by
      // reusing a previously verified `id`.
      final completionIdKey =
          '${_normalizedVeniceEndpoint(config.apiUrl)}|$effectiveCompletionId';
      if (!_seenVeniceCompletionIds.add(completionIdKey)) {
        const msg =
            'Venice E2EE stream reused a previously seen completion ID (possible signature replay).';
        setFailedIfLatest(
          modelCapabilities: cap,
          attestation: attestation,
          lastRequestId: effectiveCompletionId,
          signatureStatus: VeniceSignatureStatus.failed,
          errorMessage: msg,
        );
        pendingChunks.clear();
        throw const VeniceE2eeSecurityException('duplicate_completion_id', msg);
      }
      while (_seenVeniceCompletionIds.length > _maxSeenVeniceCompletionIds) {
        _seenVeniceCompletionIds.remove(_seenVeniceCompletionIds.first);
      }

      // E-9: Store only SHA-256 digests in the verification record rather than
      // retaining decrypted plaintext responses on the Dart heap.
      final decryptedContentStr = fullDecryptedContent.toString();
      final decryptedReasoningStr = fullDecryptedReasoning.toString();
      final rawSseBodyStr = rawSseBody.toString();
      final hasReasoning = decryptedReasoningStr.isNotEmpty;
      final expectedRequestHash =
          VeniceE2eeCrypto.sha256Hex(serializedRequestBody);
      final expectedContentHash =
          VeniceE2eeCrypto.sha256Hex(decryptedContentStr);
      final expectedRawResponseHash =
          VeniceE2eeCrypto.sha256Hex(rawSseBodyStr);
      final expectedCombinedHash = hasReasoning
          ? VeniceE2eeCrypto.sha256Hex(
              '$decryptedReasoningStr$decryptedContentStr',
            )
          : null;
      fullDecryptedContent.clear();
      fullDecryptedReasoning.clear();
      rawSseBody.clear();

      final record = _VeniceRequestVerificationRecord(
        requestSeq: requestSeq,
        requestId: effectiveCompletionId,
        apiUrl: config.apiUrl,
        modelId: config.model,
        attestation: attestation,
        modelCapabilities: cap,
        signingAddress: perRequestSigningAddress,
        expectedRequestHash: expectedRequestHash,
        expectedContentHash: expectedContentHash,
        expectedCombinedReasoningContentHash: expectedCombinedHash,
        expectedRawResponseHash: expectedRawResponseHash,
        hasReasoning: hasReasoning,
        encryptedChunksDecrypted: encryptedChunkCount,
        hasPlaintextAssistantHistory: hasPlaintextAssistantHistory,
      );
      final sigResult = await _verifyRequestRecordSignature(
        record,
        apiKey: config.apiKey,
        updateSharedState: true,
        allowSameRequestReverify: false,
        isStillLatest: () =>
            isLatestRequest() && !requestCancelToken.isCancelled,
        cancelToken: requestCancelToken,
      );
      if (requestCancelToken.cancelError case final error?) throw error;
      if (sigResult.status != VeniceSignatureStatus.verified) {
        final isCryptoFail = sigResult.status == VeniceSignatureStatus.failed;
        final errMsg = sigResult.error ??
            'Venice response signature verification did not pass (${sigResult.status.name}).';
        setFailedIfLatest(
          modelCapabilities: cap,
          attestation: attestation,
          lastRequestId: effectiveCompletionId,
          lastSignatureVerification: sigResult,
          signatureStatus: sigResult.status,
          errorMessage: errMsg,
        );
        pendingChunks.clear();
        throw VeniceE2eeSecurityException(
          isCryptoFail
              ? 'signature_verification_failed'
              : 'signature_verification_error',
          errMsg,
        );
      }

      // Record only after signature verification succeeds so an unverified or
      // failed completion is never exposed to manual "Verify Last Signature".
      _recordVeniceCompletedRequest(record);

      // Only release decrypted assistant text once the signature is verified.
      for (final item in pendingChunks) {
        yield item;
      }
    } on FormatException {
      const msg = 'Venice returned an invalid or oversized encrypted response.';
      setFailedIfLatest(
        modelCapabilities: cap,
        attestation: attestation,
        errorMessage: msg,
      );
      throw const VeniceE2eeSecurityException('invalid_response', msg);
    } on TimeoutException {
      const msg = 'Venice encrypted response timed out.';
      setFailedIfLatest(
        modelCapabilities: cap,
        attestation: attestation,
        errorMessage: msg,
      );
      throw const VeniceE2eeSecurityException('response_timeout', msg);
    } on VeniceE2eeSecurityException {
      rethrow;
    } on DioException catch (e) {
      if (e.type == DioExceptionType.cancel || CancelToken.isCancel(e)) {
        rethrow;
      }
      _log('DioException in Venice E2EE stream: ${e.type}', error: e.message);
      final errorMessage = _formatDioException(e);
      throw Exception(errorMessage);
    } finally {
      // Always zero the ephemeral private key.
      activeKeyPair.dispose();
    }
  }

  /// OpenAI streaming with reasoning support (for o1/o3 models)
  Stream<LLMStreamChunk> _streamOpenAIWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    if (_isVeniceE2eeModel(config)) {
      yield* _streamVeniceE2eeWithReasoning(messages, config);
      return;
    }

    try {
      final endpoint = '${config.apiUrl}/chat/completions';
      final requestData = <String, dynamic>{
        'model': config.model,
        'messages': _prepareOpenAIMessages(messages, config),
        ..._openAiCoreParameters(config),
        ..._openAiOptionalParameters(config),
        'stream': true,
      };
      _applyOpenRouterRouting(requestData, config);

      // Add extended parameters for compatible providers (OpenRouter, local, etc)
      if (config.provider != LLMProvider.openai) {
        requestData.addAll(_openAiExtendedParameters(config));
      }

      _applyOpenAIReasoning(requestData, config);

      _logRequest(endpoint, requestData, config);

      final response = await _dio.post<ResponseBody>(
        endpoint,
        options: Options(
          headers: {
            'Authorization': 'Bearer ${config.apiKey}',
            'Content-Type': 'application/json',
          },
          responseType: ResponseType.stream,
          validateStatus: (status) => true, // Accept all status codes
        ),
        data: requestData,
        cancelToken: _newCancelToken(),
      );

      // Check for HTTP errors before processing stream
      if (response.statusCode == null ||
          response.statusCode! < 200 ||
          response.statusCode! >= 300) {
        _log('HTTP Error in stream: ${response.statusCode}');
        // For streaming, we need to read the error from the response body
        final errorBytes = await response.data!.stream.toList();
        final errorData = utf8.decode(errorBytes.expand((x) => x).toList());
        _log('Error response: $errorData');

        try {
          final errorJson = jsonDecode(errorData);
          final errorMsg = _extractErrorMessage(errorJson);
          throw Exception(
            'HTTP ${response.statusCode} at $endpoint. Check the API base URL and selected model.\n$errorMsg',
          );
        } catch (e) {
          if (e is Exception && e.toString().contains('HTTP')) {
            rethrow;
          }
          throw Exception(
            'HTTP ${response.statusCode} at $endpoint. Check the API base URL and selected model.\n$errorData',
          );
        }
      }

      final stream =
          response.data!.stream.cast<List<int>>().transform(utf8.decoder);
      final buffer = StringBuffer();
      final fullContent = StringBuffer();
      final fullReasoning = StringBuffer();
      var isFirst = true;

      await for (final chunk in stream) {
        buffer.write(chunk);
        final lines = buffer.toString().split('\n');
        buffer.clear();

        for (int i = 0; i < lines.length - 1; i++) {
          final line = lines[i];
          if (line.startsWith('data: ') && !line.contains('[DONE]')) {
            try {
              final json =
                  jsonDecode(line.substring(6)) as Map<String, dynamic>;
              final choices = json['choices'] as List<dynamic>?;
              if (choices != null && choices.isNotEmpty) {
                final choice = choices[0] as Map<String, dynamic>;
                final delta = choice['delta'] as Map<String, dynamic>?;

                // Check for finish_reason and log the raw data when present
                final finishReason = choice['finish_reason'];
                if (finishReason != null) {
                  _log(
                      '═══════════════════════════════════════════════════════════════');
                  _log('🏁 STREAM FINISH - finish_reason: $finishReason');
                  _log(
                      '───────────────────────────────────────────────────────────────');
                  _log('Raw JSON: ${line.substring(6)}');
                  _log(
                      '═══════════════════════════════════════════════════════════════');
                }

                // Check for reasoning_content (OpenAI o1/o3 models)
                final reasoningContent = delta?['reasoning_content'] as String?;
                if (reasoningContent != null) {
                  _logStreamChunk(
                      config.provider.name, '[reasoning] $reasoningContent',
                      isFirst: isFirst);
                  isFirst = false;
                  fullReasoning.write(reasoningContent);
                  yield LLMStreamChunk(
                      reasoning: reasoningContent, isReasoningChunk: true);
                }

                // Regular content
                final content = delta?['content'] as String?;
                if (content != null) {
                  _logStreamChunk(config.provider.name, content,
                      isFirst: isFirst);
                  isFirst = false;
                  fullContent.write(content);
                  yield LLMStreamChunk(content: content);
                }
              }
            } catch (e) {
              // Skip malformed lines
              _log('Skipping malformed JSON line: $e');
            }
          }
        }
        if (lines.isNotEmpty) {
          buffer.write(lines.last);
        }
      }

      _logStreamComplete(config.provider.name, fullContent.toString());
      if (fullReasoning.isNotEmpty) {
        _log('Reasoning content: ${fullReasoning.toString()}');
      }
    } on DioException catch (e, stackTrace) {
      _log('DioException in stream: ${e.type}',
          error: e.message, stackTrace: stackTrace);
      _log('DioException response: ${e.response?.data}');

      final errorMessage = _formatDioException(e);
      throw Exception(errorMessage);
    } catch (e, stackTrace) {
      _log('Error in stream: $e', stackTrace: stackTrace);
      throw Exception('Stream error: $e');
    }
  }

  /// Claude streaming with thinking support
  Stream<LLMStreamChunk> _streamClaudeWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    final systemMessage = messages.firstWhere(
      (m) => m['role'] == 'system',
      orElse: () => {'role': 'system', 'content': ''},
    );
    final chatMessages = messages.where((m) => m['role'] != 'system').toList();

    final endpoint = '${config.apiUrl}/v1/messages';
    final requestData = <String, dynamic>{
      'model': config.model,
      ..._claudeParameters(config),
      'system': systemMessage['content'],
      'messages': chatMessages,
      'stream': true,
    };
    _applyClaudeThinking(requestData, config, stream: true);
    _applyClaudePromptCaching(requestData, config);

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post<ResponseBody>(
      endpoint,
      options: Options(
        headers: {
          'x-api-key': config.apiKey,
          'anthropic-version': '2023-06-01',
          'Content-Type': 'application/json',
        },
        responseType: ResponseType.stream,
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final stream =
        response.data!.stream.cast<List<int>>().transform(utf8.decoder);
    final buffer = StringBuffer();
    final fullContent = StringBuffer();
    final fullThinking = StringBuffer();
    var isFirst = true;
    var currentBlockType = ''; // Track current content block type

    await for (final chunk in stream) {
      buffer.write(chunk);
      final lines = buffer.toString().split('\n');
      buffer.clear();

      for (int i = 0; i < lines.length - 1; i++) {
        final line = lines[i];
        if (line.startsWith('data: ')) {
          try {
            final json = jsonDecode(line.substring(6)) as Map<String, dynamic>;
            final eventType = json['type'] as String?;

            // Track content block type for thinking blocks
            if (eventType == 'content_block_start') {
              final contentBlock =
                  json['content_block'] as Map<String, dynamic>?;
              currentBlockType = contentBlock?['type'] as String? ?? '';
            }

            if (eventType == 'content_block_delta') {
              final delta = json['delta'] as Map<String, dynamic>?;
              final deltaType = delta?['type'] as String?;

              // Check for thinking delta (Claude's extended thinking)
              if (deltaType == 'thinking_delta') {
                final thinking = delta?['thinking'] as String?;
                if (thinking != null) {
                  _logStreamChunk(config.provider.name, '[thinking] $thinking',
                      isFirst: isFirst);
                  isFirst = false;
                  fullThinking.write(thinking);
                  yield LLMStreamChunk(
                      reasoning: thinking, isReasoningChunk: true);
                }
              }
              // Regular text delta
              else if (deltaType == 'text_delta') {
                final text = delta?['text'] as String?;
                if (text != null) {
                  // Check if this is inside a thinking block
                  if (currentBlockType == 'thinking') {
                    _logStreamChunk(config.provider.name, '[thinking] $text',
                        isFirst: isFirst);
                    isFirst = false;
                    fullThinking.write(text);
                    yield LLMStreamChunk(
                        reasoning: text, isReasoningChunk: true);
                  } else {
                    _logStreamChunk(config.provider.name, text,
                        isFirst: isFirst);
                    isFirst = false;
                    fullContent.write(text);
                    yield LLMStreamChunk(content: text);
                  }
                }
              }
            }

            if (eventType == 'content_block_stop') {
              currentBlockType = '';
            }
          } catch (e) {
            // Skip malformed lines but log them
            _log('Skipping malformed JSON line: $e');
          }
        }
      }
      if (lines.isNotEmpty) {
        buffer.write(lines.last);
      }
    }

    _logStreamComplete(config.provider.name, fullContent.toString());
    if (fullThinking.isNotEmpty) {
      _log('Thinking content: ${fullThinking.toString()}');
    }
  }

  /// Gemini streaming with thought support
  Stream<LLMStreamChunk> _streamGeminiWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    // Gemini 2.0 Flash Thinking returns thought in a separate part
    final contents = messages
        .map((m) => {
              'role': m['role'] == 'assistant' ? 'model' : m['role'],
              'parts': [
                {'text': m['content']}
              ],
            })
        .toList();

    final endpoint =
        '${config.apiUrl}/models/${config.model}:streamGenerateContent';
    final generationConfig = <String, dynamic>{
      ..._geminiParameters(config),
    };
    _applyGeminiThinking(generationConfig, config);
    final requestData = {
      'contents': contents,
      'generationConfig': generationConfig,
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post<ResponseBody>(
      endpoint,
      options: Options(
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': config.apiKey,
        },
        responseType: ResponseType.stream,
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final stream =
        response.data!.stream.cast<List<int>>().transform(utf8.decoder);
    final decoder = _GeminiJsonArrayObjectDecoder();
    final fullContent = StringBuffer();
    final fullThought = StringBuffer();
    var isFirst = true;

    await for (final chunk in stream) {
      for (final json in decoder.add(chunk)) {
        final candidates = json['candidates'] as List<dynamic>?;
        if (candidates == null || candidates.isEmpty) continue;

        final candidate = candidates[0] as Map<String, dynamic>;
        final content = candidate['content'] as Map<String, dynamic>?;
        final contentParts = content?['parts'] as List<dynamic>?;
        if (contentParts == null) continue;

        for (final contentPart in contentParts) {
          if (contentPart is! Map<String, dynamic>) continue;

          final text = contentPart['text'] as String?;
          final thoughtValue = contentPart['thought'];
          final String? thought;
          if (thoughtValue is String && thoughtValue.isNotEmpty) {
            thought = thoughtValue;
          } else if (thoughtValue == true) {
            thought = text;
          } else {
            thought = null;
          }
          if (thought != null && thought.isNotEmpty) {
            _logStreamChunk(
              config.provider.name,
              '[thought] $thought',
              isFirst: isFirst,
            );
            isFirst = false;
            fullThought.write(thought);
            yield LLMStreamChunk(
              reasoning: thought,
              isReasoningChunk: true,
            );
          } else if (text != null && text.isNotEmpty) {
            _logStreamChunk(
              config.provider.name,
              text,
              isFirst: isFirst,
            );
            isFirst = false;
            fullContent.write(text);
            yield LLMStreamChunk(content: text);
          }
        }
      }
    }

    _logStreamComplete(config.provider.name, fullContent.toString());
    if (fullThought.isNotEmpty) {
      _log('Thought content: ${fullThought.toString()}');
    }
  }

  /// Ollama streaming with reasoning support
  Stream<LLMStreamChunk> _streamOllamaWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    final endpoint = '${config.apiUrl}/api/chat';
    final requestData = {
      'model': config.model,
      'messages': messages,
      'stream': true,
      'options': _ollamaOptions(config, includeExtended: true),
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post<ResponseBody>(
      endpoint,
      options: Options(
        headers: {'Content-Type': 'application/json'},
        responseType: ResponseType.stream,
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final stream =
        response.data!.stream.cast<List<int>>().transform(utf8.decoder);
    final buffer = StringBuffer();
    final fullContent = StringBuffer();
    var isFirst = true;

    await for (final chunk in stream) {
      buffer.write(chunk);
      final lines = buffer.toString().split('\n');
      buffer.clear();

      for (int i = 0; i < lines.length - 1; i++) {
        final line = lines[i];
        if (line.isNotEmpty) {
          try {
            final json = jsonDecode(line) as Map<String, dynamic>;
            final message = json['message'] as Map<String, dynamic>?;
            final content = message?['content'] as String?;
            if (content != null) {
              _logStreamChunk(config.provider.name, content, isFirst: isFirst);
              isFirst = false;
              fullContent.write(content);
              yield LLMStreamChunk(content: content);
            }
          } catch (e) {
            // Skip malformed lines but log them
            _log('Skipping malformed JSON line: $e');
          }
        }
      }
      if (lines.isNotEmpty) {
        buffer.write(lines.last);
      }
    }

    _logStreamComplete(config.provider.name, fullContent.toString());
  }

  /// KoboldCpp streaming (no reasoning support)
  Stream<LLMStreamChunk> _streamKoboldWithReasoning(
    List<Map<String, dynamic>> messages,
    LLMConfig config,
  ) async* {
    final prompt = _buildKoboldPrompt(messages);

    final endpoint = '${config.apiUrl}/api/extra/generate/stream';
    final requestData = <String, dynamic>{
      'prompt': prompt,
      ..._koboldParameters(config),
    };

    _logRequest(endpoint, requestData, config);

    final response = await _dio.post<ResponseBody>(
      endpoint,
      options: Options(
        headers: {'Content-Type': 'application/json'},
        responseType: ResponseType.stream,
      ),
      data: requestData,
      cancelToken: _newCancelToken(),
    );

    final stream =
        response.data!.stream.cast<List<int>>().transform(utf8.decoder);
    final buffer = StringBuffer();
    final fullContent = StringBuffer();
    var isFirst = true;

    await for (final chunk in stream) {
      buffer.write(chunk);
      final lines = buffer.toString().split('\n');
      buffer.clear();

      for (int i = 0; i < lines.length - 1; i++) {
        final line = lines[i];
        if (line.startsWith('data: ')) {
          try {
            final json = jsonDecode(line.substring(6)) as Map<String, dynamic>;
            final token = json['token'] as String?;
            if (token != null) {
              _logStreamChunk(config.provider.name, token, isFirst: isFirst);
              isFirst = false;
              fullContent.write(token);
              yield LLMStreamChunk(content: token);
            }
          } catch (e) {
            // Skip malformed lines but log them
            _log('Skipping malformed JSON line: $e');
          }
        }
      }
      if (lines.isNotEmpty) {
        buffer.write(lines.last);
      }
    }

    _logStreamComplete(config.provider.name, fullContent.toString());
  }
}

/// Immutable per-request Venice E2EE verification snapshot (R3 / R14 / E-9) so
/// concurrent requests never overwrite each other's attestation, signing
/// address, or request-hash binding, and decrypted plaintext is never retained
/// on the Dart heap after streaming completes.
class _VeniceRequestVerificationRecord {
  final int requestSeq;
  final String requestId;
  final String apiUrl;
  final String modelId;
  final VeniceAttestationResult attestation;
  final VeniceModelCapabilities? modelCapabilities;
  final String signingAddress;
  final String expectedRequestHash;
  final String expectedContentHash;
  final String? expectedCombinedReasoningContentHash;
  final String expectedRawResponseHash;
  final bool hasReasoning;
  final int encryptedChunksDecrypted;
  final bool hasPlaintextAssistantHistory;

  const _VeniceRequestVerificationRecord({
    required this.requestSeq,
    required this.requestId,
    required this.apiUrl,
    required this.modelId,
    required this.attestation,
    required this.modelCapabilities,
    required this.signingAddress,
    required this.expectedRequestHash,
    required this.expectedContentHash,
    this.expectedCombinedReasoningContentHash,
    required this.expectedRawResponseHash,
    required this.hasReasoning,
    required this.encryptedChunksDecrypted,
    required this.hasPlaintextAssistantHistory,
  });
}
