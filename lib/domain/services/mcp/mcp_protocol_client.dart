import 'dart:async';
import 'dart:convert';

// ignore: depend_on_referenced_packages
import 'package:http/http.dart' as http;
import 'package:mcp_dart/mcp_dart.dart' as sdk;
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/domain/models/built_in_tool.dart';
import 'package:native_tavern/domain/models/mcp.dart';
import 'package:native_tavern/domain/models/tool_calling.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';

typedef McpToolsChangedCallback = FutureOr<void> Function();
typedef McpProtocolErrorCallback = void Function(Object error);

/// Hard upper bound on serialized MCP tool call result size (S22).
const int maxMcpToolResultBytes = 256 * 1024; // 256 KiB

/// Hard upper bound on JSON nesting depth in MCP tool call results (S22).
const int maxMcpToolResultDepth = 32;

/// Validates an MCP tool call result against nesting depth and total serialized
/// UTF-8 byte limits before forwarding it back to the LLM or UI (S22).
Map<String, dynamic> validateMcpToolResultPayload(
  Map<String, dynamic> payload, {
  int maxBytes = maxMcpToolResultBytes,
  int maxDepth = maxMcpToolResultDepth,
}) {
  // Check nesting depth and an approximate size budget iteratively BEFORE
  // calling jsonEncode so deeply nested or huge structures cannot stack
  // overflow or allocate unbounded intermediate strings.
  _verifyMcpJsonBounds(
    payload,
    maxBytes: maxBytes,
    maxDepth: maxDepth,
  );

  final encodedBytes = utf8.encode(jsonEncode(payload)).length;
  if (encodedBytes > maxBytes) {
    throw McpException(
      'result_too_large',
      'MCP tool result exceeds maximum allowed size of $maxBytes bytes.',
    );
  }
  return payload;
}

void _verifyMcpJsonBounds(
  Object? root, {
  required int maxBytes,
  required int maxDepth,
}) {
  final stack = <({Object? value, int depth})>[
    (value: root, depth: 0),
  ];
  var estimatedBytes = 0;
  var visitedNodes = 0;

  while (stack.isNotEmpty) {
    final current = stack.removeLast();
    final value = current.value;
    final depth = current.depth;

    if (depth > maxDepth) {
      throw McpException(
        'result_too_deep',
        'MCP tool result exceeds maximum JSON nesting depth of $maxDepth.',
      );
    }

    visitedNodes++;
    if (visitedNodes > maxBytes) {
      throw McpException(
        'result_too_large',
        'MCP tool result exceeds maximum allowed size of $maxBytes bytes.',
      );
    }

    if (value == null || value is bool) {
      estimatedBytes += 5;
    } else if (value is num) {
      estimatedBytes += 16;
    } else if (value is String) {
      // Fast lower-bound byte check before exact UTF-8 encoding.
      if (value.length > maxBytes) {
        throw McpException(
          'result_too_large',
          'MCP tool result exceeds maximum allowed size of $maxBytes bytes.',
        );
      }
      estimatedBytes += utf8.encode(value).length + 2;
    } else if (value is List) {
      estimatedBytes += 2;
      if (value.length > maxBytes) {
        throw McpException(
          'result_too_large',
          'MCP tool result exceeds maximum allowed size of $maxBytes bytes.',
        );
      }
      for (final item in value) {
        stack.add((value: item, depth: depth + 1));
      }
    } else if (value is Map) {
      estimatedBytes += 2;
      if (value.length > maxBytes) {
        throw McpException(
          'result_too_large',
          'MCP tool result exceeds maximum allowed size of $maxBytes bytes.',
        );
      }
      for (final entry in value.entries) {
        final key = entry.key.toString();
        estimatedBytes += utf8.encode(key).length + 4;
        stack.add((value: entry.value, depth: depth + 1));
      }
    } else {
      final text = value.toString();
      estimatedBytes += utf8.encode(text).length;
    }

    if (estimatedBytes > maxBytes * 2) {
      // Conservative fast reject before jsonEncode; exact check runs next.
      throw McpException(
        'result_too_large',
        'MCP tool result exceeds maximum allowed size of $maxBytes bytes.',
      );
    }
  }
}

/// Returns `true` when [uri] targets a local loopback or private LAN host
/// rather than a remote internet service.
bool isLocalMcpEndpoint(Uri uri) {
  final host = uri.host;
  return EndpointSecurityPolicy.isLoopbackHost(host) ||
      EndpointSecurityPolicy.isPrivateLanHost(host);
}

/// Fail-closed default consent repository used when callers omit an explicit
/// [AiDataSharingConsentRepository], ensuring remote MCP endpoints require
/// explicit remote-AI consent while local loopback/LAN endpoints still work.
final class _FailClosedAiDataSharingConsentRepository
    implements AiDataSharingConsentRepository {
  const _FailClosedAiDataSharingConsentRepository();

  @override
  AiDataSharingConsent get current => const AiDataSharingConsent(
        choice: AiDataSharingChoice.undecided,
        disclosureVersion: AiDataSharingConsent.currentDisclosureVersion,
      );

  @override
  Future<void> setChoice(AiDataSharingChoice choice) async {}
}

abstract interface class McpProtocolSession {
  String? get serverImplementation;
  String? get serverVersion;
  String? get protocolVersion;

  Future<List<McpToolDescriptor>> listTools({
    required ToolCancellationToken cancellationToken,
    required Duration timeout,
  });

  Future<Map<String, dynamic>> callTool({
    required String name,
    required Map<String, dynamic> arguments,
    required ToolCancellationToken cancellationToken,
    required Duration timeout,
  });

  Future<void> close();
}

abstract interface class McpProtocolClientFactory {
  Future<McpProtocolSession> connect({
    required McpServerConfig config,
    required String? bearerToken,
    required ToolCancellationToken cancellationToken,
    required McpToolsChangedCallback onToolsChanged,
    required McpProtocolErrorCallback onError,
  });
}

final class McpDartProtocolClientFactory implements McpProtocolClientFactory {
  const McpDartProtocolClientFactory({
    ExternalCallAuditRepository auditRepository =
        const NoopExternalCallAuditRepository(),
    AiDataSharingConsentRepository consentRepository =
        const _FailClosedAiDataSharingConsentRepository(),
    Set<String>? allowedLanHttpHosts,
    DateTime Function()? clock,
    int maxToolResultBytes = maxMcpToolResultBytes,
    int maxToolResultDepth = maxMcpToolResultDepth,
  })  : _auditRepository = auditRepository,
        _consentRepository = consentRepository,
        _allowedLanHttpHosts = allowedLanHttpHosts,
        _clock = clock,
        _maxToolResultBytes = maxToolResultBytes,
        _maxToolResultDepth = maxToolResultDepth;

  final ExternalCallAuditRepository _auditRepository;
  final AiDataSharingConsentRepository _consentRepository;
  final Set<String>? _allowedLanHttpHosts;
  final DateTime Function()? _clock;
  final int _maxToolResultBytes;
  final int _maxToolResultDepth;

  DateTime _now() => (_clock ?? DateTime.now)().toUtc();

  void _validateEndpointAndConsent(Uri endpoint) {
    final validation = EndpointSecurityPolicy.validateApiEndpoint(
      endpoint,
      allowedLanHttpHosts: _allowedLanHttpHosts,
    );
    if (!validation.allowed) {
      unawaited(
        _auditRepository
            .record(
              ExternalCallAuditRecord.forRequest(
                requestUri: endpoint,
                capabilityId: 'mcp',
                dataTypes: const {ExternalDataType.metadata},
                outcome: ExternalCallOutcome.cancelled,
                costAttribution: isLocalMcpEndpoint(endpoint)
                    ? ExternalCostAttribution.noExternalCharge
                    : ExternalCostAttribution.userServiceAccount,
                timestamp: _now(),
              ),
            )
            .catchError((_) {}),
      );
      throw CleartextHttpBlockedException(
        uri: endpoint,
        decision: validation.decision,
        message: validation.errorMessage ??
            'MCP endpoint "${endpoint.host}" is blocked by endpoint security policy.',
      );
    }

    if (!isLocalMcpEndpoint(endpoint) &&
        !_consentRepository.current.allowsRemoteAi) {
      unawaited(
        _auditRepository
            .record(
              ExternalCallAuditRecord.forRequest(
                requestUri: endpoint,
                capabilityId: 'mcp',
                dataTypes: const {ExternalDataType.metadata},
                outcome: ExternalCallOutcome.cancelled,
                costAttribution: ExternalCostAttribution.userServiceAccount,
                timestamp: _now(),
              ),
            )
            .catchError((_) {}),
      );
      throw const AiDataSharingConsentRequiredException();
    }
  }

  @override
  Future<McpProtocolSession> connect({
    required McpServerConfig config,
    required String? bearerToken,
    required ToolCancellationToken cancellationToken,
    required McpToolsChangedCallback onToolsChanged,
    required McpProtocolErrorCallback onError,
  }) async {
    cancellationToken.throwIfCancelled();
    // S12: Validate HTTPS/LAN policy and remote AI consent BEFORE opening any
    // socket or constructing transport resources.
    _validateEndpointAndConsent(config.endpoint);

    final client = sdk.McpClient(
      const sdk.Implementation(
        name: 'Sanctum',
        version: '0.1.9',
      ),
      options: sdk.McpClientOptions(
        protocol: config.transport == McpTransportType.legacySse
            ? sdk.McpProtocol.legacy
            : sdk.McpProtocol.stable,
      ),
    );
    client.onerror = onError;
    client.setNotificationHandler<sdk.JsonRpcToolListChangedNotification>(
      sdk.Method.notificationsToolsListChanged,
      (_) async => onToolsChanged(),
      (params, meta) => sdk.JsonRpcToolListChangedNotification.fromJson({
        'jsonrpc': sdk.jsonRpcVersion,
        'method': sdk.Method.notificationsToolsListChanged,
        if (params != null) 'params': params,
        if (meta != null) '_meta': meta,
      }),
    );

    final headers = <String, dynamic>{
      if (bearerToken?.trim().isNotEmpty == true)
        'Authorization': 'Bearer ${bearerToken!.trim()}',
    };

    // S12: Intercept mcp_dart's internal `http.Client()` construction via
    // `http.runWithClient` so BOTH StreamableHttpClientTransport and
    // SseClientTransport send every request through our no-redirect,
    // endpoint-validated, consent-checked, externally-audited HTTP client.
    final sdk.Transport transport = http.runWithClient(
      () {
        if (config.transport == McpTransportType.legacySse) {
          // ignore: deprecated_member_use
          return sdk.SseClientTransport(
            config.endpoint,
            // ignore: deprecated_member_use
            opts: sdk.SseClientTransportOptions(
              headers: headers.map((key, value) => MapEntry(key, '$value')),
            ),
          );
        }
        return sdk.StreamableHttpClientTransport(
          config.endpoint,
          opts: sdk.StreamableHttpClientTransportOptions(
            requestInit: headers.isEmpty ? null : {'headers': headers},
            reconnectionOptions: const sdk.StreamableHttpReconnectionOptions(
              initialReconnectionDelay: 500,
              maxReconnectionDelay: 10000,
              reconnectionDelayGrowFactor: 1.8,
              maxRetries: 4,
            ),
          ),
        );
      },
      () => _NoRedirectAuditedMcpHttpClient(
        inner: http.Client(),
        auditRepository: _auditRepository,
        consentRepository: _consentRepository,
        allowedLanHttpHosts: _allowedLanHttpHosts,
        clock: _clock ?? DateTime.now,
      ),
    );

    var cancelled = false;
    cancellationToken.whenCancelled((reason) {
      cancelled = true;
      unawaited(client.close());
    });
    try {
      await client.connect(transport).timeout(config.connectTimeout);
      if (cancelled) {
        throw McpException(
          'cancelled',
          cancellationToken.reason?.toString() ?? 'Connection cancelled.',
        );
      }
      return _McpDartProtocolSession(
        config.id,
        client,
        maxToolResultBytes: _maxToolResultBytes,
        maxToolResultDepth: _maxToolResultDepth,
      );
    } on TimeoutException {
      await client.close();
      if (cancelled || cancellationToken.isCancelled) {
        throw McpException(
          'cancelled',
          cancellationToken.reason?.toString() ?? 'Connection cancelled.',
        );
      }
      throw McpException(
        'connection_timeout',
        'Connection timed out after ${config.connectTimeout.inSeconds} seconds.',
      );
    } catch (_) {
      await client.close();
      if (cancelled || cancellationToken.isCancelled) {
        throw McpException(
          'cancelled',
          cancellationToken.reason?.toString() ?? 'Connection cancelled.',
        );
      }
      rethrow;
    }
  }
}

/// Custom [http.BaseClient] injected into `mcp_dart` transports to enforce:
/// 1. [EndpointSecurityPolicy.validateApiEndpoint] on every request URL (S5/S12)
/// 2. Remote AI data-sharing consent for non-local endpoints (S12)
/// 3. Zero automatic redirects (`followRedirects = false`) + rejection of 3xx
///    responses so bearer tokens are never forwarded across hosts (S12/R21)
/// 4. [ExternalCallAuditRepository] recording under capability `'mcp'` (S12)
final class _NoRedirectAuditedMcpHttpClient extends http.BaseClient {
  _NoRedirectAuditedMcpHttpClient({
    required http.Client inner,
    required ExternalCallAuditRepository auditRepository,
    required AiDataSharingConsentRepository consentRepository,
    required DateTime Function() clock,
    Set<String>? allowedLanHttpHosts,
  })  : _inner = inner,
        _auditRepository = auditRepository,
        _consentRepository = consentRepository,
        _clock = clock,
        _allowedLanHttpHosts = allowedLanHttpHosts;

  final http.Client _inner;
  final ExternalCallAuditRepository _auditRepository;
  final AiDataSharingConsentRepository _consentRepository;
  final DateTime Function() _clock;
  final Set<String>? _allowedLanHttpHosts;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final uri = request.url;
    final startedAt = _clock().toUtc();
    final isLocal = isLocalMcpEndpoint(uri);
    final dataTypes = _classifyRequestData(request);

    final validation = EndpointSecurityPolicy.validateApiEndpoint(
      uri,
      allowedLanHttpHosts: _allowedLanHttpHosts,
    );
    if (!validation.allowed) {
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        isLocal: isLocal,
        dataTypes: dataTypes,
        outcome: ExternalCallOutcome.cancelled,
      );
      throw CleartextHttpBlockedException(
        uri: uri,
        decision: validation.decision,
        message: validation.errorMessage ??
            'MCP endpoint "${uri.host}" is blocked by endpoint security policy.',
      );
    }

    if (!isLocal && !_consentRepository.current.allowsRemoteAi) {
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        isLocal: isLocal,
        dataTypes: dataTypes,
        outcome: ExternalCallOutcome.cancelled,
      );
      throw const AiDataSharingConsentRequiredException();
    }

    // Refuse automatic redirects so credentials and MCP traffic cannot be
    // redirected to an untrusted or cleartext host.
    request.followRedirects = false;
    request.maxRedirects = 0;

    try {
      final response = await _inner.send(request);
      if (response.statusCode >= 300 && response.statusCode < 400) {
        unawaited(response.stream.drain<void>().catchError((_) {}));
        _recordAudit(
          uri: uri,
          startedAt: startedAt,
          isLocal: isLocal,
          dataTypes: dataTypes,
          outcome: ExternalCallOutcome.failed,
          statusCode: response.statusCode,
        );
        throw McpException(
          'redirect_blocked',
          'HTTP redirects are blocked for MCP connections (HTTP ${response.statusCode}).',
        );
      }

      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        isLocal: isLocal,
        dataTypes: dataTypes,
        outcome: response.statusCode >= 200 && response.statusCode < 300
            ? ExternalCallOutcome.succeeded
            : ExternalCallOutcome.failed,
        statusCode: response.statusCode,
      );
      // UC3-5: Enforce a streaming pre-decode byte cap on non-SSE MCP HTTP
      // responses so a malicious server cannot OOM the app before JSON parsing.
      final contentType =
          (response.headers['content-type'] ?? '').toLowerCase();
      final isSse = contentType.contains('text/event-stream');
      if (!isSse) {
        const maxMcpHttpResponseBytes = 4 * 1024 * 1024; // 4 MiB
        if (response.contentLength != null &&
            response.contentLength! > maxMcpHttpResponseBytes) {
          unawaited(response.stream.drain<void>().catchError((_) {}));
          throw const McpException(
            'response_too_large',
            'MCP HTTP response exceeded the 4 MiB safety limit.',
          );
        }
        var receivedBytes = 0;
        final boundedStream = response.stream.map((chunk) {
          receivedBytes += chunk.length;
          if (receivedBytes > maxMcpHttpResponseBytes) {
            throw const McpException(
              'response_too_large',
              'MCP HTTP response exceeded the 4 MiB safety limit.',
            );
          }
          return chunk;
        });
        return http.StreamedResponse(
          boundedStream,
          response.statusCode,
          contentLength: response.contentLength,
          request: response.request,
          headers: response.headers,
          isRedirect: response.isRedirect,
          persistentConnection: response.persistentConnection,
          reasonPhrase: response.reasonPhrase,
        );
      }
      return response;
    } on McpException {
      rethrow;
    } catch (error) {
      final isCancelled = error is http.RequestAbortedException;
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        isLocal: isLocal,
        dataTypes: dataTypes,
        outcome: isCancelled
            ? ExternalCallOutcome.cancelled
            : ExternalCallOutcome.failed,
      );
      rethrow;
    }
  }

  Set<ExternalDataType> _classifyRequestData(http.BaseRequest request) {
    if (request.method.toUpperCase() == 'POST' && request is http.Request) {
      final body = request.body;
      if (body.contains('"tools/call"')) {
        return const {
          ExternalDataType.metadata,
          ExternalDataType.toolArguments,
        };
      }
    }
    return const {ExternalDataType.metadata};
  }

  void _recordAudit({
    required Uri uri,
    required DateTime startedAt,
    required bool isLocal,
    required Set<ExternalDataType> dataTypes,
    required ExternalCallOutcome outcome,
    int? statusCode,
  }) {
    final now = _clock().toUtc();
    final duration =
        now.difference(startedAt).inMilliseconds.clamp(0, 1 << 31);
    final record = ExternalCallAuditRecord.forRequest(
      requestUri: uri,
      capabilityId: 'mcp',
      dataTypes: dataTypes,
      outcome: outcome,
      costAttribution: isLocal
          ? ExternalCostAttribution.noExternalCharge
          : ExternalCostAttribution.userServiceAccount,
      statusCode: statusCode,
      durationMilliseconds: duration,
      timestamp: now,
    );
    unawaited(_auditRepository.record(record).catchError((_) {}));
  }

  @override
  void close() {
    _inner.close();
    super.close();
  }
}

final class _McpDartProtocolSession implements McpProtocolSession {
  _McpDartProtocolSession(
    this.serverId,
    this._client, {
    required this.maxToolResultBytes,
    required this.maxToolResultDepth,
  });

  final String serverId;
  final sdk.McpClient _client;
  final int maxToolResultBytes;
  final int maxToolResultDepth;
  bool _closed = false;

  @override
  String? get serverImplementation => _client.getServerVersion()?.name;

  @override
  String? get serverVersion => _client.getServerVersion()?.version;

  @override
  String? get protocolVersion => _client.getProtocolVersion();

  @override
  Future<List<McpToolDescriptor>> listTools({
    required ToolCancellationToken cancellationToken,
    required Duration timeout,
  }) async {
    _requireOpen();
    final abort = _abortFor(cancellationToken);
    final tools = <McpToolDescriptor>[];
    final cursors = <String>{};
    String? cursor;
    for (var page = 0; page < 100; page++) {
      final result = await _client.listTools(
        params: cursor == null ? null : sdk.ListToolsRequest(cursor: cursor),
        options: sdk.RequestOptions(
          signal: abort.signal,
          timeout: timeout,
          maxTotalTimeout: timeout,
        ),
      );
      tools.addAll(result.tools.map(_mapTool));
      final next = result.nextCursor;
      if (next == null) return List.unmodifiable(tools);
      if (!cursors.add(next)) {
        throw const McpException(
          'repeated_cursor',
          'The server repeated a tools/list cursor.',
        );
      }
      cursor = next;
    }
    throw const McpException(
      'pagination_limit',
      'Tool discovery exceeded 100 pages.',
    );
  }

  @override
  Future<Map<String, dynamic>> callTool({
    required String name,
    required Map<String, dynamic> arguments,
    required ToolCancellationToken cancellationToken,
    required Duration timeout,
  }) async {
    _requireOpen();
    final abort = _abortFor(cancellationToken);
    final result = await _client.callTool(
      sdk.CallToolRequest(name: name, arguments: arguments),
      options: sdk.RequestOptions(
        signal: abort.signal,
        timeout: timeout,
        maxTotalTimeout: timeout,
      ),
    );
    final json = Map<String, dynamic>.from(result.toJson());
    return validateMcpToolResultPayload(
      json,
      maxBytes: maxToolResultBytes,
      maxDepth: maxToolResultDepth,
    );
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _client.close();
  }

  void _requireOpen() {
    if (_closed || !_client.isConnected) {
      throw const McpException(
        'not_connected',
        'The MCP server is not connected.',
      );
    }
  }

  sdk.BasicAbortController _abortFor(ToolCancellationToken token) {
    token.throwIfCancelled();
    final controller = sdk.BasicAbortController();
    token.whenCancelled(controller.abort);
    return controller;
  }

  McpToolDescriptor _mapTool(sdk.Tool tool) {
    final annotations = tool.annotations;
    final readOnly = annotations?.readOnlyHint == true;
    final openWorld = annotations?.openWorldHint ?? true;
    final accessLevel = readOnly
        ? ToolAccessLevel.readOnly
        : openWorld
            ? ToolAccessLevel.externalSideEffect
            : ToolAccessLevel.write;
    return McpToolDescriptor(
      serverId: serverId,
      name: tool.name,
      title: tool.title ?? annotations?.title ?? tool.name,
      description: tool.description?.trim().isNotEmpty == true
          ? tool.description!.trim()
          : 'No description provided by the server.',
      inputSchema: tool.inputSchema.toJson(),
      accessLevel: accessLevel,
      destructiveHint: annotations?.destructiveHint ?? true,
      openWorldHint: openWorld,
    );
  }
}
