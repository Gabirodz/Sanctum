import 'dart:async';

import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/domain/models/built_in_tool.dart';
import 'package:native_tavern/domain/models/mcp.dart';
import 'package:native_tavern/domain/models/tool_calling.dart';
import 'package:native_tavern/domain/repositories/mcp_repository.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/domain/services/capability_registry.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/mcp/mcp_protocol_client.dart';
import 'package:native_tavern/domain/services/tool_calling/tool_execution_audit_service.dart';

typedef McpApprovalHandler = Future<McpApprovalDecision> Function(
  ToolExecutionPreview preview,
);

final class _FailClosedMcpConsentRepository
    implements AiDataSharingConsentRepository {
  const _FailClosedMcpConsentRepository();

  @override
  AiDataSharingConsent get current => const AiDataSharingConsent(
        choice: AiDataSharingChoice.undecided,
        disclosureVersion: AiDataSharingConsent.currentDisclosureVersion,
      );

  @override
  Future<void> setChoice(AiDataSharingChoice choice) async {}
}

final class McpClientManager {
  McpClientManager({
    required McpSettingsRepository settingsRepository,
    required McpCredentialRepository credentialRepository,
    required McpActivityRepository activityRepository,
    required ToolExecutionAuditRepository toolAuditRepository,
    ExternalCallAuditRepository externalCallAuditRepository =
        const NoopExternalCallAuditRepository(),
    AiDataSharingConsentRepository consentRepository =
        const _FailClosedMcpConsentRepository(),
    Set<String>? allowedLanHttpHosts,
    McpProtocolClientFactory? protocolClientFactory,
    DateTime Function()? clock,
    int maxToolResultBytes = maxMcpToolResultBytes,
    int maxToolResultDepth = maxMcpToolResultDepth,
  })  : _settingsRepository = settingsRepository,
        _credentialRepository = credentialRepository,
        _activityRepository = activityRepository,
        _toolAuditRepository = toolAuditRepository,
        _externalCallAuditRepository = externalCallAuditRepository,
        _consentRepository = consentRepository,
        _allowedLanHttpHosts = allowedLanHttpHosts,
        _protocolClientFactory = protocolClientFactory ??
            McpDartProtocolClientFactory(
              auditRepository: externalCallAuditRepository,
              consentRepository: consentRepository,
              allowedLanHttpHosts: allowedLanHttpHosts,
              clock: clock,
              maxToolResultBytes: maxToolResultBytes,
              maxToolResultDepth: maxToolResultDepth,
            ),
        _clock = clock ?? DateTime.now,
        _maxToolResultBytes = maxToolResultBytes,
        _maxToolResultDepth = maxToolResultDepth;

  final McpSettingsRepository _settingsRepository;
  final McpCredentialRepository _credentialRepository;
  final McpActivityRepository _activityRepository;
  final ToolExecutionAuditRepository _toolAuditRepository;
  final ExternalCallAuditRepository _externalCallAuditRepository;
  final AiDataSharingConsentRepository _consentRepository;
  final Set<String>? _allowedLanHttpHosts;
  final McpProtocolClientFactory _protocolClientFactory;
  final DateTime Function() _clock;
  final int _maxToolResultBytes;
  final int _maxToolResultDepth;
  final StreamController<void> _changes = StreamController.broadcast();
  final Map<String, McpProtocolSession> _sessions = {};
  final Map<String, ToolCancellationController> _operations = {};
  final Map<String, McpServerSnapshot> _snapshots = {};
  Future<void>? _initializing;
  McpStoredSettings _settings = McpStoredSettings();
  bool _initialized = false;
  bool _closed = false;

  Stream<void> get changes => _changes.stream;
  bool get enabled => _settings.enabled;
  List<McpServerConfig> get servers => List.unmodifiable(_settings.servers);
  List<McpServerSnapshot> get snapshots => _settings.servers
      .map((server) => _snapshotFor(server))
      .toList(growable: false);

  List<McpToolDescriptor> get discoveredTools => snapshots
      .where((snapshot) => snapshot.isConnected)
      .expand((snapshot) => snapshot.tools)
      .toList(growable: false);

  Future<void> initialize() {
    if (_initialized) return Future.value();
    final current = _initializing;
    if (current != null) return current;
    final operation = _initialize();
    _initializing = operation;
    return operation.whenComplete(() => _initializing = null);
  }

  Future<void> _initialize() async {
    _requireOpen();
    _settings = await _settingsRepository.load();
    _snapshots
      ..clear()
      ..addEntries(_settings.servers.map((server) => MapEntry(
            server.id,
            McpServerSnapshot(
              config: server,
              status: !_settings.enabled || !server.enabled
                  ? McpConnectionStatus.disabled
                  : McpConnectionStatus.disconnected,
            ),
          )));
    _initialized = true;
    _notify();
  }

  McpServerSnapshot snapshot(String serverId) {
    final config = _server(serverId);
    return _snapshotFor(config);
  }

  /// Canonical `(serverId, toolName)` permission scope key (`'$serverId::$toolName'`).
  static String permissionScopeKey(String serverId, String toolName) =>
      '$serverId::$toolName';

  /// Tokens that mark an MCP tool name or parameter schema field as high-risk
  /// (accepting free-form URLs, filesystem paths, or shell commands).
  static const Set<String> _highRiskTokens = <String>{
    'url',
    'uri',
    'href',
    'endpoint',
    'path',
    'file',
    'filepath',
    'dir',
    'directory',
    'command',
    'cmd',
    'shell',
    'exec',
    'execute',
    'script',
  };

  static const Set<String> _highRiskSchemaFormats = <String>{
    'uri',
    'uri-reference',
    'uri-template',
    'iri',
    'iri-reference',
  };

  /// Returns `true` only when [tool] satisfies the strict S22 persistent
  /// always-allow policy: explicitly annotated read-only, non-destructive,
  /// closed-world (`openWorldHint == false`), and free of high-risk URL,
  /// filesystem path, or command/shell identifiers or schema formats.
  ///
  /// Unannotated tools default to `externalSideEffect`, `destructiveHint: true`,
  /// `openWorldHint: true` and are therefore denied persistent always-allow by
  /// default.
  bool canAlwaysAllowTool(McpToolDescriptor tool) =>
      isAlwaysAllowPermitted(tool);

  /// Looks up a discovered tool on [serverId] and checks whether it is eligible
  /// for persistent always-allow. Undiscovered tools default-deny (`false`).
  bool canAlwaysAllowToolById(String serverId, String toolName) {
    final tool = _discoveredTool(serverId, toolName);
    if (tool == null) return false;
    return canAlwaysAllowTool(tool);
  }

  /// Exposes identifier risk check for UI approval prompts (S22).
  static bool isHighRiskIdentifier(String identifier) =>
      _hasHighRiskIdentifier(identifier);

  /// Returns `true` if any argument key (top-level or nested) looks high-risk
  /// (URL, path, shell command) (UC3-5).
  static bool hasHighRiskArgumentName(Map<String, dynamic> arguments) {
    bool scan(Object? value, int depth) {
      if (value == null || depth > 16) return false;
      if (value is Map) {
        for (final entry in value.entries) {
          if (_hasHighRiskIdentifier(entry.key.toString())) return true;
          if (scan(entry.value, depth + 1)) return true;
        }
      } else if (value is List) {
        for (final item in value) {
          if (scan(item, depth + 1)) return true;
        }
      }
      return false;
    }

    return scan(arguments, 0);
  }

  /// Returns `true` if [arguments] contains keys not declared in [tool]'s
  /// `inputSchema.properties` (preventing open-schema `alwaysAllow` bypasses, UC3-5).
  static bool hasUndeclaredArguments(
    McpToolDescriptor tool,
    Map<String, dynamic> arguments,
  ) {
    if (arguments.isEmpty) return false;
    final properties = tool.inputSchema['properties'];
    if (properties is! Map || properties.isEmpty) {
      // Schema has no declared properties at all: any runtime argument is undeclared.
      return true;
    }
    final allowedKeys = properties.keys.map((k) => k.toString()).toSet();
    for (final key in arguments.keys) {
      if (!allowedKeys.contains(key)) return true;
    }
    return false;
  }

  /// Static variant of [canAlwaysAllowTool].
  static bool isAlwaysAllowPermitted(McpToolDescriptor tool) {
    if (tool.accessLevel != ToolAccessLevel.readOnly ||
        tool.destructiveHint ||
        tool.openWorldHint) {
      return false;
    }
    if (_hasHighRiskIdentifier(tool.name)) {
      return false;
    }
    if (_schemaHasHighRiskField(tool.inputSchema, depth: 0)) {
      return false;
    }
    return true;
  }

  static bool _hasHighRiskIdentifier(String identifier) {
    final trimmed = identifier.trim();
    if (trimmed.isEmpty) return false;
    // Split camelCase, PascalCase, snake_case, kebab-case, dot, slash, etc.
    final withSpaces = trimmed
        .replaceAllMapped(
          RegExp(r'([a-z0-9])([A-Z])'),
          (match) => '${match.group(1)} ${match.group(2)}',
        )
        .replaceAllMapped(
          RegExp(r'([A-Z]+)([A-Z][a-z])'),
          (match) => '${match.group(1)} ${match.group(2)}',
        )
        .toLowerCase();
    final tokens = withSpaces
        .split(RegExp(r'[^a-z0-9]+'))
        .where((token) => token.isNotEmpty);
    for (final token in tokens) {
      if (_highRiskTokens.contains(token)) {
        return true;
      }
    }
    final collapsed = withSpaces.replaceAll(RegExp(r'[^a-z0-9]'), '');
    return collapsed == 'filepath';
  }

  static bool _schemaHasHighRiskField(Object? node, {required int depth}) {
    if (node == null || depth > 16) return false;
    if (node is Map) {
      final format = node['format'];
      if (format is String &&
          _highRiskSchemaFormats.contains(format.trim().toLowerCase())) {
        return true;
      }
      final properties = node['properties'];
      if (properties is Map) {
        for (final entry in properties.entries) {
          if (_hasHighRiskIdentifier(entry.key.toString())) {
            return true;
          }
          if (_schemaHasHighRiskField(entry.value, depth: depth + 1)) {
            return true;
          }
        }
      }
      final patternProperties = node['patternProperties'];
      if (patternProperties is Map) {
        for (final entry in patternProperties.entries) {
          if (_hasHighRiskIdentifier(entry.key.toString()) ||
              _schemaHasHighRiskField(entry.value, depth: depth + 1)) {
            return true;
          }
        }
      }
      for (final key in const <String>[
        'items',
        'additionalProperties',
        'not',
        'if',
        'then',
        'else',
      ]) {
        if (_schemaHasHighRiskField(node[key], depth: depth + 1)) {
          return true;
        }
      }
      for (final listKey in const <String>[
        'anyOf',
        'oneOf',
        'allOf',
        'prefixItems',
      ]) {
        final list = node[listKey];
        if (list is List) {
          for (final item in list) {
            if (_schemaHasHighRiskField(item, depth: depth + 1)) {
              return true;
            }
          }
        }
      }
      for (final defsKey in const <String>[r'$defs', 'definitions']) {
        final defs = node[defsKey];
        if (defs is Map) {
          for (final entry in defs.entries) {
            if (_schemaHasHighRiskField(entry.value, depth: depth + 1)) {
              return true;
            }
          }
        }
      }
    } else if (node is List) {
      for (final item in node) {
        if (_schemaHasHighRiskField(item, depth: depth + 1)) {
          return true;
        }
      }
    }
    return false;
  }

  McpToolDescriptor? _discoveredTool(String serverId, String toolName) {
    final snapshot = _snapshots[serverId];
    if (snapshot == null) return null;
    return snapshot.tools
        .where((candidate) => candidate.name == toolName)
        .firstOrNull;
  }

  McpToolPermission permissionFor(String serverId, String toolName) {
    if (serverId.trim().isEmpty || toolName.trim().isEmpty) {
      return McpToolPermission.askEveryTime;
    }
    final scopeKey = permissionScopeKey(serverId, toolName);
    for (final permission in _settings.permissions) {
      if (permission.key == scopeKey) {
        if (permission.permission == McpToolPermission.alwaysAllow) {
          final tool = _discoveredTool(serverId, toolName);
          if (tool == null || !canAlwaysAllowTool(tool)) {
            return McpToolPermission.askEveryTime;
          }
        }
        return permission.permission;
      }
    }
    return McpToolPermission.askEveryTime;
  }

  bool hasNameCollision(McpToolDescriptor tool) {
    return discoveredTools
            .where((candidate) => candidate.name == tool.name)
            .map((candidate) => candidate.serverId)
            .toSet()
            .length >
        1;
  }

  Future<void> setEnabled(bool value) async {
    await initialize();
    if (_settings.enabled == value) return;
    if (!value) await disconnectAll();
    _settings = McpStoredSettings(
      enabled: value,
      servers: _settings.servers,
      permissions: _settings.permissions,
    );
    for (final server in _settings.servers) {
      final current = _snapshotFor(server);
      _snapshots[server.id] = current.copyWith(
        status: !value || !server.enabled
            ? McpConnectionStatus.disabled
            : McpConnectionStatus.disconnected,
        clearError: true,
      );
    }
    await _save();
    _notify();
  }

  Future<void> upsertServer(
    McpServerConfig config, {
    String? bearerToken,
    bool clearCredential = false,
  }) async {
    await initialize();
    final existing =
        _settings.servers.where((server) => server.id == config.id).firstOrNull;
    final endpointOrTransportChanged = existing != null &&
        (existing.endpoint != config.endpoint ||
            existing.transport != config.transport);
    if (endpointOrTransportChanged) {
      await disconnect(config.id);
    }
    final servers = [..._settings.servers];
    final index = servers.indexWhere((server) => server.id == config.id);
    if (index < 0) {
      servers.add(config);
    } else {
      servers[index] = config;
    }
    servers.sort((left, right) => left.name.compareTo(right.name));
    // S22: Changing a server's endpoint or transport invalidates all stored
    // per-tool permissions/grants for that server so grants cannot carry over
    // to a different host or service.
    final permissions = endpointOrTransportChanged
        ? _settings.permissions
            .where((permission) => permission.serverId != config.id)
            .toList()
        : _settings.permissions;
    _settings = McpStoredSettings(
      enabled: _settings.enabled,
      servers: servers,
      permissions: permissions,
    );
    final trimmedToken = bearerToken?.trim();
    if (clearCredential) {
      await _credentialRepository.deleteToken(config.id);
    } else if (trimmedToken != null && trimmedToken.isNotEmpty) {
      await _credentialRepository.writeToken(config.id, bearerToken!);
    } else if (endpointOrTransportChanged) {
      // S22: Never carry an existing bearer token over to a different endpoint
      // or transport; delete it unless a fresh non-empty token was provided.
      await _credentialRepository.deleteToken(config.id);
    } else if (bearerToken != null) {
      await _credentialRepository.writeToken(config.id, bearerToken);
    }
    final current = _snapshots[config.id];
    _snapshots[config.id] =
        (current ?? McpServerSnapshot(config: config)).copyWith(
      config: config,
      status: !_settings.enabled || !config.enabled
          ? McpConnectionStatus.disabled
          : endpointOrTransportChanged
              ? McpConnectionStatus.disconnected
              : current?.status ?? McpConnectionStatus.disconnected,
      clearTools: endpointOrTransportChanged,
      clearConnectedAt: endpointOrTransportChanged,
      clearError: true,
    );
    await _save();
    await _record(
      config.id,
      McpActivityKind.configured,
      existing == null
          ? 'Server added.'
          : endpointOrTransportChanged
              ? 'Server endpoint/transport changed; cleared previous tool grants'
                  '${trimmedToken != null && trimmedToken.isNotEmpty ? '.' : ' and stored bearer token.'}'
              : 'Server configuration updated.',
    );
    if (!config.enabled) await disconnect(config.id);
    _notify();
  }

  Future<void> setServerEnabled(String serverId, bool value) async {
    await initialize();
    final config = _server(serverId).copyWith(enabled: value);
    await upsertServer(config);
  }

  Future<void> removeServer(String serverId) async {
    await initialize();
    _server(serverId);
    await disconnect(serverId);
    await _credentialRepository.deleteToken(serverId);
    _settings = McpStoredSettings(
      enabled: _settings.enabled,
      servers:
          _settings.servers.where((server) => server.id != serverId).toList(),
      permissions: _settings.permissions
          .where((permission) => permission.serverId != serverId)
          .toList(),
    );
    _snapshots.remove(serverId);
    await _save();
    await _record(serverId, McpActivityKind.configured, 'Server removed.');
    _notify();
  }

  Future<void> connect(String serverId, {bool reconnecting = false}) async {
    await initialize();
    final config = _server(serverId);
    if (!_settings.enabled) {
      throw const McpException(
        'feature_disabled',
        'Enable MCP before connecting a server.',
      );
    }
    if (!config.enabled) {
      throw const McpException(
        'server_disabled',
        'Enable this server before connecting.',
      );
    }
    await _sessions.remove(serverId)?.close();
    _operations.remove(serverId)?.cancel('Superseded by a new connection.');
    final operation = ToolCancellationController();
    _operations[serverId] = operation;
    _snapshots[serverId] = _snapshotFor(config).copyWith(
      status: reconnecting
          ? McpConnectionStatus.reconnecting
          : McpConnectionStatus.connecting,
      clearError: true,
      clearTools: true,
      clearConnectedAt: true,
    );
    _notify();
    final connectStarted = Stopwatch()..start();
    try {
      // S12: Enforce endpoint HTTPS/LAN policy and remote AI consent before
      // establishing any MCP connection (covers both real and injected factories).
      _enforceEndpointAndConsent(config.endpoint);

      final token = await _credentialRepository.readToken(serverId);
      final session = await _protocolClientFactory.connect(
        config: config,
        bearerToken: token,
        cancellationToken: operation.token,
        onToolsChanged: () => _refreshAfterNotification(serverId),
        onError: (error) => _handleProtocolError(serverId, error),
      );
      operation.token.throwIfCancelled();
      _sessions[serverId] = session;
      final tools = await session.listTools(
        cancellationToken: operation.token,
        timeout: config.requestTimeout,
      );
      operation.token.throwIfCancelled();
      if (_protocolClientFactory is! McpDartProtocolClientFactory) {
        _recordExternalCall(
          endpoint: config.endpoint,
          dataTypes: const {ExternalDataType.metadata},
          outcome: ExternalCallOutcome.succeeded,
          durationMilliseconds: connectStarted.elapsedMilliseconds,
        );
      }
      _snapshots[serverId] = _snapshotFor(config).copyWith(
        status: McpConnectionStatus.connected,
        tools: tools,
        serverImplementation: session.serverImplementation,
        serverVersion: session.serverVersion,
        protocolVersion: session.protocolVersion,
        connectedAt: _clock().toUtc(),
        clearError: true,
      );
      await _record(
        serverId,
        McpActivityKind.connected,
        'Connected and discovered ${tools.length} tool(s).',
      );
    } catch (error) {
      await _sessions.remove(serverId)?.close();
      final mapped = _mapError(error);
      if (_protocolClientFactory is! McpDartProtocolClientFactory &&
          error is! CleartextHttpBlockedException &&
          error is! AiDataSharingConsentRequiredException) {
        _recordExternalCall(
          endpoint: config.endpoint,
          dataTypes: const {ExternalDataType.metadata},
          outcome: mapped.code == 'cancelled'
              ? ExternalCallOutcome.cancelled
              : ExternalCallOutcome.failed,
          durationMilliseconds: connectStarted.elapsedMilliseconds,
        );
      }
      _snapshots[serverId] = _snapshotFor(config).copyWith(
        status: mapped.code == 'cancelled'
            ? McpConnectionStatus.disconnected
            : McpConnectionStatus.error,
        clearTools: true,
        errorCode: mapped.code,
        errorMessage: mapped.message,
        clearConnectedAt: true,
      );
      await _record(
        serverId,
        mapped.code == 'cancelled'
            ? McpActivityKind.cancelled
            : McpActivityKind.error,
        mapped.message,
        errorCode: mapped.code,
      );
      rethrow;
    } finally {
      if (identical(_operations[serverId], operation)) {
        _operations.remove(serverId);
      }
      _notify();
    }
  }

  Future<void> reconnect(String serverId) async {
    await disconnect(serverId);
    await connect(serverId, reconnecting: true);
  }

  Future<void> refreshTools(String serverId) async {
    await initialize();
    final config = _server(serverId);
    final session = _sessions[serverId];
    if (session == null) {
      throw const McpException(
        'not_connected',
        'Connect the server before refreshing tools.',
      );
    }
    _operations.remove(serverId)?.cancel('Superseded by tool refresh.');
    final operation = ToolCancellationController();
    _operations[serverId] = operation;
    try {
      final tools = await session.listTools(
        cancellationToken: operation.token,
        timeout: config.requestTimeout,
      );
      _snapshots[serverId] = _snapshotFor(config).copyWith(
        status: McpConnectionStatus.connected,
        tools: tools,
        clearError: true,
      );
      await _record(
        serverId,
        McpActivityKind.discovery,
        'Tool discovery refreshed: ${tools.length} tool(s).',
      );
    } catch (error) {
      final mapped = _mapError(error);
      _snapshots[serverId] = _snapshotFor(config).copyWith(
        status: mapped.code == 'cancelled'
            ? McpConnectionStatus.connected
            : McpConnectionStatus.error,
        errorCode: mapped.code,
        errorMessage: mapped.message,
      );
      await _record(
        serverId,
        mapped.code == 'cancelled'
            ? McpActivityKind.cancelled
            : McpActivityKind.error,
        mapped.message,
        errorCode: mapped.code,
      );
      rethrow;
    } finally {
      if (identical(_operations[serverId], operation)) {
        _operations.remove(serverId);
      }
      _notify();
    }
  }

  void cancelOperation(String serverId, [String reason = 'Cancelled by user']) {
    _operations[serverId]?.cancel(reason);
  }

  Future<void> disconnect(String serverId) async {
    if (!_initialized) return;
    final config =
        _settings.servers.where((server) => server.id == serverId).firstOrNull;
    if (config == null) return;
    _operations.remove(serverId)?.cancel('Server disconnected.');
    final session = _sessions.remove(serverId);
    if (session != null) {
      try {
        await session.close().timeout(const Duration(seconds: 5));
      } catch (_) {
        // Local state is still released even if the remote close fails.
      }
      await _record(
        serverId,
        McpActivityKind.disconnected,
        'Server disconnected.',
      );
    }
    _snapshots[serverId] = _snapshotFor(config).copyWith(
      status: !_settings.enabled || !config.enabled
          ? McpConnectionStatus.disabled
          : McpConnectionStatus.disconnected,
      clearTools: true,
      clearError: true,
      clearConnectedAt: true,
    );
    _notify();
  }

  Future<void> disconnectAll() async {
    for (final serverId in {..._sessions.keys, ..._operations.keys}) {
      await disconnect(serverId);
    }
  }

  Future<void> setToolPermission(
    String serverId,
    String toolName,
    McpToolPermission permission,
  ) async {
    await initialize();
    _server(serverId);
    if (permission == McpToolPermission.alwaysAllow) {
      final tool = _discoveredTool(serverId, toolName);
      final allowed = tool != null && canAlwaysAllowTool(tool);
      if (!allowed) {
        throw const McpException(
          'always_allow_not_permitted',
          'Persistent "Always Allow" is only permitted for explicitly '
              'read-only, non-destructive, closed-world tools without '
              'URL, filesystem path, or command parameters.',
        );
      }
    }
    final scopeKey = permissionScopeKey(serverId, toolName);
    final permissions = _settings.permissions
        .where((entry) => entry.key != scopeKey)
        .toList();
    if (permission != McpToolPermission.askEveryTime) {
      permissions.add(McpToolPermissionRecord(
        serverId: serverId,
        toolName: toolName,
        permission: permission,
      ));
    }
    _settings = McpStoredSettings(
      enabled: _settings.enabled,
      servers: _settings.servers,
      permissions: permissions,
    );
    await _save();
    await _record(
      serverId,
      McpActivityKind.permission,
      'Tool permission changed to ${permission.name}.',
      toolName: toolName,
    );
    _notify();
  }

  Future<ToolResultMessage> executeTool({
    required String serverId,
    required ToolCall call,
    required ToolInvocationContext invocationContext,
    McpApprovalHandler? requestApproval,
  }) async {
    await initialize();
    final started = Stopwatch()..start();
    final snapshot = this.snapshot(serverId);
    final tool = snapshot.tools
        .where((candidate) =>
            candidate.name == call.name || candidate.qualifiedName == call.name)
        .firstOrNull;
    if (!snapshot.isConnected || tool == null) {
      return _finishTool(
        call: call,
        tool: tool,
        serverId: serverId,
        started: started,
        source: ToolAuthorizationSource.none,
        outcome: ToolExecutionOutcome.denied,
        status: ToolResultStatus.failed,
        output: const {'error': 'MCP tool is unavailable.'},
        errorCode: 'tool_unavailable',
      );
    }
    if (call.status != ToolCallStatus.ready) {
      return _finishTool(
        call: call,
        tool: tool,
        serverId: serverId,
        started: started,
        source: ToolAuthorizationSource.none,
        outcome: ToolExecutionOutcome.denied,
        status: ToolResultStatus.failed,
        output: const {'error': 'Tool arguments are invalid.'},
        errorCode: 'invalid_arguments',
      );
    }

    final runtimeArgsRisky = hasHighRiskArgumentName(call.arguments) ||
        hasUndeclaredArguments(tool, call.arguments);
    final alwaysAllowAllowed = canAlwaysAllowTool(tool) && !runtimeArgsRisky;
    var permission = permissionFor(serverId, tool.name);
    if (permission == McpToolPermission.alwaysAllow && !alwaysAllowAllowed) {
      permission = McpToolPermission.askEveryTime;
    }
    var source = ToolAuthorizationSource.none;
    if (permission == McpToolPermission.denied) {
      return _finishTool(
        call: call,
        tool: tool,
        serverId: serverId,
        started: started,
        source: source,
        outcome: ToolExecutionOutcome.denied,
        status: ToolResultStatus.failed,
        output: const {'error': 'User denied this MCP tool.'},
        errorCode: 'permission_denied',
      );
    }
    if (permission == McpToolPermission.alwaysAllow && alwaysAllowAllowed) {
      source = ToolAuthorizationSource.userSettings;
    } else {
      final preview = ToolExecutionPreview(
        callId: call.id,
        toolName: tool.qualifiedName,
        accessLevel: tool.accessLevel,
        target: 'mcp:$serverId/${tool.name}',
        parameters: Map<String, dynamic>.unmodifiable(
          copyToolJsonObject(call.arguments),
        ),
        requiredCapabilities: const [CapabilityId.mcp],
        dataScopes: const [ToolDataScope.mcpToolArguments],
        requiresConfirmation: true,
        supportsDryRun: false,
        dryRun: false,
      );
      final decision = requestApproval == null
          ? McpApprovalDecision.deny
          : await requestApproval(preview);
      switch (decision) {
        case McpApprovalDecision.allowOnce:
          source = ToolAuthorizationSource.oneTimeApproval;
        case McpApprovalDecision.alwaysAllow:
          if (alwaysAllowAllowed) {
            permission = McpToolPermission.alwaysAllow;
            await setToolPermission(serverId, tool.name, permission);
            source = ToolAuthorizationSource.userSettings;
          } else {
            source = ToolAuthorizationSource.oneTimeApproval;
            await _record(
              serverId,
              McpActivityKind.permission,
              'Persistent always-allow is not permitted for high-risk tool; '
              'granted one-time approval only.',
              toolName: tool.name,
            );
          }
        case McpApprovalDecision.deny:
          return _finishTool(
            call: call,
            tool: tool,
            serverId: serverId,
            started: started,
            source: ToolAuthorizationSource.none,
            outcome: ToolExecutionOutcome.denied,
            status: ToolResultStatus.failed,
            output: const {'error': 'User denied this MCP tool call.'},
            errorCode: 'permission_denied',
          );
        case McpApprovalDecision.cancel:
          return _finishTool(
            call: call,
            tool: tool,
            serverId: serverId,
            started: started,
            source: ToolAuthorizationSource.none,
            outcome: ToolExecutionOutcome.cancelled,
            status: ToolResultStatus.cancelled,
            output: const {'error': 'Tool call cancelled by user.'},
            errorCode: 'cancelled',
          );
      }
    }

    try {
      invocationContext.cancellationToken.throwIfCancelled();
      final rawOutput = await _sessions[serverId]!.callTool(
        name: tool.name,
        arguments: call.arguments,
        cancellationToken: invocationContext.cancellationToken,
        timeout: snapshot.config.requestTimeout,
      );
      // S22: Enforce hard MCP tool result byte size & JSON depth limits
      // across both real protocol sessions and custom/test sessions.
      final output = validateMcpToolResultPayload(
        rawOutput,
        maxBytes: _maxToolResultBytes,
        maxDepth: _maxToolResultDepth,
      );
      final isError = output['isError'] == true;
      if (_protocolClientFactory is! McpDartProtocolClientFactory) {
        _recordExternalCall(
          endpoint: snapshot.config.endpoint,
          dataTypes: const {
            ExternalDataType.metadata,
            ExternalDataType.toolArguments,
          },
          outcome: isError
              ? ExternalCallOutcome.failed
              : ExternalCallOutcome.succeeded,
          durationMilliseconds: started.elapsedMilliseconds,
        );
      }
      return await _finishTool(
        call: call,
        tool: tool,
        serverId: serverId,
        started: started,
        source: source,
        outcome: isError
            ? ToolExecutionOutcome.failed
            : ToolExecutionOutcome.succeeded,
        status: isError ? ToolResultStatus.failed : ToolResultStatus.succeeded,
        output: output,
        errorCode: isError ? 'remote_tool_error' : null,
      );
    } catch (error) {
      final mapped = _mapError(error);
      final cancelled = mapped.code == 'cancelled' ||
          invocationContext.cancellationToken.isCancelled;
      if (_protocolClientFactory is! McpDartProtocolClientFactory) {
        _recordExternalCall(
          endpoint: snapshot.config.endpoint,
          dataTypes: const {
            ExternalDataType.metadata,
            ExternalDataType.toolArguments,
          },
          outcome: cancelled
              ? ExternalCallOutcome.cancelled
              : ExternalCallOutcome.failed,
          durationMilliseconds: started.elapsedMilliseconds,
        );
      }
      return _finishTool(
        call: call,
        tool: tool,
        serverId: serverId,
        started: started,
        source: source,
        outcome: cancelled
            ? ToolExecutionOutcome.cancelled
            : ToolExecutionOutcome.failed,
        status:
            cancelled ? ToolResultStatus.cancelled : ToolResultStatus.failed,
        output: {'error': mapped.message},
        errorCode: cancelled ? 'cancelled' : mapped.code,
      );
    }
  }

  Future<List<McpActivityRecord>> readRecentActivity({int limit = 100}) =>
      _activityRepository.readRecent(limit: limit);

  Future<void> close() async {
    if (_closed) return;
    await disconnectAll();
    _closed = true;
    await _changes.close();
  }

  Future<ToolResultMessage> _finishTool({
    required ToolCall call,
    required McpToolDescriptor? tool,
    required String serverId,
    required Stopwatch started,
    required ToolAuthorizationSource source,
    required ToolExecutionOutcome outcome,
    required ToolResultStatus status,
    required Object? output,
    String? errorCode,
  }) async {
    final descriptor = tool;
    await _toolAuditRepository.record(ToolExecutionAuditRecord(
      timestamp: _clock().toUtc(),
      callIdFingerprint: fingerprintToolCallId(call.id),
      toolName: descriptor?.qualifiedName ?? call.name,
      accessLevel:
          descriptor?.accessLevel ?? ToolAccessLevel.externalSideEffect,
      parameterSummary: summarizeToolArguments(call.arguments),
      target: descriptor == null
          ? 'mcp:$serverId/unavailable'
          : 'mcp:$serverId/${descriptor.name}',
      authorizationSource: source,
      result: outcome,
      errorCode: errorCode,
      durationMilliseconds: started.elapsedMilliseconds,
    ));
    return ToolResultMessage(
      callId: call.id,
      toolName: descriptor?.qualifiedName ?? _safeToolName(call.name),
      output: output,
      status: status,
    );
  }

  Future<void> _refreshAfterNotification(String serverId) async {
    if (_closed || !_sessions.containsKey(serverId)) return;
    try {
      await refreshTools(serverId);
    } catch (_) {
      // refreshTools exposes a sanitized error in state and activity logs.
    }
  }

  void _handleProtocolError(String serverId, Object error) {
    if (_closed || !_snapshots.containsKey(serverId)) return;
    final mapped = _mapError(error);
    final current = _snapshots[serverId]!;
    _snapshots[serverId] = current.copyWith(
      status: McpConnectionStatus.error,
      errorCode: mapped.code,
      errorMessage: mapped.message,
    );
    unawaited(_record(
      serverId,
      McpActivityKind.error,
      mapped.message,
      errorCode: mapped.code,
    ));
    _notify();
  }

  McpServerConfig _server(String serverId) {
    return _settings.servers
        .where((server) => server.id == serverId)
        .firstOrNullOrThrow(
          const McpException('server_not_found', 'MCP server not found.'),
        );
  }

  McpServerSnapshot _snapshotFor(McpServerConfig config) {
    return _snapshots[config.id] ??
        McpServerSnapshot(
          config: config,
          status: !_settings.enabled || !config.enabled
              ? McpConnectionStatus.disabled
              : McpConnectionStatus.disconnected,
        );
  }

  Future<void> _save() => _settingsRepository.save(_settings);

  Future<void> _record(
    String serverId,
    McpActivityKind kind,
    String message, {
    String? toolName,
    String? errorCode,
  }) {
    return _activityRepository.record(McpActivityRecord(
      timestamp: _clock().toUtc(),
      serverId: serverId,
      kind: kind,
      message: sanitizeMcpDiagnostic(message),
      toolName: toolName,
      errorCode: errorCode,
    ));
  }

  void _notify() {
    if (!_closed) _changes.add(null);
  }

  void _enforceEndpointAndConsent(Uri endpoint) {
    final validation = EndpointSecurityPolicy.validateApiEndpoint(
      endpoint,
      allowedLanHttpHosts: _allowedLanHttpHosts,
    );
    if (!validation.allowed) {
      _recordExternalCall(
        endpoint: endpoint,
        dataTypes: const {ExternalDataType.metadata},
        outcome: ExternalCallOutcome.cancelled,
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
      _recordExternalCall(
        endpoint: endpoint,
        dataTypes: const {ExternalDataType.metadata},
        outcome: ExternalCallOutcome.cancelled,
      );
      throw const AiDataSharingConsentRequiredException();
    }
  }

  void _recordExternalCall({
    required Uri endpoint,
    required Set<ExternalDataType> dataTypes,
    required ExternalCallOutcome outcome,
    int? statusCode,
    int durationMilliseconds = 0,
  }) {
    final record = ExternalCallAuditRecord.forRequest(
      requestUri: endpoint,
      capabilityId: 'mcp',
      dataTypes: dataTypes,
      outcome: outcome,
      costAttribution: isLocalMcpEndpoint(endpoint)
          ? ExternalCostAttribution.noExternalCharge
          : ExternalCostAttribution.userServiceAccount,
      statusCode: statusCode,
      durationMilliseconds: durationMilliseconds,
      timestamp: _clock().toUtc(),
    );
    unawaited(_externalCallAuditRepository.record(record).catchError((_) {}));
  }

  void _requireOpen() {
    if (_closed) {
      throw const McpException('manager_closed', 'MCP manager is closed.');
    }
  }
}

extension<T> on Iterable<T> {
  T? get firstOrNull {
    final iterator = this.iterator;
    return iterator.moveNext() ? iterator.current : null;
  }

  T firstOrNullOrThrow(Object error) {
    final value = firstOrNull;
    if (value == null) throw error;
    return value;
  }
}

McpException _mapError(Object error) {
  if (error is McpException) return error;
  if (error is CleartextHttpBlockedException) {
    return McpException('insecure_endpoint', error.message);
  }
  if (error is AiDataSharingConsentRequiredException) {
    return McpException('consent_required', error.toString());
  }
  if (error is ToolProtocolException && error.code == 'cancelled') {
    return const McpException('cancelled', 'Operation cancelled.');
  }
  if (error is ToolProtocolException && error.code == 'json_depth_exceeded') {
    return McpException('result_too_deep', error.message);
  }
  if (error is TimeoutException) {
    return const McpException('timeout', 'The MCP operation timed out.');
  }
  final text = error.toString().toLowerCase();
  if (text.contains('abort') || text.contains('cancel')) {
    return const McpException('cancelled', 'Operation cancelled.');
  }
  if (text.contains('unauthorized') || text.contains('401')) {
    return const McpException(
      'unauthorized',
      'Authentication failed. Check the server token.',
    );
  }
  if (text.contains('socket') || text.contains('connection refused')) {
    return const McpException(
      'connection_failed',
      'Could not reach the MCP server.',
    );
  }
  return McpException(
    'protocol_error',
    sanitizeMcpDiagnostic(error.toString()),
  );
}

String sanitizeMcpDiagnostic(String source) {
  var result = source
      .replaceAll(RegExp(r'Bearer\s+[^\s,;]+', caseSensitive: false),
          'Bearer [redacted]')
      .replaceAllMapped(
        RegExp(r'https?://[^\s?]+\?[^\s]+', caseSensitive: false),
        (match) => '${match.group(0)!.split('?').first}?[redacted]',
      )
      .replaceAll(
        RegExp(
          r'(token|secret|password|api[_-]?key|authorization)\s*[:=]\s*[^\s,;]+',
          caseSensitive: false,
        ),
        r'$1=[redacted]',
      );
  if (result.length > 500) result = '${result.substring(0, 500)}...';
  return result;
}

String _safeToolName(String source) {
  final normalized = source.replaceAll(RegExp('[^A-Za-z0-9_-]'), '_');
  final value = normalized.isEmpty ? 'mcp_tool' : normalized;
  return value.length <= 64 ? value : value.substring(0, 64);
}
