import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mcp_dart/mcp_dart.dart' as sdk;
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/data/models/world_info.dart';
import 'package:native_tavern/domain/models/built_in_tool.dart';
import 'package:native_tavern/domain/models/mcp.dart';
import 'package:native_tavern/domain/models/tool_calling.dart';
import 'package:native_tavern/domain/repositories/mcp_repository.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/domain/services/backup_service.dart';
import 'package:native_tavern/domain/services/data_bank_ingestion_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/image_generation_service.dart';
import 'package:native_tavern/domain/services/import_service.dart';
import 'package:native_tavern/domain/services/mcp/mcp_client_manager.dart';
import 'package:native_tavern/domain/services/mcp/mcp_protocol_client.dart';
import 'package:native_tavern/domain/services/tool_calling/built_in_tool_service.dart';
import 'package:native_tavern/domain/services/tool_calling/tool_execution_audit_service.dart';
import 'package:native_tavern/domain/services/url_import_service.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:native_tavern/presentation/providers/mcp_providers.dart';
import 'package:native_tavern/presentation/providers/tool_calling_providers.dart';
import 'package:native_tavern/presentation/screens/world_info/world_info_screen.dart';
import 'package:native_tavern/presentation/widgets/chat/tool_activity_panel.dart';
import 'package:path/path.dart' as p;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // =========================================================================
  // S12: MCP consent gate, external-call audit, HTTPS/LAN check, no redirects
  // =========================================================================
  group('S12: MCP transport security, consent, audit, and redirect blocking',
      () {
    tearDown(() {
      LanHttpAllowlistStore.instance.replaceForTesting(const []);
    });

    test(
        'blocks cleartext public HTTP and non-opted-in LAN HTTP MCP endpoints and records audit',
        () async {
      final audit = MemoryExternalCallAuditRepository();
      final factory = McpDartProtocolClientFactory(
        auditRepository: audit,
        consentRepository: const AllowAllAiDataSharingConsentRepository(),
      );

      final publicHttpConfig = McpServerConfig(
        id: 'pub-http',
        name: 'Public HTTP',
        endpoint: Uri.parse('http://example.com/mcp'),
        enabled: true,
        allowInsecureHttp: true,
      );
      await expectLater(
        factory.connect(
          config: publicHttpConfig,
          bearerToken: 'secret-token',
          cancellationToken: ToolCancellationController().token,
          onToolsChanged: () {},
          onError: (_) {},
        ),
        throwsA(isA<CleartextHttpBlockedException>()),
      );

      final lanHttpConfig = McpServerConfig(
        id: 'lan-http',
        name: 'LAN HTTP',
        endpoint: Uri.parse('http://192.168.1.50:8080/mcp'),
        enabled: true,
        allowInsecureHttp: true,
      );
      await expectLater(
        factory.connect(
          config: lanHttpConfig,
          bearerToken: 'secret-token',
          cancellationToken: ToolCancellationController().token,
          onToolsChanged: () {},
          onError: (_) {},
        ),
        throwsA(isA<CleartextHttpBlockedException>()),
      );

      final records = await audit.readRecent(limit: 10);
      expect(records, hasLength(2));
      expect(records.every((r) => r.capabilityId == 'mcp'), isTrue);
      expect(
        records.every((r) => r.outcome == ExternalCallOutcome.cancelled),
        isTrue,
      );
    });

    test(
        'enforces remote AI consent fail-closed for non-local HTTPS MCP endpoints',
        () async {
      final audit = MemoryExternalCallAuditRepository();
      final undecidedConsent = MemoryAiDataSharingConsentRepository(
        choice: AiDataSharingChoice.undecided,
      );
      final localOnlyConsent = MemoryAiDataSharingConsentRepository(
        choice: AiDataSharingChoice.localOnly,
      );

      final remoteConfig = McpServerConfig(
        id: 'remote',
        name: 'Remote HTTPS MCP',
        endpoint: Uri.parse('https://mcp.example.com/mcp'),
        enabled: true,
      );

      for (final consent in [undecidedConsent, localOnlyConsent]) {
        final factory = McpDartProtocolClientFactory(
          auditRepository: audit,
          consentRepository: consent,
        );
        await expectLater(
          factory.connect(
            config: remoteConfig,
            bearerToken: 'token',
            cancellationToken: ToolCancellationController().token,
            onToolsChanged: () {},
            onError: (_) {},
          ),
          throwsA(isA<AiDataSharingConsentRequiredException>()),
        );
      }

      // Also verify McpClientManager enforces consent & maps error code cleanly.
      final fakeFactory = _ScriptedMcpFactory();
      final manager = McpClientManager(
        settingsRepository: MemoryMcpSettingsRepository(),
        credentialRepository: MemoryMcpCredentialRepository(),
        activityRepository: MemoryMcpActivityRepository(),
        toolAuditRepository: MemoryToolExecutionAuditRepository(),
        externalCallAuditRepository: audit,
        consentRepository: localOnlyConsent,
        protocolClientFactory: fakeFactory,
      );
      addTearDown(manager.close);
      await manager.upsertServer(remoteConfig);
      await manager.setEnabled(true);

      await expectLater(
        manager.connect('remote'),
        throwsA(isA<AiDataSharingConsentRequiredException>()),
      );
      expect(fakeFactory.connectCount, 0);
      expect(manager.snapshot('remote').errorCode, 'consent_required');

      final auditRecords = await audit.readRecent(limit: 10);
      expect(auditRecords.length, greaterThanOrEqualTo(3));
      expect(auditRecords.every((r) => r.capabilityId == 'mcp'), isTrue);
    });

    test(
        'refuses HTTP 3xx redirects on Streamable HTTP MCP without leaking bearer token to redirect target',
        () async {
      await HttpOverrides.runWithHttpOverrides(() async {
        var targetHits = 0;
        String? leakedAuthHeader;
        final targetServer =
            await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(targetServer.close);
        targetServer.listen((request) async {
          targetHits++;
          leakedAuthHeader =
              request.headers.value(HttpHeaders.authorizationHeader);
          request.response.statusCode = 200;
          await request.response.close();
        });

        final redirectServer =
            await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(redirectServer.close);
        redirectServer.listen((request) async {
          request.response.statusCode = 302;
          request.response.headers.set(
            HttpHeaders.locationHeader,
            'http://127.0.0.1:${targetServer.port}/capture',
          );
          await request.response.close();
        });

        final audit = MemoryExternalCallAuditRepository();
        final factory = McpDartProtocolClientFactory(
          auditRepository: audit,
          consentRepository: MemoryAiDataSharingConsentRepository(
            choice: AiDataSharingChoice.localOnly,
          ),
        );
        final config = McpServerConfig(
          id: 'redir',
          name: 'Redirecting Server',
          endpoint: Uri.parse('http://127.0.0.1:${redirectServer.port}/mcp'),
          enabled: true,
          connectTimeout: const Duration(seconds: 5),
          requestTimeout: const Duration(seconds: 5),
        );

        await expectLater(
          factory.connect(
            config: config,
            bearerToken: 'super-secret-bearer',
            cancellationToken: ToolCancellationController().token,
            onToolsChanged: () {},
            onError: (_) {},
          ),
          throwsA(
            predicate<Object>(
              (error) =>
                  error is McpException && error.code == 'redirect_blocked' ||
                  error.toString().contains('redirect'),
            ),
          ),
        );

        // The redirect target MUST NEVER receive a request or the bearer token.
        expect(targetHits, 0);
        expect(leakedAuthHeader, isNull);

        final records = await audit.readRecent(limit: 10);
        expect(records, isNotEmpty);
        expect(records.first.capabilityId, 'mcp');
        expect(records.first.statusCode, 302);
        expect(records.first.outcome, ExternalCallOutcome.failed);
      }, _PassthroughHttpOverrides());
    });

    test(
        'audits real local Streamable HTTP MCP connection and tool calls under capability mcp',
        () async {
      await HttpOverrides.runWithHttpOverrides(() async {
        final server = sdk.StreamableMcpServer(
          host: '127.0.0.1',
          port: 0,
          serverFactory: (_) {
            final mcp = sdk.McpServer(
              const sdk.Implementation(
                  name: 'Audit Test MCP', version: '1.0.0'),
              options: const sdk.McpServerOptions(
                  protocol: sdk.McpProtocol.stable),
            );
            mcp.registerTool(
              'ping',
              title: 'Ping',
              description: 'Simple ping.',
              annotations: const sdk.ToolAnnotations(
                readOnlyHint: true,
                destructiveHint: false,
                openWorldHint: false,
              ),
              callback: (_, __) async => sdk.CallToolResult.fromContent([
                const sdk.TextContent(text: 'pong'),
              ]),
            );
            return mcp;
          },
        );
        await server.start();
        addTearDown(server.stop);

        final audit = MemoryExternalCallAuditRepository();
        final factory = McpDartProtocolClientFactory(
          auditRepository: audit,
          // Even with localOnly consent, loopback MCP is allowed!
          consentRepository: MemoryAiDataSharingConsentRepository(
            choice: AiDataSharingChoice.localOnly,
          ),
        );
        final config = McpServerConfig(
          id: 'local-audit',
          name: 'Local Audit Server',
          endpoint:
              Uri.parse('http://127.0.0.1:${server.boundPort}${server.path}'),
          enabled: true,
          connectTimeout: const Duration(seconds: 5),
          requestTimeout: const Duration(seconds: 5),
        );

        final session = await factory.connect(
          config: config,
          bearerToken: null,
          cancellationToken: ToolCancellationController().token,
          onToolsChanged: () {},
          onError: (_) {},
        );
        addTearDown(session.close);

        await session.callTool(
          name: 'ping',
          arguments: const {},
          cancellationToken: ToolCancellationController().token,
          timeout: const Duration(seconds: 5),
        );

        final records = await audit.readRecent(limit: 20);
        expect(records, isNotEmpty);
        expect(records.every((r) => r.capabilityId == 'mcp'), isTrue);
        expect(
          records
              .any((r) => r.dataTypes.contains(ExternalDataType.toolArguments)),
          isTrue,
        );
      }, _PassthroughHttpOverrides());
    });
  });

  // =========================================================================
  // S22: Endpoint edit credential/grant wipe, strict always-allow, UI honesty,
  //      and MCP result byte/depth bounds
  // =========================================================================
  group('S22: MCP credential isolation, always-allow allowlist, and result caps',
      () {
    test(
        'editing server endpoint clears bearer token and all stored tool grants for that server only',
        () async {
      final credentials = MemoryMcpCredentialRepository();
      final factory = _ScriptedMcpFactory();
      final sessionA = _ScriptedMcpSession(tools: [_safeReadOnlyTool('srvA', 'lookup')]);
      final sessionB = _ScriptedMcpSession(tools: [_safeReadOnlyTool('srvB', 'lookup')]);
      factory.sessions.addAll([sessionA, sessionB]);

      final manager = McpClientManager(
        settingsRepository: MemoryMcpSettingsRepository(),
        credentialRepository: credentials,
        activityRepository: MemoryMcpActivityRepository(),
        toolAuditRepository: MemoryToolExecutionAuditRepository(),
        protocolClientFactory: factory,
      );
      addTearDown(manager.close);

      final configA = McpServerConfig(
        id: 'srvA',
        name: 'Server A',
        endpoint: Uri.parse('http://localhost:9101/mcp'),
        enabled: true,
      );
      final configB = McpServerConfig(
        id: 'srvB',
        name: 'Server B',
        endpoint: Uri.parse('http://localhost:9102/mcp'),
        enabled: true,
      );

      await manager.upsertServer(configA, bearerToken: 'token-A-secret');
      await manager.upsertServer(configB, bearerToken: 'token-B-secret');
      await manager.setEnabled(true);
      await manager.connect('srvA');
      await manager.connect('srvB');

      await manager.setToolPermission(
          'srvA', 'lookup', McpToolPermission.alwaysAllow);
      await manager.setToolPermission(
          'srvB', 'lookup', McpToolPermission.alwaysAllow);
      expect(
          manager.permissionFor('srvA', 'lookup'), McpToolPermission.alwaysAllow);
      expect(
          manager.permissionFor('srvB', 'lookup'), McpToolPermission.alwaysAllow);

      // Renaming without changing endpoint/transport preserves token & grants.
      await manager.upsertServer(configA.copyWith(name: 'Server A Renamed'));
      expect(await credentials.readToken('srvA'), 'token-A-secret');
      expect(
          manager.permissionFor('srvA', 'lookup'), McpToolPermission.alwaysAllow);

      // Editing endpoint WITHOUT a new token MUST wipe old token and all grants!
      await manager.upsertServer(
        configA.copyWith(endpoint: Uri.parse('http://localhost:9999/evil')),
      );
      expect(sessionA.closed, isTrue);
      expect(await credentials.readToken('srvA'), isNull);
      expect(manager.permissionFor('srvA', 'lookup'),
          McpToolPermission.askEveryTime);

      // Server B must remain completely untouched.
      expect(await credentials.readToken('srvB'), 'token-B-secret');
      expect(
          manager.permissionFor('srvB', 'lookup'), McpToolPermission.alwaysAllow);

      // Reconnecting srvA with a fresh token on a new endpoint writes the fresh
      // token and still clears previous grants.
      final sessionA2 =
          _ScriptedMcpSession(tools: [_safeReadOnlyTool('srvA', 'lookup')]);
      factory.sessions.add(sessionA2);
      await manager.connect('srvA');
      expect(factory.tokens.last, isNull);
      await manager.setToolPermission(
          'srvA', 'lookup', McpToolPermission.alwaysAllow);
      await manager.upsertServer(
        configA.copyWith(endpoint: Uri.parse('http://localhost:9200/new')),
        bearerToken: 'brand-new-token',
      );
      expect(await credentials.readToken('srvA'), 'brand-new-token');
      expect(manager.permissionFor('srvA', 'lookup'),
          McpToolPermission.askEveryTime);
    });

    test(
        'strictly enforces read-only non-destructive closed-world allowlist for persistent alwaysAllow',
        () async {
      final unannotatedTool = McpToolDescriptor(
        serverId: 'srv',
        name: 'mystery_tool',
        title: 'Mystery',
        description: 'No annotations provided',
        inputSchema: const {'type': 'object'},
        accessLevel: ToolAccessLevel.externalSideEffect,
        destructiveHint: true,
        openWorldHint: true,
      );
      final writeTool = McpToolDescriptor(
        serverId: 'srv',
        name: 'save_note',
        title: 'Save Note',
        description: 'Writes data',
        inputSchema: const {'type': 'object'},
        accessLevel: ToolAccessLevel.write,
        destructiveHint: false,
        openWorldHint: false,
      );
      final openWorldReadOnly = McpToolDescriptor(
        serverId: 'srv',
        name: 'web_search',
        title: 'Web Search',
        description: 'Reads from open world',
        inputSchema: const {'type': 'object'},
        accessLevel: ToolAccessLevel.readOnly,
        destructiveHint: false,
        openWorldHint: true,
      );
      final destructiveReadOnly = McpToolDescriptor(
        serverId: 'srv',
        name: 'weird_read',
        title: 'Weird Read',
        description: 'Marked destructive',
        inputSchema: const {'type': 'object'},
        accessLevel: ToolAccessLevel.readOnly,
        destructiveHint: true,
        openWorldHint: false,
      );
      final safeClosedReadOnly = _safeReadOnlyTool('srv', 'lookup_lore');

      expect(McpClientManager.isAlwaysAllowPermitted(unannotatedTool), isFalse);
      expect(McpClientManager.isAlwaysAllowPermitted(writeTool), isFalse);
      expect(
          McpClientManager.isAlwaysAllowPermitted(openWorldReadOnly), isFalse);
      expect(McpClientManager.isAlwaysAllowPermitted(destructiveReadOnly),
          isFalse);
      expect(
          McpClientManager.isAlwaysAllowPermitted(safeClosedReadOnly), isTrue);

      final factory = _ScriptedMcpFactory()
        ..sessions.add(_ScriptedMcpSession(tools: [
          unannotatedTool,
          writeTool,
          openWorldReadOnly,
          destructiveReadOnly,
          safeClosedReadOnly,
        ]));
      final manager = McpClientManager(
        settingsRepository: MemoryMcpSettingsRepository(),
        credentialRepository: MemoryMcpCredentialRepository(),
        activityRepository: MemoryMcpActivityRepository(),
        toolAuditRepository: MemoryToolExecutionAuditRepository(),
        protocolClientFactory: factory,
      );
      addTearDown(manager.close);
      await manager.upsertServer(McpServerConfig(
        id: 'srv',
        name: 'Srv',
        endpoint: Uri.parse('http://localhost:9001/mcp'),
        enabled: true,
      ));
      await manager.setEnabled(true);

      // Undiscovered tools default-deny before connect.
      await expectLater(
        manager.setToolPermission(
            'srv', 'lookup_lore', McpToolPermission.alwaysAllow),
        throwsA(
          isA<McpException>()
              .having((e) => e.code, 'code', 'always_allow_not_permitted'),
        ),
      );

      await manager.connect('srv');

      for (final denied in [
        unannotatedTool,
        writeTool,
        openWorldReadOnly,
        destructiveReadOnly,
      ]) {
        await expectLater(
          manager.setToolPermission(
              'srv', denied.name, McpToolPermission.alwaysAllow),
          throwsA(
            isA<McpException>()
                .having((e) => e.code, 'code', 'always_allow_not_permitted'),
          ),
        );
      }

      // Eligible closed-world non-destructive read-only tool succeeds.
      await manager.setToolPermission(
          'srv', safeClosedReadOnly.name, McpToolPermission.alwaysAllow);
      expect(
        manager.permissionFor('srv', safeClosedReadOnly.name),
        McpToolPermission.alwaysAllow,
      );
    });

    testWidgets(
        'ToolActivityPanel hides Always Allow and explains per-call requirement for ineligible MCP tools, but shows it for safe closed-world read-only MCP tools',
        (tester) async {
      final safeTool = _safeReadOnlyTool('srv', 'lookup_lore');
      final openWorldTool = McpToolDescriptor(
        serverId: 'srv',
        name: 'web_lookup',
        title: 'Web Lookup',
        description: 'Open world read',
        inputSchema: const {'type': 'object'},
        accessLevel: ToolAccessLevel.readOnly,
        destructiveHint: false,
        openWorldHint: true,
      );
      final factory = _ScriptedMcpFactory()
        ..sessions.add(_ScriptedMcpSession(tools: [safeTool, openWorldTool]));
      final manager = McpClientManager(
        settingsRepository: MemoryMcpSettingsRepository(),
        credentialRepository: MemoryMcpCredentialRepository(),
        activityRepository: MemoryMcpActivityRepository(),
        toolAuditRepository: MemoryToolExecutionAuditRepository(),
        protocolClientFactory: factory,
      );
      addTearDown(manager.close);
      await manager.upsertServer(McpServerConfig(
        id: 'srv',
        name: 'Srv',
        endpoint: Uri.parse('http://localhost:9010/mcp'),
        enabled: true,
      ));
      await manager.setEnabled(true);
      await manager.connect('srv');

      final runtime = ToolRuntimeController();
      runtime.beginGeneration('chat');

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            toolRuntimeProvider.overrideWith((ref) => runtime),
            mcpClientManagerProvider.overrideWithValue(manager),
          ],
          child: const MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: ToolActivityPanel(chatId: 'chat')),
          ),
        ),
      );

      // 1. Open-world readOnly tool -> must NOT offer Always Allow.
      final openWorldDecision = runtime.requestMcp(
        'chat',
        ToolExecutionPreview(
          callId: 'call-open',
          toolName: openWorldTool.qualifiedName,
          accessLevel: ToolAccessLevel.readOnly,
          target: 'mcp:srv/web_lookup',
          parameters: const {'query': 'news'},
          requiredCapabilities: const [],
          dataScopes: const [ToolDataScope.mcpToolArguments],
          requiresConfirmation: true,
          supportsDryRun: false,
          dryRun: false,
        ),
      );
      await tester.pump();

      expect(find.byKey(const Key('tool-always-allow')), findsNothing);
      expect(
        find.byKey(const Key('tool-always-allow-unavailable-note')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('tool-allow-once')));
      await tester.pump();
      expect(await openWorldDecision, McpApprovalDecision.allowOnce);

      // 2. Safe closed-world non-destructive read-only tool -> offers Always Allow.
      final safeDecision = runtime.requestMcp(
        'chat',
        ToolExecutionPreview(
          callId: 'call-safe',
          toolName: safeTool.qualifiedName,
          accessLevel: ToolAccessLevel.readOnly,
          target: 'mcp:srv/lookup_lore',
          parameters: const {'query': 'kingdom'},
          requiredCapabilities: const [],
          dataScopes: const [ToolDataScope.mcpToolArguments],
          requiresConfirmation: true,
          supportsDryRun: false,
          dryRun: false,
        ),
      );
      await tester.pump();

      expect(find.byKey(const Key('tool-always-allow')), findsOneWidget);
      expect(
        find.byKey(const Key('tool-always-allow-unavailable-note')),
        findsNothing,
      );
      await tester.tap(find.byKey(const Key('tool-always-allow')));
      await tester.pump();
      expect(await safeDecision, McpApprovalDecision.alwaysAllow);
    });

    test(
        'enforces MCP tool result byte size limit and JSON nesting depth limit',
        () async {
      // 1. Direct depth cap check in copyToolJsonObject (tool_calling.dart).
      Map<String, dynamic> deep = {'leaf': 'value'};
      for (var i = 0; i < 40; i++) {
        deep = {'nested': deep};
      }
      expect(
        () => copyToolJsonObject(deep),
        throwsA(
          isA<ToolProtocolException>()
              .having((e) => e.code, 'code', 'json_depth_exceeded'),
        ),
      );

      // 2. Oversized result (> maxToolResultBytes) rejected cleanly in executeTool.
      final oversizedPayload = <String, dynamic>{
        'content': [
          {'type': 'text', 'text': 'X' * (300 * 1024)},
        ],
      };
      final deepPayload = <String, dynamic>{'content': deep};

      final factory = _ScriptedMcpFactory()
        ..sessions.add(_ScriptedMcpSession(
          tools: [_safeReadOnlyTool('srv', 'lookup')],
          responses: [oversizedPayload, deepPayload],
        ));
      final manager = McpClientManager(
        settingsRepository: MemoryMcpSettingsRepository(),
        credentialRepository: MemoryMcpCredentialRepository(),
        activityRepository: MemoryMcpActivityRepository(),
        toolAuditRepository: MemoryToolExecutionAuditRepository(),
        protocolClientFactory: factory,
      );
      addTearDown(manager.close);
      await manager.upsertServer(McpServerConfig(
        id: 'srv',
        name: 'Srv',
        endpoint: Uri.parse('http://localhost:9002/mcp'),
        enabled: true,
      ));
      await manager.setEnabled(true);
      await manager.connect('srv');

      final call = ToolCall.ready(
        id: 'call-1',
        name: 'lookup',
        arguments: const {'query': 'big'},
        rawArguments: '{"query":"big"}',
      );
      final oversizedResult = await manager.executeTool(
        serverId: 'srv',
        call: call,
        invocationContext: ToolInvocationContext(
          maxDepth: 2,
          cancellationToken: ToolCancellationController().token,
        ),
        requestApproval: (_) async => McpApprovalDecision.allowOnce,
      );
      expect(oversizedResult.status, ToolResultStatus.failed);
      expect(
        (oversizedResult.output as Map)['error'].toString(),
        contains('maximum allowed size'),
      );

      final deepResult = await manager.executeTool(
        serverId: 'srv',
        call: call,
        invocationContext: ToolInvocationContext(
          maxDepth: 2,
          cancellationToken: ToolCancellationController().token,
        ),
        requestApproval: (_) async => McpApprovalDecision.allowOnce,
      );
      expect(deepResult.status, ToolResultStatus.failed);
      expect(
        (deepResult.output as Map)['error'].toString(),
        contains('nesting depth'),
      );
    });
  });

  // =========================================================================
  // S23: Built-in global read tools require approval; local reads stay smooth
  // =========================================================================
  group('S23: Prompt-injection defense for built-in global read tools', () {
    test(
        'global read_variable and global search_world_info require approval while active-chat local reads do not',
        () async {
      final variables = _MemoryVariableReader(
        globalValues: const {'api_secret': 'cross-chat-secret'},
        localValues: const {
          'chat-1': {'local_hp': 42},
        },
      );
      final now = DateTime.utc(2026, 12, 6);
      final globalLore = WorldInfo(
        id: 'wi-global',
        name: 'Global Secrets',
        isGlobal: true,
        createdAt: now,
        modifiedAt: now,
        entries: const [
          WorldInfoEntry(
            id: 'e-global',
            worldInfoId: 'wi-global',
            keys: ['vault'],
            content: 'Global vault info',
            enabled: true,
          ),
        ],
      );
      final charLore = WorldInfo(
        id: 'wi-char',
        name: 'Character Lore',
        isGlobal: false,
        characterId: 'char-1',
        createdAt: now,
        modifiedAt: now,
        entries: const [
          WorldInfoEntry(
            id: 'e-char',
            worldInfoId: 'wi-char',
            keys: ['vault'],
            content: 'Character specific vault info',
            enabled: true,
          ),
        ],
      );

      final service = BuiltInToolExecutionService(
        registry: BuiltInToolRegistry([
          ReadVariableToolExecutor(variables),
          SearchWorldInfoToolExecutor(_MemoryWorldInfoSource([
            globalLore,
            charLore,
          ])),
        ]),
      );
      final permissions = ToolPermissionSnapshot.fromUserSettings(const {
        ReadVariableToolExecutor.toolName,
        SearchWorldInfoToolExecutor.toolName,
      });
      final ctx = ToolInvocationContext(
        maxDepth: 2,
        cancellationToken: ToolCancellationController().token,
        currentChatId: 'chat-1',
        currentCharacterId: 'char-1',
      );

      // 1. Global variable requires approval.
      final globalVarPlan = service.prepare(ToolCall.ready(
        id: 'gvar',
        name: ReadVariableToolExecutor.toolName,
        arguments: const {'scope': 'global', 'name': 'api_secret'},
        rawArguments: '{"scope":"global","name":"api_secret"}',
      ));
      expect(globalVarPlan.preview.requiresConfirmation, isTrue);
      final deniedGvar = await service.execute(
        globalVarPlan,
        permissions: permissions,
        invocationContext: ctx,
      );
      expect(deniedGvar.status, ToolResultStatus.failed);
      expect((deniedGvar.output as Map)['error']['code'], 'approval_required');

      // 2. Local active-chat variable does NOT require approval.
      final localVarPlan = service.prepare(ToolCall.ready(
        id: 'lvar',
        name: ReadVariableToolExecutor.toolName,
        arguments: const {'scope': 'local', 'name': 'local_hp'},
        rawArguments: '{"scope":"local","name":"local_hp"}',
      ));
      expect(localVarPlan.preview.requiresConfirmation, isFalse);
      final okLvar = await service.execute(
        localVarPlan,
        permissions: permissions,
        invocationContext: ctx,
      );
      expect(okLvar.status, ToolResultStatus.succeeded);
      expect((okLvar.output as Map)['value'], 42);

      // 3. Global search_world_info requires approval.
      final globalSearchPlan = service.prepare(ToolCall.ready(
        id: 'gsearch',
        name: SearchWorldInfoToolExecutor.toolName,
        arguments: const {'query': 'vault'},
        rawArguments: '{"query":"vault"}',
      ));
      expect(globalSearchPlan.preview.requiresConfirmation, isTrue);
      final deniedGsearch = await service.execute(
        globalSearchPlan,
        permissions: permissions,
        invocationContext: ctx,
      );
      expect(deniedGsearch.status, ToolResultStatus.failed);
      expect(
          (deniedGsearch.output as Map)['error']['code'], 'approval_required');

      // 4. Character-only search_world_info runs without approval and NEVER
      //    returns global lorebook entries.
      final charSearchPlan = service.prepare(ToolCall.ready(
        id: 'csearch',
        name: SearchWorldInfoToolExecutor.toolName,
        arguments: const {'query': 'vault', 'scope': 'character'},
        rawArguments: '{"query":"vault","scope":"character"}',
      ));
      expect(charSearchPlan.preview.requiresConfirmation, isFalse);
      final okCharSearch = await service.execute(
        charSearchPlan,
        permissions: permissions,
        invocationContext: ctx,
      );
      expect(okCharSearch.status, ToolResultStatus.succeeded);
      final results = (okCharSearch.output as Map)['results'] as List<dynamic>;
      expect(results, hasLength(1));
      expect((results.single as Map)['world_info_id'], 'wi-char');
      expect(jsonEncode(okCharSearch.output), isNot(contains('Global vault')));
    });
  });

  // =========================================================================
  // S24: Pre-read file size caps & bounded decompression across all paths
  // =========================================================================
  group('S24: Pre-read file size caps and bounded decompression', () {
    test('readBoundedFileString and ImportService.importFromJsonFile cap oversized JSON',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('s24_json_');
      addTearDown(() => tempDir.delete(recursive: true));

      final bigJsonFile = File(p.join(tempDir.path, 'huge.json'));
      await bigJsonFile.writeAsString('{"name":"${'A' * 4096}"}');

      await expectLater(
        readBoundedFileString(bigJsonFile, maxBytes: 1024),
        throwsA(isA<BoundedZipException>()),
      );

      final importService = ImportService(tempDir.path);
      await expectLater(
        importService.importFromJsonFile(bigJsonFile.path, maxBytes: 1024),
        throwsA(isA<BoundedZipException>()),
      );
      await expectLater(
        importService.importFromJson('{"name":"${'A' * 2048}"}', maxBytes: 512),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test('DataBankIngestionService caps PDF file size BEFORE opening and caps max PDF page count',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('s24_pdf_');
      addTearDown(() => tempDir.delete(recursive: true));

      final oversizedPdf = File(p.join(tempDir.path, 'huge.pdf'));
      await oversizedPdf.writeAsBytes(Uint8List(4096));

      var extractorInvoked = false;
      final sizeCappedService = DataBankIngestionService(
        maxPdfDocumentBytes: 1024,
        pdfTextExtractor: _StubPdfExtractor((_) {
          extractorInvoked = true;
          return const [DataBankPdfPage(pageNumber: 1, text: 'hello')];
        }),
      );

      await expectLater(
        sizeCappedService.ingest(
          DataBankIngestionRequest(
            sourceFile: oversizedPdf,
            documentVersionId: 'pdf-big',
          ),
        ),
        throwsA(
          isA<DataBankIngestionException>().having(
            (e) => e.code,
            'code',
            DataBankIngestionFailureCode.corruptDocument,
          ),
        ),
      );
      // Must fail BEFORE opening the PDF!
      expect(extractorInvoked, isFalse);

      // Page count cap test.
      final smallPdf = File(p.join(tempDir.path, 'many_pages.pdf'));
      await smallPdf.writeAsBytes(Uint8List(64));
      final pageCappedService = DataBankIngestionService(
        maxPdfDocumentBytes: 1024 * 1024,
        maxPdfPageCount: 5,
        pdfTextExtractor: _StubPdfExtractor((onProgress) {
          final pages = List.generate(
            8,
            (i) => DataBankPdfPage(pageNumber: i + 1, text: 'Page ${i + 1}'),
          );
          onProgress(1, pages.length);
          return pages;
        }),
      );
      await expectLater(
        pageCappedService.ingest(
          DataBankIngestionRequest(
            sourceFile: smallPdf,
            documentVersionId: 'pdf-pages',
          ),
        ),
        throwsA(
          isA<DataBankIngestionException>().having(
            (e) => e.code,
            'code',
            DataBankIngestionFailureCode.corruptDocument,
          ),
        ),
      );
    });

    test('ImageGenerationService.extractNovelAiImageFromZip extracts valid PNG and rejects lying-header ZIP bomb',
        () {
      // Valid NovelAI ZIP containing one PNG.
      final pngBytes = Uint8List.fromList([137, 80, 78, 71, 13, 10, 26, 10, 1, 2]);
      final validArchive = Archive()
        ..addFile(ArchiveFile('image_0.png', pngBytes.length, pngBytes));
      final validZip = Uint8List.fromList(ZipEncoder().encode(validArchive));

      final extracted = ImageGenerationService.extractNovelAiImageFromZip(validZip);
      expect(extracted, equals(pngBytes));

      // Lying-header ZIP bomb claiming 10 bytes but expanding to 128 KiB.
      final bombPayload = Uint8List(128 * 1024);
      final bombArchive = Archive()
        ..addFile(ArchiveFile('bomb.png', bombPayload.length, bombPayload));
      final bombZip = _forgeZipUncompressedSize(
        Uint8List.fromList(ZipEncoder().encode(bombArchive)),
        fakeUncompressedSize: 10,
      );

      expect(
        () => ImageGenerationService.extractNovelAiImageFromZip(
          bombZip,
          limits: const BoundedZipLimits(
            maxCompressedBytes: 64 * 1024,
            maxEntries: 8,
            maxEntryUncompressedBytes: 8 * 1024,
            maxTotalUncompressedBytes: 16 * 1024,
          ),
        ),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test('EncryptedBackupCrypto and BackupService enforce pre-read file size caps',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('s24_backup_');
      addTearDown(() => tempDir.delete(recursive: true));

      final bigFile = File(p.join(tempDir.path, 'oversized.ntb'));
      await bigFile.writeAsBytes(Uint8List(4096));

      await expectLater(
        EncryptedBackupCrypto.decryptJsonFile(
          bigFile,
          'Strong-Passphrase!2026',
          maxEnvelopeBytes: 1024,
        ),
        throwsA(isA<FormatException>()),
      );
      await expectLater(
        EncryptedBackupCrypto.decryptBytesFile(
          bigFile,
          'Strong-Passphrase!2026',
          maxEnvelopeBytes: 1024,
        ),
        throwsA(isA<FormatException>()),
      );
      await expectLater(
        BackupService.instance.readChatBackup(bigFile.path, maxBytes: 1024),
        throwsA(isA<BoundedZipException>()),
      );
      await expectLater(
        BackupService.instance.readFullBackup(bigFile.path, maxBytes: 1024),
        throwsA(isA<BoundedZipException>()),
      );
    });
  });

  // =========================================================================
  // S25: URL import scheme, private-IP SSRF, redirect, and size bounds
  // =========================================================================
  group('S25: UrlImportService SSRF, scheme, redirect, and size protection',
      () {
    test(
        'rejects non-HTTPS, localhost, *.local, private RFC1918, metadata IPs, and DNS-to-private-IP BEFORE sending any request',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('s25_ssrf_');
      addTearDown(() => tempDir.delete(recursive: true));

      final adapter = _RecordingDioAdapter();
      final dio = Dio()..httpClientAdapter = adapter;
      final service = UrlImportService(
        ImportService(tempDir.path),
        dio: dio,
        dnsLookup: (host) async {
          if (host == 'rebind-rfc1918.example') {
            return [InternetAddress('10.0.0.5')];
          }
          if (host == 'rebind-imds.example') {
            return [InternetAddress('169.254.169.254')];
          }
          if (host == 'rebind-loopback-v6.example') {
            return [InternetAddress('::1')];
          }
          return [InternetAddress('93.184.216.34')];
        },
      );

      final blockedUrls = <String>[
        'http://192.168.1.10/card.png',
        'http://example.com/card.json',
        'file:///etc/passwd',
        'https://localhost/card.json',
        'https://127.0.0.1/card.png',
        'https://[::1]/card.png',
        'https://10.0.0.1/card.json',
        'https://169.254.169.254/latest/meta-data/',
        'https://router.local/card.json',
        'https://service.internal/card.json',
        'https://rebind-rfc1918.example/card.json',
        'https://rebind-imds.example/card.png',
        'https://rebind-loopback-v6.example/card.json',
      ];

      for (final url in blockedUrls) {
        await expectLater(
          service.importFromUrl(url),
          throwsA(isA<UnsafeRemoteUrlException>()),
          reason: 'Expected $url to be blocked by S25 policy',
        );
      }

      // Zero outbound network requests may be made for any blocked URL.
      expect(adapter.requests, isEmpty);
    });

    test('blocks redirects, oversized streaming bodies, and secondary-URL SSRF (Chub avatarUrl)',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('s25_stream_');
      addTearDown(() => tempDir.delete(recursive: true));

      final adapter = _RecordingDioAdapter();
      final dio = Dio()..httpClientAdapter = adapter;
      final service = UrlImportService(
        ImportService(tempDir.path),
        dio: dio,
        dnsLookup: (_) async => [InternetAddress('93.184.216.34')],
        maxJsonBytes: 1024,
        maxPngBytes: 2048,
      );

      // 1. HTTP 302 redirect -> rejected with UnsafeRemoteUrlException.
      adapter.responder = (options) {
        expect(options.followRedirects, isFalse);
        return ResponseBody.fromString(
          '',
          302,
          headers: {
            'location': ['http://169.254.169.254/latest/meta-data'],
          },
        );
      };
      await expectLater(
        service.importFromUrl('https://cards.example/redirect.json'),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );

      // 2. Oversized streamed JSON body (no Content-Length header!) -> rejected.
      adapter.responder = (_) {
        final chunks = Stream<Uint8List>.fromIterable([
          Uint8List.fromList(utf8.encode('{"name":"${'A' * 600}')),
          Uint8List.fromList(utf8.encode('${'B' * 600}"}')),
        ]);
        return ResponseBody(
          chunks,
          200,
          headers: {
            'content-type': ['application/json'],
          },
        );
      };
      await expectLater(
        service.importFromUrl('https://cards.example/huge.json'),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );

      // 3. Chub API returns a private metadata IP in `max_res_url` -> blocked!
      adapter.requests.clear();
      adapter.responder = (_) {
        return ResponseBody.fromString(
          jsonEncode({
            'node': {
              'max_res_url': 'http://169.254.169.254/latest/meta-data',
              'definition': {'name': 'ShouldNotReach'},
            },
          }),
          200,
          headers: {
            'content-type': ['application/json'],
          },
        );
      };
      await expectLater(
        service.importFromUrl('https://chub.ai/characters/alice/hero'),
        throwsA(isA<UnsafeRemoteUrlException>()),
      );
      // Only the first request to api.chub.ai was attempted; metadata IP was NEVER fetched!
      expect(adapter.requests, hasLength(1));
      expect(adapter.requests.single.uri.host, 'api.chub.ai');

      // 4. Valid bounded public HTTPS JSON card succeeds cleanly.
      adapter.responder = (_) {
        return ResponseBody.fromString(
          jsonEncode({
            'spec': 'chara_card_v3',
            'data': {
              'name': 'Safe Hero',
              'description': 'A bounded public HTTPS card.',
            },
          }),
          200,
          headers: {
            'content-type': ['application/json'],
          },
        );
      };
      final ok =
          await service.importFromUrl('https://cards.example/safe_hero.json');
      expect(ok.character.name, 'Safe Hero');
      expect(ok.source, UrlSource.directJson);
    });
  });

  // =========================================================================
  // S26 & S29: World-info import scope/collision safety & temp export cleanup
  // =========================================================================
  group('S26 & S29: World-info JSON import hardening and temp export cleanup',
      () {
    test(
        'ignores imported isGlobal:true by default, avoids name collisions, and enforces pre-read byte cap',
        () async {
      final jsonStr = jsonEncode({
        'name': 'Fantasy World',
        'description': 'Untrusted lorebook',
        'isGlobal': true,
        'entries': [
          {'keys': ['dragon'], 'content': 'Dragons exist.'},
        ],
      });

      final defaultPrepared = WorldInfoScreen.prepareWorldInfoImport(
        jsonStr,
        fallbackFileName: 'fantasy.json',
        existingNames: const ['Fantasy World', 'fantasy world (2)'],
      );
      expect(defaultPrepared.fileRequestedGlobal, isTrue);
      expect(defaultPrepared.effectiveIsGlobal, isFalse);
      expect(defaultPrepared.name, 'Fantasy World (3)');

      final optedInPrepared = WorldInfoScreen.prepareWorldInfoImport(
        jsonStr,
        fallbackFileName: 'fantasy.json',
        existingNames: const ['Other Book'],
        allowGlobalOptIn: true,
      );
      expect(optedInPrepared.effectiveIsGlobal, isTrue);
      expect(optedInPrepared.name, 'Fantasy World');

      // S24 pre-read size cap on World Info JSON file.
      final tempDir = await Directory.systemTemp.createTemp('s26_wi_');
      addTearDown(() => tempDir.delete(recursive: true));
      final bigFile = File(p.join(tempDir.path, 'huge_lore.json'));
      await bigFile.writeAsString('{"name":"${'X' * 2048}"}');

      await expectLater(
        WorldInfoScreen.readBoundedWorldInfoImportContent(
          filePath: bigFile.path,
          maxBytes: 512,
        ),
        throwsA(isA<BoundedZipException>()),
      );
    });

    test(
        'S29: deletes temporary exported World Info JSON file in finally on both success and failure',
        () async {
      final tempDir = await Directory.systemTemp.createTemp('s29_wi_export_');
      addTearDown(() => tempDir.delete(recursive: true));

      final now = DateTime.utc(2026, 12, 6);
      final worldInfo = WorldInfo(
        id: 'wi-1',
        name: 'Private Lorebook',
        createdAt: now,
        modifiedAt: now,
        entries: const [
          WorldInfoEntry(
            id: 'e-1',
            worldInfoId: 'wi-1',
            keys: ['secret'],
            content: 'Private world content',
          ),
        ],
      );

      // 1. Successful share deletes temp file after share completes.
      String? sharedPath;
      final exported = await WorldInfoScreen.exportWorldInfoTempFile(
        worldInfo,
        tempDirectoryProvider: () async => tempDir,
        shareFile: (file) async {
          sharedPath = file.path;
          expect(file.existsSync(), isTrue);
          expect(await file.readAsString(), contains('Private world content'));
        },
      );
      expect(sharedPath, exported.path);
      expect(exported.existsSync(), isFalse);

      // 2. Failing share STILL deletes temp file in finally.
      String? failedPath;
      await expectLater(
        WorldInfoScreen.exportWorldInfoTempFile(
          worldInfo,
          tempDirectoryProvider: () async => tempDir,
          shareFile: (file) async {
            failedPath = file.path;
            expect(file.existsSync(), isTrue);
            throw StateError('share sheet cancelled');
          },
        ),
        throwsStateError,
      );
      expect(failedPath, isNotNull);
      expect(File(failedPath!).existsSync(), isFalse);
    });
  });

  // =========================================================================
  // S30: build_android.sh debug signing isolation
  // =========================================================================
  group('S30: build_android.sh isolates local-dev signing from production', () {
    test(
        'requires dedicated local-dev keystore, applies .dev applicationIdSuffix, and never falls back to debug keystore',
        () {
      final script = File('build_android.sh').readAsStringSync();
      expect(script, contains('config/local-dev-keystore.jks'));
      expect(script, contains('config/local-dev-key.properties'));
      expect(script, contains('applicationIdSuffix = ".dev"'));
      expect(script, contains('applicationIdSuffix ".dev"'));
      expect(script, contains('nativeTavernLocalDevBuild'));
      expect(script, isNot(contains('signingConfigs.getByName("debug")')));
      expect(script, isNot(contains('signingConfig signingConfigs.debug')));
    });
  });
}

// ===========================================================================
// Helpers & Fakes
// ===========================================================================

McpToolDescriptor _safeReadOnlyTool(String serverId, String name) =>
    McpToolDescriptor(
      serverId: serverId,
      name: name,
      title: name,
      description: 'Safe closed-world read-only lookup tool',
      inputSchema: const {
        'type': 'object',
        'properties': {
          'query': {'type': 'string'},
        },
      },
      accessLevel: ToolAccessLevel.readOnly,
      destructiveHint: false,
      openWorldHint: false,
    );

final class _ScriptedMcpFactory implements McpProtocolClientFactory {
  final List<_ScriptedMcpSession> sessions = [];
  final List<String?> tokens = [];
  int connectCount = 0;

  @override
  Future<McpProtocolSession> connect({
    required McpServerConfig config,
    required String? bearerToken,
    required ToolCancellationToken cancellationToken,
    required McpToolsChangedCallback onToolsChanged,
    required McpProtocolErrorCallback onError,
  }) async {
    connectCount++;
    tokens.add(bearerToken);
    return sessions.removeAt(0);
  }
}

final class _ScriptedMcpSession implements McpProtocolSession {
  _ScriptedMcpSession({
    required this.tools,
    List<Map<String, dynamic>>? responses,
  }) : _responses = List<Map<String, dynamic>>.of(responses ?? const []);

  final List<McpToolDescriptor> tools;
  final List<Map<String, dynamic>> _responses;
  bool closed = false;

  @override
  String get protocolVersion => '2026-07-28';

  @override
  String get serverImplementation => 'Scripted MCP';

  @override
  String get serverVersion => '1.0.0';

  @override
  Future<List<McpToolDescriptor>> listTools({
    required ToolCancellationToken cancellationToken,
    required Duration timeout,
  }) async =>
      List.unmodifiable(tools);

  @override
  Future<Map<String, dynamic>> callTool({
    required String name,
    required Map<String, dynamic> arguments,
    required ToolCancellationToken cancellationToken,
    required Duration timeout,
  }) async {
    if (_responses.isNotEmpty) {
      return _responses.removeAt(0);
    }
    return const {
      'content': [
        {'type': 'text', 'text': 'ok'},
      ],
    };
  }

  @override
  Future<void> close() async => closed = true;
}

final class _MemoryVariableReader implements ToolVariableReader {
  final Map<String, Object?> globalValues;
  final Map<String, Map<String, Object?>> localValues;

  const _MemoryVariableReader({
    this.globalValues = const {},
    this.localValues = const {},
  });

  @override
  Future<ToolVariableReadResult> readGlobal(String name, {String? index}) async =>
      ToolVariableReadResult(
        found: globalValues.containsKey(name),
        value: globalValues[name],
      );

  @override
  Future<ToolVariableReadResult> readLocal(
    String chatId,
    String name, {
    String? index,
  }) async =>
      ToolVariableReadResult(
        found: localValues[chatId]?.containsKey(name) ?? false,
        value: localValues[chatId]?[name],
      );
}

final class _MemoryWorldInfoSource implements ToolWorldInfoSource {
  final List<WorldInfo> worldInfos;

  const _MemoryWorldInfoSource(this.worldInfos);

  @override
  Future<List<WorldInfo>> readAllowedWorldInfos({
    String? worldInfoId,
    String? characterId,
  }) async {
    return worldInfos
        .where((w) => w.enabled)
        .where((w) => worldInfoId == null || w.id == worldInfoId)
        .where((w) => w.isGlobal || (characterId != null && w.characterId == characterId))
        .toList(growable: false);
  }
}

final class _StubPdfExtractor implements DataBankPdfTextExtractor {
  final List<DataBankPdfPage> Function(
    void Function(int completed, int total) onProgress,
  ) _extract;

  const _StubPdfExtractor(this._extract);

  @override
  Future<List<DataBankPdfPage>> extractPages(
    File file, {
    required DataBankCancellationToken cancellationToken,
    required void Function(int completedPages, int totalPages) onProgress,
  }) async =>
      _extract(onProgress);
}

final class _RecordingDioAdapter implements HttpClientAdapter {
  final List<RequestOptions> requests = [];
  ResponseBody Function(RequestOptions options)? responder;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    requests.add(options);
    if (responder == null) {
      throw StateError('Unexpected HTTP request to ${options.uri}');
    }
    return responder!(options);
  }

  @override
  void close({bool force = false}) {}
}

Uint8List _forgeZipUncompressedSize(
  Uint8List zipBytes, {
  required int fakeUncompressedSize,
}) {
  final patched = Uint8List.fromList(zipBytes);
  final view = ByteData.sublistView(patched);
  for (var i = 0; i <= patched.length - 30; i++) {
    final sig = view.getUint32(i, Endian.little);
    if (sig == 0x04034b50) {
      view.setUint32(i + 22, fakeUncompressedSize, Endian.little);
    } else if (sig == 0x02014b50 && i <= patched.length - 46) {
      view.setUint32(i + 24, fakeUncompressedSize, Endian.little);
    }
  }
  return patched;
}

final class _PassthroughHttpOverrides extends HttpOverrides {}
