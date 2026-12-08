import 'dart:io';

import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/venice/venice_tee_service.dart';
import 'package:native_tavern/domain/services/venice/venice_tofu_pin_store.dart';

void main() {
  final apiKey = Platform.environment['VENICE_LIVE_API_KEY']?.trim() ?? '';
  final baseUrl = Platform.environment['VENICE_LIVE_BASE_URL']?.trim() ??
      'https://api.venice.ai/api/v1';

  final skipReason = apiKey.isEmpty
      ? 'Set VENICE_LIVE_API_KEY to run live Venice TEE/E2EE verification.'
      : null;

  group('Live Venice TEE & E2EE verification (S6, T-8, S16)', () {
    test('S6 & T-8: live TDX quote, TD_QE identity, PCK chain, TOFU, and NRAS',
        () async {
      final dio = Dio(BaseOptions(
        followRedirects: false,
        connectTimeout: const Duration(seconds: 20),
        receiveTimeout: const Duration(seconds: 30),
      ));
      final pinStore = MemoryVeniceTofuPinStore();
      final service = LLMService(dio: dio, veniceTofuPinStore: pinStore);

      final models = await VeniceTeeService.fetchModelCapabilities(
        dio,
        apiUrl: baseUrl,
        apiKey: apiKey,
      );
      final e2eeModels = models.where((m) => m.supportsE2EE).toList();
      expect(e2eeModels, isNotEmpty);

      final targetModel = e2eeModels.any((m) => m.id == 'e2ee-qwen-2-5-7b-p')
          ? 'e2ee-qwen-2-5-7b-p'
          : e2eeModels.first.id;

      final config = LLMConfig(
        provider: LLMProvider.venice,
        apiUrl: baseUrl,
        apiKey: apiKey,
        model: targetModel,
        maxTokens: 24,
      );

      final att1 = await service.verifyVeniceEnclave(config);
      expect(att1.policyPassed, isTrue,
          reason: 'Failures: ${att1.policyFailures}');
      expect(att1.tdxQuoteSignatureVerified, isTrue);
      expect(att1.qeReportBindingVerified, isTrue);
      expect(att1.pckCertChainVerified, isTrue);
      expect(att1.qeIdentityVerified, isTrue);
      expect(att1.keyBoundLocally, isTrue);
      expect(att1.nonceBoundLocally, isTrue);
      expect(att1.intelCrlChecked, isTrue);
      expect(att1.intelCrlFromCache, isFalse);
      expect(att1.intelCrlCaType, anyOf('processor', 'platform'));
      expect(att1.intelCrlNextUpdate, isNotNull);
      expect(att1.tofuStatus, VeniceTofuPinStatus.firstUsePinned);

      service.clearVeniceAttestationCache();
      final att2 = await service.verifyVeniceEnclave(config);
      expect(att2.policyPassed, isTrue,
          reason: 'Failures on 2nd call: ${att2.policyFailures}');
      expect(att2.intelCrlChecked, isTrue);
      expect(att2.intelCrlFromCache, isTrue);
      expect(att2.tofuStatus, VeniceTofuPinStatus.matched);

      if (att1.nvidiaPayload != null) {
        final nras = await service.verifyVeniceNvidiaNras();
        expect(nras.verified, isTrue, reason: 'NRAS failed: ${nras.error}');
      }
    }, skip: skipReason);

    test('E2EE non-reasoning chat + /tee/signature (phala backend)', () async {
      final dio = Dio(BaseOptions(
        followRedirects: false,
        connectTimeout: const Duration(seconds: 20),
        receiveTimeout: const Duration(seconds: 60),
      ));
      final service = LLMService(dio: dio);
      final config = LLMConfig(
        provider: LLMProvider.venice,
        apiUrl: baseUrl,
        apiKey: apiKey,
        model: 'e2ee-qwen-2-5-7b-p',
        maxTokens: 24,
        temperature: 0.0,
      );

      final contentBuf = StringBuffer();
      await for (final chunk in service.generateStreamWithReasoning(
        const [
          {'role': 'user', 'content': 'Reply with exactly one word: PONG'}
        ],
        config,
      )) {
        if (chunk.content != null) contentBuf.write(chunk.content);
      }

      final state = service.veniceSecurityState.value;
      // ignore: avoid_print
      print('phala E2EE reply="${contentBuf.toString().trim()}" '
          'status=${state.status} sigStatus=${state.signatureStatus} '
          'hashesLocal=${state.lastSignatureVerification?.hashesVerifiedLocally}');

      expect(contentBuf.toString().trim(), isNotEmpty);
      expect(state.status, VeniceSecurityStatus.e2eeVerified);
      expect(state.signatureStatus, VeniceSignatureStatus.verified);
      expect(state.lastSignatureVerification?.verified, isTrue);
      expect(state.lastSignatureVerification?.hashesVerifiedLocally, isFalse);

      final recheck = await service.verifyLastVeniceSignature(config);
      expect(recheck.verified, isTrue);
      expect(recheck.hashesVerifiedLocally, isFalse);
    }, skip: skipReason);

    test('S16: E2EE reasoning chat + /tee/signature (near-ai backend)', () async {
      final dio = Dio(BaseOptions(
        followRedirects: false,
        connectTimeout: const Duration(seconds: 20),
        receiveTimeout: const Duration(seconds: 90),
      ));
      final service = LLMService(dio: dio);
      final config = LLMConfig(
        provider: LLMProvider.venice,
        apiUrl: baseUrl,
        apiKey: apiKey,
        model: 'e2ee-glm-5-3-flash',
        maxTokens: 160,
        temperature: 0.2,
      );

      final contentBuf = StringBuffer();
      final reasoningBuf = StringBuffer();
      await for (final chunk in service.generateStreamWithReasoning(
        const [
          {'role': 'system', 'content': 'You are a concise math assistant.'},
          {'role': 'system', 'content': 'Always answer accurately.'},
          {'role': 'user', 'content': 'Hi'},
          {'role': 'assistant', 'content': 'Hello! How can I help?'},
          {
            'role': 'user',
            'content': 'Compute 17 * 23 briefly, then state the answer.'
          }
        ],
        config,
      )) {
        if (chunk.content != null) contentBuf.write(chunk.content);
        if (chunk.reasoning != null) reasoningBuf.write(chunk.reasoning);
      }

      final state = service.veniceSecurityState.value;
      // ignore: avoid_print
      print('near-ai E2EE contentLen=${contentBuf.length} reasoningLen=${reasoningBuf.length} '
          'status=${state.status} sigStatus=${state.signatureStatus} '
          'hashesLocal=${state.lastSignatureVerification?.hashesVerifiedLocally} '
          'hasUnverifiedReasoning=${state.hasUnverifiedReasoning}');

      expect(contentBuf.toString().trim(), isNotEmpty);
      expect(reasoningBuf.toString().trim(), isNotEmpty);
      expect(state.status, VeniceSecurityStatus.e2eeVerified);
      expect(state.signatureStatus, VeniceSignatureStatus.verified);
      expect(state.lastSignatureVerification?.verified, isTrue);
      expect(state.lastSignatureVerification?.hashesVerifiedLocally, isFalse);
      // Because hashes are proxy-reported, reasoning tokens cannot be
      // independently hash-verified (S16).
      expect(state.hasUnverifiedReasoning, isTrue);
    }, skip: skipReason);

    test('e2ee-qwen3-6-35b-a3b handles multi-system + multi-user chat shape',
        () async {
      final dio = Dio(BaseOptions(
        followRedirects: false,
        connectTimeout: const Duration(seconds: 20),
        receiveTimeout: const Duration(seconds: 90),
      ));
      final service = LLMService(dio: dio);
      final config = LLMConfig(
        provider: LLMProvider.venice,
        apiUrl: baseUrl,
        apiKey: apiKey,
        model: 'e2ee-qwen3-6-35b-a3b',
        maxTokens: 120,
        temperature: 0.2,
      );

      final contentBuf = StringBuffer();
      final reasoningBuf = StringBuffer();
      await for (final chunk in service.generateStreamWithReasoning(
        const [
          {'role': 'system', 'content': 'You are a friendly cat character.'},
          {'role': 'system', 'content': 'Keep replies under 20 words.'},
          {'role': 'user', 'content': 'Say PONG'},
          {'role': 'user', 'content': 'Hi'},
        ],
        config,
      )) {
        if (chunk.content != null) contentBuf.write(chunk.content);
        if (chunk.reasoning != null) reasoningBuf.write(chunk.reasoning);
      }

      final state = service.veniceSecurityState.value;
      // ignore: avoid_print
      print('qwen3-6-35b-a3b multi-sys contentLen=${contentBuf.length} '
          'reasoningLen=${reasoningBuf.length} status=${state.status} '
          'sigStatus=${state.signatureStatus}');
      expect(contentBuf.toString().trim(), isNotEmpty);
      expect(state.status, VeniceSecurityStatus.e2eeVerified);
      expect(state.signatureStatus, VeniceSignatureStatus.verified);
    }, skip: skipReason);
  });
}
