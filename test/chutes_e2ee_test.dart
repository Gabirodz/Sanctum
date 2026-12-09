import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hashes;
import 'package:cryptography/cryptography.dart';
import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/e2ee_egress_guard.dart';
import 'package:native_tavern/domain/models/chutes_e2ee.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/chutes/chutes_instance_pool.dart';
import 'package:native_tavern/domain/services/chutes/chutes_tee_service.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/tee/intel_crl_service.dart';
import 'package:native_tavern/domain/services/tee/tee_attestation_crypto.dart';
import 'package:native_tavern/domain/services/venice/venice_tofu_pin_store.dart';
import 'package:pqcrypto/pqcrypto.dart';

const _model = 'example/model-TEE';
const _messages = [
  {'role': 'user', 'content': 'Synthetic confidential test input'},
];
final _kem = PqcKem.kyber768;

LLMConfig get _config => LLMConfig(
      provider: LLMProvider.chutes,
      model: _model,
      apiKey: 'cpk_unit_test',
      apiUrl: LLMConfig.defaultApiUrlForProvider(LLMProvider.chutes),
    );

void main() {
  test('ML-KEM-768 matches NIST ACVP keyGen and encapsulation vectors', () {
    // NIST ACVP-Server, gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203.
    final data = jsonDecode(
      File('test/fixtures/chutes_ml_kem_768_acvp.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    final keyGen = data['keyGen'] as Map<String, dynamic>;
    final encap = data['encapsulation'] as Map<String, dynamic>;

    Uint8List hex(Map<String, dynamic> vector, String key) =>
        TeeAttestationCrypto.parseHex(vector[key] as String)!;

    final (publicKey, privateKey) = _kem.generateKeyPair(hex(keyGen, 'seed'));
    expect(publicKey.length, 1184);
    expect(privateKey.length, 2400);
    expect(
        hashes.sha256.convert(publicKey).toString(), keyGen['publicKeySha256']);
    expect(hashes.sha256.convert(privateKey).toString(),
        keyGen['secretKeySha256']);

    final (ciphertext, secret) = _kem.encapsulate(
      hex(encap, 'publicKey'),
      hex(encap, 'message'),
    );
    expect(ciphertext.length, 1088);
    expect(hashes.sha256.convert(ciphertext).toString(),
        encap['ciphertextSha256']);
    expect(secret, hex(encap, 'secret'));
    final (roundTrip, expected) = _kem.encapsulate(publicKey);
    expect(_kem.decapsulate(privateKey, roundTrip), expected);
    roundTrip[0] ^= 1;
    expect(_kem.decapsulate(privateKey, roundTrip), isNot(expected));
  });

  test(
      'REPORTDATA binds the exact challenge and key and accepts a nonzero tail',
      () {
    final first = ChutesTeeService.reportDataDigest('0123', 'base64-key');
    final report =
        TeeAttestationCrypto.bytesToHex(first) + List.filled(32, 'ab').join();
    expect(ChutesTeeService.bindsReportData(report, first), isTrue);
    expect(ChutesTeeService.bindsReportData(report.substring(0, 64), first),
        isFalse);
    for (final digest in [
      ChutesTeeService.reportDataDigest('0124', 'base64-key'),
      ChutesTeeService.reportDataDigest('0123', 'base64-other-key'),
    ]) {
      expect(ChutesTeeService.bindsReportData(report, digest), isFalse);
    }
  });

  test('Chutes applies the same automatic egress guard as Venice', () {
    expect(isE2eeProviderActive(_config), isTrue);
    expect(
        shouldBlockAutomaticPlaintextEgress(
          llmConfig: _config,
          userExplicitlyAllowedEgress: false,
        ),
        isTrue);
    expect(
        shouldBlockAutomaticPlaintextEgress(
          llmConfig: _config,
          userExplicitlyAllowedEgress: true,
        ),
        isFalse);
  });

  test('concurrent leases share discovery and never return the same nonce',
      () async {
    var discovery = 0;
    var now = DateTime.utc(2026, 1, 1);
    final (key, _) = _kem.generateKeyPair();
    final dio = Dio()
      ..httpClientAdapter = _Adapter((options, _) async {
        discovery++;
        await Future<void>.delayed(Duration.zero);
        return _jsonResponse({
          'nonce_expires_at':
              now.add(const Duration(seconds: 60)).millisecondsSinceEpoch ~/
                  1000,
          'instances': [
            {
              'instance_id': 'instance',
              'e2e_pubkey': base64Encode(key),
              'nonces': [
                'nonce-$discovery-A',
                'nonce-$discovery-A',
                'nonce-$discovery-B'
              ],
            }
          ],
        });
      });
    final pool = ChutesInstancePool(dio, () => now);
    Future<ChutesInstanceLease> lease() => pool.acquire(
          endpoint: chutesControlEndpoint,
          apiKey: 'test',
          chuteId: 'chute',
        );
    final concurrent = await Future.wait([lease(), lease()]);
    expect(concurrent.map((lease) => lease.nonce).toSet(),
        {'nonce-1-A', 'nonce-1-B'});
    expect(discovery, 1);
    expect((await lease()).nonce, 'nonce-2-A');
    now = now.add(const Duration(seconds: 51));
    expect((await lease()).nonce, 'nonce-3-A');
  });

  test('uses the encrypted binary request and decrypts a non-stream response',
      () async {
    final mock = _MockChutes();
    final service = mock.service;
    expect(await service.getAvailableModels(_config), [_model]);
    final response = await service.generateWithReasoning(_messages, _config);
    expect(response.content, 'encrypted reply');
    expect(response.reasoning, 'encrypted reasoning');
    expect(mock.invocations, 1);
    expect(service.chutesSecurityState.value.status,
        ChutesSecurityStatus.verified);
  });

  test('encrypted inference has a separate receive timeout', () async {
    final mock = _MockChutes(responseMode: 'receive_timeout');
    await expectLater(
      mock.service.generateWithReasoning(_messages, _config),
      throwsA(isA<ChutesE2eeSecurityException>().having(
        (error) => error.code,
        'code',
        'chutes_inference_timeout',
      )),
    );
    expect(mock.invocations, 1);
    expect(mock.service.chutesSecurityState.value.status,
        ChutesSecurityStatus.failed);
  });

  test('folds multiple and non-leading system messages for strict templates',
      () async {
    const input = [
      {'role': 'system', 'content': 'Main prompt.'},
      {'role': 'system', 'content': 'Character card.'},
      {'role': 'user', 'content': 'Hello'},
      {'role': 'assistant', 'content': 'Hi there!'},
      {'role': 'system', 'content': 'Author note.'},
      {'role': 'user', 'content': 'What next?'},
      {'role': 'system', 'content': 'Post-history instruction.'},
    ];
    const expected = [
      {
        'role': 'system',
        'content':
            'Main prompt.\n\nCharacter card.\n\nAuthor note.\n\nPost-history instruction.',
      },
      {'role': 'user', 'content': 'Hello'},
      {'role': 'assistant', 'content': 'Hi there!'},
      {'role': 'user', 'content': 'What next?'},
    ];
    final mock = _MockChutes(expectedMessages: expected);
    final reply = await mock.service.generateWithReasoning(input, _config);
    expect(reply.content, 'encrypted reply');
    expect(mock.invocations, 1);
  });

  test('HTTP 403 clears cached Chutes nonces and surfaces HTTP 403', () async {
    final mock = _MockChutes(responseMode: 'http_403_once');
    await expectLater(
      mock.service.generateWithReasoning(_messages, _config),
      throwsA(isA<ChutesE2eeSecurityException>().having(
        (error) => error.message,
        'message',
        'The Chutes request returned HTTP 403.',
      )),
    );
    expect(mock.instanceFetches, 1);
    final reply = await mock.service.generateWithReasoning(_messages, _config);
    expect(reply.content, 'encrypted reply');
    expect(mock.instanceFetches, 2);
  });

  test('distinguishes connection timeout from generic Chutes network error',
      () async {
    final mock = _MockChutes(responseMode: 'connection_timeout');
    await expectLater(
      mock.service.generateWithReasoning(_messages, _config),
      throwsA(isA<ChutesE2eeSecurityException>().having(
        (error) => error.code,
        'code',
        'chutes_connection_timeout',
      )),
    );
  });

  test('cancelling one lease does not cancel shared discovery', () async {
    final started = Completer<void>();
    final response = Completer<ResponseBody>();
    final (key, _) = _kem.generateKeyPair();
    final dio = Dio()
      ..httpClientAdapter = _Adapter((_, __) {
        started.complete();
        return response.future;
      });
    final pool = ChutesInstancePool(dio, DateTime.now);
    Future<ChutesInstanceLease> lease(CancelToken token) => pool.acquire(
          endpoint: chutesControlEndpoint,
          apiKey: 'test',
          chuteId: 'chute',
          cancelToken: token,
        );
    final cancelledToken = CancelToken();
    final checkedCancellation = expectLater(
      lease(cancelledToken),
      throwsA(isA<DioException>()
          .having((error) => error.type, 'type', DioExceptionType.cancel)),
    );
    await started.future;
    final survivingLease = lease(CancelToken());
    cancelledToken.cancel();
    await checkedCancellation;
    response.complete(_jsonResponse({
      'instances': [
        {
          'instance_id': 'instance',
          'e2e_pubkey': base64Encode(key),
          'nonces': ['usable-nonce'],
        },
      ],
    }));
    expect((await survivingLease).nonce, 'usable-nonce');
  });

  test('oversized Chutes discovery response is rejected before JSON decoding',
      () async {
    final dio = Dio()
      ..httpClientAdapter = _Adapter((_, __) async =>
          ResponseBody.fromBytes(Uint8List(1024 * 1024 + 1), 200));
    final pool = ChutesInstancePool(dio, DateTime.now);
    await expectLater(
      pool.acquire(
          endpoint: chutesControlEndpoint, apiKey: 'test', chuteId: 'chute'),
      throwsA(isA<FormatException>()
          .having((error) => error.message, 'message', contains('oversized'))),
    );
  });

  test('authenticates streamed chunks and completion', () async {
    final mock = _MockChutes();
    final chunks = await mock.service
        .generateStreamWithReasoning(_messages, _config)
        .toList();
    expect(chunks.map((chunk) => chunk.content).whereType<String>().join(),
        'encrypted reply');
    expect(chunks.map((chunk) => chunk.reasoning).whereType<String>().join(),
        'encrypted reasoning');
    expect(mock.service.chutesSecurityState.value.status,
        ChutesSecurityStatus.verified);
  });

  for (final mode in [
    'plaintext',
    'bad_tag',
    'missing_done',
    'replayed_frame'
  ]) {
    test('fails closed on invalid streaming mode $mode', () async {
      final mock = _MockChutes(responseMode: mode);
      await expectLater(
        mock.service.generateStreamWithReasoning(_messages, _config).toList(),
        throwsA(isA<ChutesE2eeSecurityException>().having(
          (error) => error.code,
          'code',
          mode == 'bad_tag' ? 'authentication_failed' : 'invalid_response',
        )),
      );
      expect(mock.service.chutesSecurityState.value.status,
          ChutesSecurityStatus.failed);
    });
  }

  test('a bad attestation or non-confidential model never invokes inference',
      () async {
    final mock = _MockChutes();
    final service = LLMService(dio: mock.dio);
    await expectLater(
      service.generate(_messages, _config),
      throwsA(isA<ChutesE2eeSecurityException>().having(
        (error) => error.code,
        'code',
        'untrusted_td_quote',
      )),
    );
    await expectLater(
      service.generate(_messages, _config.copyWith(model: 'plaintext')),
      throwsA(isA<ChutesE2eeSecurityException>().having(
        (error) => error.code,
        'code',
        'chutes_model_not_tee',
      )),
    );
    expect(mock.invocations, 0);
  });

  test('a changed measurement pin blocks invocation before encryption',
      () async {
    final mock = _MockChutes(pinStatus: VeniceTofuPinStatus.changed);
    await expectLater(
      mock.service.generate(_messages, _config),
      throwsA(isA<ChutesE2eeSecurityException>().having(
        (error) => error.code,
        'code',
        'enclave_code_changed',
      )),
    );
    expect(mock.invocations, 0);
    expect(mock.service.chutesSecurityState.value.attestation?.pin.status,
        VeniceTofuPinStatus.changed);
  });

  test('validates text inputs before any Chutes network calls', () async {
    final mock = _MockChutes();
    await expectLater(
      mock.service.generate([
        {'role': 'tool', 'content': 'unsupported'}
      ], _config),
      throwsA(isA<ChutesE2eeSecurityException>()),
    );
    expect(mock.networkCalls, 0);
  });

  final key = Platform.environment['CHUTES_API_KEY'];
  final runLive = key != null &&
      key.isNotEmpty &&
      Platform.environment['CHUTES_E2EE_LIVE'] == '1';
  final skipLive =
      runLive ? false : 'Set CHUTES_E2EE_LIVE=1 and CHUTES_API_KEY.';
  const liveTimeout = Timeout(Duration(seconds: 90));

  Future<LLMConfig> liveConfig(LLMService service) async {
    final config = _config.copyWith(apiKey: key!, maxTokens: 256);
    final models = await service.getAvailableModels(config);
    expect(models, isNotEmpty,
        reason: 'The Chutes account needs an available confidential model.');
    final model = Platform.environment['CHUTES_E2EE_MODEL'] ?? models.first;
    expect(models, contains(model),
        reason: 'The chosen model must advertise confidential compute.');
    return config.copyWith(model: model);
  }

  for (final stream in [false, true]) {
    final mode = stream ? 'streaming' : 'non-streaming';
    test('live Chutes encrypted $mode chat', () async {
      final service = LLMService();
      final selected = await liveConfig(service);
      const prompt = [
        {'role': 'user', 'content': 'Reply with the word hello.'}
      ];
      final response = stream
          ? await service.generateStream(prompt, selected).join()
          : await service.generate(prompt, selected);
      expect(response, isNotEmpty);
      expect(service.chutesSecurityState.value.status,
          ChutesSecurityStatus.verified);
    }, skip: skipLive, timeout: liveTimeout);
  }

  test('live Chutes verifies NVIDIA GPU evidence', () async {
    final service = LLMService();
    final selected = await liveConfig(service);
    await service.verifyChutesEnclave(selected);
    expect(service.chutesSecurityState.value.status,
        ChutesSecurityStatus.attested);
    expect(
        service.chutesSecurityState.value.attestation?.gpuEvidence, isNotNull);
    await service.verifyChutesGpu();
    final gpu = service.chutesSecurityState.value.gpu;
    expect(gpu?.signatureVerified, isTrue);
    expect(gpu?.nonceMatched, isTrue);
    expect(gpu?.overallResult, isTrue);
    expect(gpu?.verified, isTrue);
  }, skip: skipLive, timeout: liveTimeout);
}

ResponseBody _jsonResponse(Object value) => ResponseBody.fromString(
      jsonEncode(value),
      200,
      headers: {
        'content-type': ['application/json']
      },
    );

class _Adapter implements HttpClientAdapter {
  final Future<ResponseBody> Function(RequestOptions, Stream<Uint8List>?)
      onRequest;

  _Adapter(this.onRequest);

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) =>
      onRequest(options, requestStream);

  @override
  void close({bool force = false}) {}
}

class _MockChutes {
  final Dio dio = Dio();
  final String responseMode;
  final VeniceTofuPinStatus pinStatus;
  final List<Map<String, dynamic>> expectedMessages;
  final (Uint8List, Uint8List) _instanceKeys = _kem.generateKeyPair();
  final _aead = Chacha20.poly1305Aead();
  late final LLMService service = LLMService(
    dio: dio,
    chutesTeeService: _VerifiedEnclave(dio, pinStatus),
  );
  int networkCalls = 0;
  int instanceFetches = 0;
  int invocations = 0;

  _MockChutes({
    this.responseMode = 'valid',
    this.pinStatus = VeniceTofuPinStatus.matched,
    this.expectedMessages = _messages,
  }) {
    dio.httpClientAdapter = _Adapter(_respond);
  }

  Future<ResponseBody> _respond(
      RequestOptions request, Stream<Uint8List>? stream) async {
    networkCalls++;
    expect(request.followRedirects, isFalse);
    if (request.uri.path == '/v1/models') {
      expect(request.uri.host, 'llm.chutes.ai');
      return _jsonResponse({
        'data': [
          {'id': _model, 'chute_id': 'chute', 'confidential_compute': true},
          {
            'id': 'plaintext',
            'chute_id': 'plain',
            'confidential_compute': false
          },
        ]
      });
    }
    expect(request.uri.host, 'api.chutes.ai');
    if (request.uri.path == '/e2e/instances/chute') {
      instanceFetches++;
      return _jsonResponse({
        'instances': [
          {
            'instance_id': 'instance',
            'e2e_pubkey': base64Encode(_instanceKeys.$1),
            'nonces': ['nonce-$networkCalls-a', 'nonce-$networkCalls-b'],
          }
        ]
      });
    }
    if (request.uri.path == '/instances/instance/evidence') {
      expect(request.uri.queryParameters['nonce'],
          matches(RegExp(r'^[a-f0-9]{64}$')));
      return _jsonResponse({'tee_type': 'tdx', 'quote': 'not-a-valid-quote'});
    }

    expect(request.uri.path, '/e2e/invoke');
    invocations++;
    expect(request.receiveTimeout, const Duration(minutes: 3));
    if (responseMode == 'receive_timeout') {
      throw DioException.receiveTimeout(
        timeout: request.receiveTimeout!,
        requestOptions: request,
      );
    }
    if (responseMode == 'connection_timeout') {
      throw DioException.connectionTimeout(
        timeout: const Duration(seconds: 10),
        requestOptions: request,
      );
    }
    if (responseMode == 'http_403_once' && invocations == 1) {
      return ResponseBody.fromString(
        '{"detail":"Invalid, expired, or already-used nonce"}',
        403,
        headers: {
          Headers.contentTypeHeader: ['application/json'],
        },
      );
    }
    expect(request.headers['X-Chute-Id'], 'chute');
    expect(request.headers['X-Instance-Id'], 'instance');
    expect(request.headers['X-E2E-Nonce'], startsWith('nonce-'));
    expect(request.headers['X-E2E-Path'], '/v1/chat/completions');
    expect(request.contentType, 'application/octet-stream');
    expect(request.headers.values, contains('Bearer cpk_unit_test'));

    final builder = BytesBuilder();
    await for (final bytes in stream!) {
      builder.add(bytes);
    }
    final body = builder.takeBytes();
    expect(latin1.decode(body),
        isNot(contains('Synthetic confidential test input')));
    final kemCiphertext = body.sublist(0, 1088);
    final key = await _derive(
      _kem.decapsulate(_instanceKeys.$2, kemCiphertext),
      kemCiphertext,
      'e2e-req-v1',
    );
    final decoded = await _aead.decrypt(
      SecretBox(body.sublist(1100, body.length - 16),
          nonce: body.sublist(1088, 1100),
          mac: Mac(body.sublist(body.length - 16))),
      secretKey: key,
    );
    final payload =
        jsonDecode(utf8.decode(gzip.decode(decoded))) as Map<String, dynamic>;
    expect(payload['messages'], expectedMessages);
    expect(payload['model'], _model);
    final streaming = request.headers['X-E2E-Stream'] == 'true';
    expect(payload['stream'], streaming);
    final (responseCiphertext, responseSecret) =
        _kem.encapsulate(base64Decode(payload['e2e_response_pk'] as String));
    final responseKey = await _derive(
      responseSecret,
      responseCiphertext,
      streaming ? 'e2e-stream-v1' : 'e2e-resp-v1',
    );

    if (!streaming) {
      final box = await _aead.encrypt(
          gzip.encode(utf8.encode(jsonEncode({
            'choices': [
              {
                'message': {
                  'content': 'encrypted reply',
                  'reasoning_content': 'encrypted reasoning'
                },
              }
            ],
          }))),
          secretKey: responseKey);
      return ResponseBody.fromBytes(
        [
          ...responseCiphertext,
          ...box.nonce,
          ...box.cipherText,
          ...box.mac.bytes
        ],
        200,
      );
    }

    if (responseMode == 'plaintext') {
      return ResponseBody.fromString(
          'data: {"choices":[{"delta":{"content":"plaintext"}}]}\n\n', 200);
    }
    final frames = <String>[];
    void event(Map<String, dynamic> json) =>
        frames.add('data: ${jsonEncode(json)}\n\n');
    Future<void> encryptLine(String inner, {bool tamper = false}) async {
      final box =
          await _aead.encrypt(utf8.encode(inner), secretKey: responseKey);
      final bytes = [...box.nonce, ...box.cipherText, ...box.mac.bytes];
      if (tamper) bytes[bytes.length - 1] ^= 1;
      event({'e2e': base64Encode(bytes)});
    }

    Future<void> encryptedEvent(Map<String, dynamic> json,
            {bool tamper = false}) =>
        encryptLine('data: ${jsonEncode(json)}', tamper: tamper);

    event({'e2e_init': base64Encode(responseCiphertext)});
    await encryptLine(': keep-alive\r\n\r\n');
    await encryptLine('\r\n');
    await encryptedEvent(
      {
        'choices': [
          {
            'delta': {
              'content': 'encrypted reply',
              'reasoning_content': 'encrypted reasoning'
            }
          }
        ]
      },
      tamper: responseMode == 'bad_tag',
    );
    if (responseMode == 'replayed_frame') frames.add(frames.last);
    await encryptedEvent({
      'choices': [
        {'delta': <String, dynamic>{}, 'finish_reason': 'stop'}
      ]
    });
    event({
      'usage': {'completion_tokens': 2}
    });
    if (responseMode != 'missing_done') frames.add('data: [DONE]\n\n');
    final bytes = utf8.encode(frames.join());
    return ResponseBody(
      Stream.fromIterable([
        for (var i = 0; i < bytes.length; i += 19)
          Uint8List.sublistView(bytes, i, (i + 19).clamp(0, bytes.length)),
      ]),
      200,
    );
  }
}

Future<SecretKey> _derive(
        List<int> secret, List<int> ciphertext, String purpose) =>
    Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: SecretKey(secret),
      nonce: ciphertext.sublist(0, 16),
      info: ascii.encode(purpose),
    );

class _VerifiedEnclave extends ChutesTeeService {
  final VeniceTofuPinStatus pinStatus;

  _VerifiedEnclave(Dio dio, this.pinStatus)
      : super(dio, MemoryIntelCrlStore(), MemoryVeniceTofuPinStore(),
            DateTime.now);

  @override
  Future<ChutesAttestation> attest({
    required ChutesEndpoints endpoints,
    required String apiKey,
    required ChutesModelCapabilities model,
    required ChutesInstanceLease lease,
    CancelToken? cancelToken,
  }) async {
    final now = DateTime.now();
    const quote = ParsedTdxQuote(
      version: 4,
      attestationKeyType: 2,
      teeType: 0x81,
      teeTcbSvn: '',
      mrSeam: '',
      mrSignerSeam: '',
      seamAttributes: '',
      tdAttributes: '',
      xfam: '',
      mrtd: '',
      mrConfigId: '',
      mrOwner: '',
      mrOwnerConfig: '',
      rtmr0: '',
      rtmr1: '',
      rtmr2: '',
      rtmr3: '',
      reportData: '',
    );
    return ChutesAttestation(
      endpoint: endpoints.control,
      modelId: model.id,
      chuteId: model.chuteId,
      instanceId: lease.instanceId,
      quote: quote,
      checkedAt: now,
      crlNextUpdate: now.add(const Duration(minutes: 1)),
      gpuEvidence: null,
      pin: VeniceTofuCheckResult(
        status: pinStatus,
        pinned: null,
        observed: VeniceEnclaveMeasurements.fromParsedQuote(quote),
      ),
    );
  }
}
