import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/domain/models/chutes_e2ee.dart';
import 'package:native_tavern/domain/models/tee_attestation.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart'
    show VeniceAttestationPinPolicy, VeniceEnclaveMeasurements;
import 'package:native_tavern/domain/services/tee/intel_crl_service.dart';
import 'package:native_tavern/domain/services/tee/intel_tdx_quote_verifier.dart';
import 'package:native_tavern/domain/services/tee/tee_attestation_crypto.dart';
import 'package:native_tavern/domain/services/tee/tee_http.dart';
import 'package:native_tavern/domain/services/venice/venice_tofu_pin_store.dart';

import 'chutes_instance_pool.dart';

const chutesControlEndpoint = 'https://api.chutes.ai';
const chutesCatalogEndpoint = 'https://llm.chutes.ai/v1';
const chutesTofuStorageKey = 'vault_chutes_tofu_measurement_pins';

class ChutesEndpoints {
  final String control;
  final String catalog;

  ChutesEndpoints._(this.control, this.catalog);

  factory ChutesEndpoints(String address) {
    final control = _httpsBase(address);
    final catalog = control == chutesControlEndpoint
        ? chutesCatalogEndpoint
        : '$control/v1';
    return ChutesEndpoints._(control, _httpsBase(catalog));
  }

  static String _httpsBase(String address) {
    final normalized = address.trim().replaceFirst(RegExp(r'/+$'), '');
    final uri = Uri.tryParse(normalized);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.hasQuery ||
        uri.hasFragment ||
        uri.userInfo.isNotEmpty ||
        !EndpointSecurityPolicy.validateApiEndpointString(normalized).allowed) {
      throw const ChutesE2eeSecurityException(
        'invalid_endpoint',
        'Chutes requires a valid HTTPS API base URL.',
      );
    }
    return uri.toString();
  }
}

class ChutesTeeService {
  final Dio _dio;
  final IntelCrlStore _crlStore;
  final VeniceTofuPinStore _pinStore;
  final DateTime Function() _now;

  ChutesTeeService(this._dio, this._crlStore, this._pinStore, this._now);

  Future<List<ChutesModelCapabilities>> models(
    ChutesEndpoints endpoints,
    String apiKey, {
    CancelToken? cancelToken,
  }) async {
    final response = await getTeeJson(
      _dio,
      '${endpoints.catalog}/models',
      maxBytes: 4 * 1024 * 1024,
      headers: chutesAuthHeaders(apiKey),
      cancelToken: cancelToken,
    );
    final rawModels =
        response is Map<String, dynamic> ? response['data'] : null;
    if (rawModels is! List<dynamic>) {
      throw const ChutesE2eeSecurityException(
        'invalid_catalog',
        'Chutes returned an invalid model catalog.',
      );
    }
    final occurrences = <String, int>{};
    final confidential = <ChutesModelCapabilities>[];
    for (final raw in rawModels.whereType<Map<String, dynamic>>()) {
      final id = raw['id'];
      final chute = raw['chute_id'];
      final contextLength = raw['context_length'];
      if (id is! String || id.isEmpty) continue;
      occurrences.update(id, (count) => count + 1, ifAbsent: () => 1);
      if (raw['confidential_compute'] == true && isChutesRoutingId(chute)) {
        confidential.add(ChutesModelCapabilities(
          id,
          chute as String,
          contextLength is int && contextLength > 0 ? contextLength : null,
        ));
      }
    }
    return confidential.where((model) => occurrences[model.id] == 1).toList();
  }

  static Uint8List reportDataDigest(String nonceHex, String publicKeyBase64) =>
      TeeAttestationCrypto.sha256Bytes(
        Uint8List.fromList(utf8.encode(nonceHex + publicKeyBase64)),
      );

  static bool bindsReportData(String reportDataHex, Uint8List digest) {
    final reported = TeeAttestationCrypto.parseHex(reportDataHex);
    return reported != null &&
        reported.length == 64 &&
        TeeAttestationCrypto.constantTimeEquals(
          Uint8List.sublistView(reported, 0, 32),
          digest,
        );
  }

  Future<ChutesAttestation> attest({
    required ChutesEndpoints endpoints,
    required String apiKey,
    required ChutesModelCapabilities model,
    required ChutesInstanceLease lease,
    CancelToken? cancelToken,
  }) async {
    final random = Random.secure();
    final nonce = TeeAttestationCrypto.bytesToHex(
      Uint8List.fromList(List<int>.generate(32, (_) => random.nextInt(256))),
    );
    final checkedAt = _now();
    final response = await getTeeJson(
      _dio,
      '${endpoints.control}/instances/${lease.instanceId}/evidence',
      maxBytes: 2 * 1024 * 1024,
      queryParameters: {'nonce': nonce},
      headers: chutesAuthHeaders(apiKey),
      cancelToken: cancelToken,
    );
    final evidence = response is Map<String, dynamic> ? response : null;
    final rawQuote = evidence?['quote'];
    final id = evidence?['instance_id'];
    final teeType = evidence?['tee_type'];
    if ((teeType != null && teeType != 'tdx') ||
        (id != null && id != '' && id != lease.instanceId) ||
        rawQuote is! String ||
        rawQuote.length > 128 * 1024) {
      throw const ChutesE2eeSecurityException(
        'invalid_attestation',
        'Chutes returned invalid Intel TDX evidence for the selected instance.',
      );
    }

    final quote = IntelTdxQuoteVerifier.parseTdxQuote(
      rawQuote,
      verificationTime: checkedAt,
    );
    if (quote == null ||
        quote.isDebugMode ||
        quote.qeDebugMode != false ||
        quote.certDataType != IntelTdxQuoteVerifier.qeReportCertDataType ||
        quote.tdxQuoteSignatureVerified != true ||
        quote.qeReportBindingVerified != true ||
        quote.qeReportSignatureVerified != true ||
        quote.pckCertChainVerified != true ||
        quote.pckChainCrlInfo == null ||
        quote.qeMrSigner != VeniceAttestationPinPolicy.intelTdxQeMrSigner ||
        quote.qeIsvProdId != VeniceAttestationPinPolicy.intelTdxQeIsvProdId ||
        (quote.qeIsvSvn ?? 0) <
            VeniceAttestationPinPolicy.intelTdxQeMinIsvSvn) {
      throw const ChutesE2eeSecurityException(
        'untrusted_td_quote',
        'Chutes Intel TDX quote or its certificate chain failed verification.',
      );
    }
    final expectedReportData = reportDataDigest(nonce, lease.publicKeyBase64);
    if (!bindsReportData(quote.reportData, expectedReportData)) {
      throw const ChutesE2eeSecurityException(
        'report_data_mismatch',
        'Chutes attestation did not bind the selected instance key and challenge.',
      );
    }

    final crl = await IntelCrlService.verifyPckChainRevocation(
      _dio,
      chainInfo: quote.pckChainCrlInfo!,
      store: _crlStore,
      verificationTime: checkedAt,
    );
    final completedAt = _now();
    final nextUpdate = crl.nextUpdate;
    if (!crl.passed || nextUpdate == null || !nextUpdate.isAfter(completedAt)) {
      throw const ChutesE2eeSecurityException(
        'intel_crl_failed',
        'Chutes Intel PCK certificate revocation verification failed.',
      );
    }
    if (completedAt.isBefore(checkedAt) ||
        completedAt.difference(checkedAt) >= const Duration(seconds: 60)) {
      throw const ChutesE2eeSecurityException(
        'stale_attestation',
        'Chutes enclave attestation expired before verification completed.',
      );
    }
    if (cancelToken?.cancelError case final error?) throw error;

    // Chutes replicas can vary in RTMR0, RTMR2, and RTMR3. Keep the full
    // quote for inspection and persist only the two workload registers.
    final pin = await _pinStore.verifyOrPin(
      apiUrl: endpoints.control,
      modelId: model.id,
      observed: VeniceEnclaveMeasurements(
        mrtd: quote.mrtd,
        rtmr0: '',
        rtmr1: quote.rtmr1,
        rtmr2: '',
        rtmr3: '',
      ),
      now: completedAt,
    );
    return ChutesAttestation(
      endpoint: endpoints.control,
      modelId: model.id,
      chuteId: model.chuteId,
      instanceId: lease.instanceId,
      quote: quote,
      checkedAt: checkedAt,
      crlNextUpdate: nextUpdate,
      gpuEvidence: _gpuEvidence(evidence?['gpu_evidence'], expectedReportData),
      pin: pin,
    );
  }

  Future<void> acceptPin(
      ChutesEndpoints endpoints, ChutesAttestation attestation) async {
    await _pinStore.acceptNewMeasurements(
      apiUrl: endpoints.control,
      modelId: attestation.modelId,
      observed: attestation.pin.observed,
      now: _now(),
    );
  }

  static NvidiaPayload? _gpuEvidence(Object? raw, Uint8List digest) {
    if (raw is! List<dynamic> || raw.isEmpty) return null;
    final records = <NvidiaEvidence>[];
    for (final item in raw) {
      if (item is! Map<String, dynamic>) return null;
      final record = NvidiaEvidence.fromJson(item);
      if (record.arch.isEmpty ||
          record.certificate.isEmpty ||
          record.evidence.isEmpty ||
          (records.isNotEmpty && records.first.arch != record.arch)) {
        return null;
      }
      records.add(record);
    }
    return NvidiaPayload(
      nonce: TeeAttestationCrypto.bytesToHex(digest),
      evidenceList: List.unmodifiable(records),
      arch: records.first.arch,
    );
  }
}
