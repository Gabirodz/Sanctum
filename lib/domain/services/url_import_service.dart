import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/data/models/character.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/import_service.dart';

enum UrlSource {
  nativeTavern,
  chub,
  janitorAI,
  pygmalion,
  risurealm,
  aiCharacterCards,
  directPng,
  directJson,
  unknown,
}

class UrlImportResult {
  final Character character;
  final UrlSource source;
  final String sourceUrl;

  UrlImportResult({
    required this.character,
    required this.source,
    required this.sourceUrl,
  });
}

class UrlImportService {
  /// Hard streaming byte cap for downloaded PNG/card images (S25).
  static const int maxPngBytes = 20 * 1024 * 1024; // 20 MiB

  /// Hard streaming byte cap for downloaded JSON/HTML metadata (S25).
  static const int maxJsonBytes = 8 * 1024 * 1024; // 8 MiB

  static const Duration _defaultTimeout = Duration(seconds: 30);

  final ImportService _importService;
  final Dio? _customDio;
  final HttpClient? _httpClient;
  final ExternalCallAuditRepository _auditRepository;
  final Future<List<InternetAddress>> Function(String host)? _dnsLookup;
  final int _maxPngBytes;
  final int _maxJsonBytes;

  UrlImportService(
    this._importService, {
    Dio? dio,
    HttpClient? httpClient,
    ExternalCallAuditRepository auditRepository =
        const NoopExternalCallAuditRepository(),
    Future<List<InternetAddress>> Function(String host)? dnsLookup,
    int maxPngBytes = UrlImportService.maxPngBytes,
    int maxJsonBytes = UrlImportService.maxJsonBytes,
  })  : _customDio = dio,
        _httpClient = httpClient,
        _auditRepository = auditRepository,
        _dnsLookup = dnsLookup,
        _maxPngBytes = maxPngBytes,
        _maxJsonBytes = maxJsonBytes {
    if (_customDio != null) {
      _customDio.interceptors.add(ExternalCallAuditInterceptor(
        repository: auditRepository,
        capabilityId: 'characterImport',
        classifyData: (request) => const {
          ExternalDataType.metadata,
          ExternalDataType.characterCard,
        },
      ));
    }
  }

  static bool _hostMatchesDomain(String host, String domain) {
    return host == domain || host.endsWith('.$domain');
  }

  UrlSource identifySource(String url) {
    final uri = Uri.tryParse(url.trim());
    if (uri == null || uri.host.isEmpty) return UrlSource.unknown;

    final host = uri.host.toLowerCase();
    final path = uri.path.toLowerCase();

    if (_hostMatchesDomain(host, 'nativetavern.com')) {
      return UrlSource.nativeTavern;
    }
    if (_hostMatchesDomain(host, 'chub.ai') ||
        _hostMatchesDomain(host, 'characterhub.org')) {
      return UrlSource.chub;
    }
    if (_hostMatchesDomain(host, 'janitorai.com') ||
        _hostMatchesDomain(host, 'janitor.ai') ||
        _hostMatchesDomain(host, 'jannyai.com')) {
      return UrlSource.janitorAI;
    }
    if (_hostMatchesDomain(host, 'pygmalion.chat')) {
      return UrlSource.pygmalion;
    }
    if (_hostMatchesDomain(host, 'risuai.net') ||
        _hostMatchesDomain(host, 'risurealm.com') ||
        host.contains('risurealm')) {
      return UrlSource.risurealm;
    }
    if (_hostMatchesDomain(host, 'aicharactercards.com')) {
      return UrlSource.aiCharacterCards;
    }

    if (path.endsWith('.png') || path.endsWith('.webp')) {
      return UrlSource.directPng;
    }
    if (path.endsWith('.json')) {
      return UrlSource.directJson;
    }

    return UrlSource.unknown;
  }

  String getSourceDisplayName(UrlSource source) {
    switch (source) {
      case UrlSource.nativeTavern:
        return 'NativeTavern';
      case UrlSource.chub:
        return 'Chub.ai';
      case UrlSource.janitorAI:
        return 'JanitorAI';
      case UrlSource.pygmalion:
        return 'Pygmalion Chat';
      case UrlSource.risurealm:
        return 'RisuRealm';
      case UrlSource.aiCharacterCards:
        return 'AI Character Cards';
      case UrlSource.directPng:
        return 'PNG Link';
      case UrlSource.directJson:
        return 'JSON Link';
      case UrlSource.unknown:
        return 'Unknown';
    }
  }

  /// Parses [rawUrl] and enforces public `https://` scheme, host, and DNS
  /// non-private-IP checks BEFORE any network request (S25).
  Future<Uri> _validatePublicHttpsUrl(String rawUrl) async {
    final trimmed = rawUrl.trim();
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      throw const UnsafeRemoteUrlException(
        'Enter a valid public https:// URL.',
      );
    }
    await EndpointSecurityPolicy.assertPublicHttpsDestination(
      uri,
      dnsLookup: _dnsLookup,
    );
    return uri;
  }

  /// Fetches a public `https://` URL with strict SSRF/DNS checks, no redirects
  /// (`followRedirects = false`), and a hard streaming [maxBytes] cap (S25).
  Future<({Uint8List bytes, String? contentType, int statusCode})>
      _getPublicHttpsBytes(
    Uri uri, {
    required int maxBytes,
    Map<String, String>? headers,
  }) async {
    final mergedHeaders = <String, String>{
      'User-Agent': 'NativeTavern/1.0',
      if (headers != null) ...headers,
    };

    if (_customDio != null) {
      await EndpointSecurityPolicy.assertPublicHttpsDestination(
        uri,
        dnsLookup: _dnsLookup,
      );
      return _sendDioStreamed(
        method: 'GET',
        uri: uri,
        maxBytes: maxBytes,
        headers: mergedHeaders,
      );
    }

    final startedAt = DateTime.now().toUtc();
    try {
      final result = await EndpointSecurityPolicy.fetchPublicHttpsBytes(
        uri,
        maxBytes: maxBytes,
        timeout: _defaultTimeout,
        headers: mergedHeaders,
        httpClient: _httpClient,
        dnsLookup: _dnsLookup,
      );
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        outcome: result.statusCode >= 200 && result.statusCode < 300
            ? ExternalCallOutcome.succeeded
            : ExternalCallOutcome.failed,
        statusCode: result.statusCode,
      );
      return result;
    } on UnsafeRemoteUrlException {
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        outcome: ExternalCallOutcome.cancelled,
      );
      rethrow;
    } catch (_) {
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        outcome: ExternalCallOutcome.failed,
      );
      rethrow;
    }
  }

  /// Sends a JSON POST to a public `https://` endpoint with strict SSRF/DNS
  /// checks, no redirects, and a hard streaming [maxBytes] cap (S25).
  Future<({Uint8List bytes, String? contentType, int statusCode})>
      _postPublicHttpsJson(
    Uri uri, {
    required Map<String, dynamic> body,
    required int maxBytes,
    Map<String, String>? headers,
  }) async {
    final mergedHeaders = <String, String>{
      'User-Agent': 'NativeTavern/1.0',
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      if (headers != null) ...headers,
    };

    await EndpointSecurityPolicy.assertPublicHttpsDestination(
      uri,
      dnsLookup: _dnsLookup,
    );

    if (_customDio != null) {
      return _sendDioStreamed(
        method: 'POST',
        uri: uri,
        body: body,
        maxBytes: maxBytes,
        headers: mergedHeaders,
      );
    }

    final startedAt = DateTime.now().toUtc();
    final ownsClient = _httpClient == null;
    final client = _httpClient ??
        (HttpClient()
          ..connectionTimeout = _defaultTimeout
          ..idleTimeout = const Duration(seconds: 10));
    try {
      final request = await client.postUrl(uri).timeout(_defaultTimeout);
      request.followRedirects = false;
      request.maxRedirects = 0;
      mergedHeaders.forEach((key, value) => request.headers.set(key, value));
      final encoded = utf8.encode(jsonEncode(body));
      request.contentLength = encoded.length;
      request.add(encoded);

      final response = await request.close().timeout(_defaultTimeout);
      if (response.statusCode >= 300 && response.statusCode < 400) {
        await response.drain<void>();
        _recordAudit(
          uri: uri,
          startedAt: startedAt,
          outcome: ExternalCallOutcome.failed,
          statusCode: response.statusCode,
        );
        throw UnsafeRemoteUrlException(
          'Redirects are blocked for URL imports (HTTP ${response.statusCode}).',
        );
      }

      if (response.contentLength > maxBytes) {
        await response.drain<void>();
        _recordAudit(
          uri: uri,
          startedAt: startedAt,
          outcome: ExternalCallOutcome.failed,
          statusCode: response.statusCode,
        );
        throw UnsafeRemoteUrlException(
          'Remote response exceeds maximum allowed size ($maxBytes bytes).',
        );
      }

      final builder = BytesBuilder(copy: false);
      var totalBytes = 0;
      await for (final chunk in response.timeout(_defaultTimeout)) {
        totalBytes += chunk.length;
        if (totalBytes > maxBytes) {
          _recordAudit(
            uri: uri,
            startedAt: startedAt,
            outcome: ExternalCallOutcome.failed,
            statusCode: response.statusCode,
          );
          throw UnsafeRemoteUrlException(
            'Remote response exceeded maximum allowed size ($maxBytes bytes).',
          );
        }
        builder.add(chunk);
      }
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        outcome: response.statusCode >= 200 && response.statusCode < 300
            ? ExternalCallOutcome.succeeded
            : ExternalCallOutcome.failed,
        statusCode: response.statusCode,
      );
      return (
        bytes: builder.takeBytes(),
        contentType: response.headers.contentType?.mimeType,
        statusCode: response.statusCode,
      );
    } on UnsafeRemoteUrlException {
      rethrow;
    } catch (_) {
      _recordAudit(
        uri: uri,
        startedAt: startedAt,
        outcome: ExternalCallOutcome.failed,
      );
      rethrow;
    } finally {
      if (ownsClient) {
        client.close(force: true);
      }
    }
  }

  Future<({Uint8List bytes, String? contentType, int statusCode})>
      _sendDioStreamed({
    required String method,
    required Uri uri,
    Object? body,
    required int maxBytes,
    required Map<String, String> headers,
  }) async {
    final response = await _customDio!.request<ResponseBody>(
      uri.toString(),
      data: body,
      options: Options(
        method: method,
        headers: headers,
        responseType: ResponseType.stream,
        followRedirects: false,
        maxRedirects: 0,
        validateStatus: (status) => status != null && status < 500,
      ),
    );
    final statusCode = response.statusCode ?? 0;
    final responseBody = response.data;
    if (statusCode >= 300 && statusCode < 400) {
      if (responseBody != null) {
        await responseBody.stream.drain<void>();
      }
      throw UnsafeRemoteUrlException(
        'Redirects are blocked for URL imports (HTTP $statusCode).',
      );
    }

    final contentLengthHeader =
        response.headers.value(Headers.contentLengthHeader);
    final declaredLength =
        contentLengthHeader != null ? int.tryParse(contentLengthHeader) : null;
    if (declaredLength != null && declaredLength > maxBytes) {
      if (responseBody != null) {
        await responseBody.stream.drain<void>();
      }
      throw UnsafeRemoteUrlException(
        'Remote response exceeds maximum allowed size ($maxBytes bytes).',
      );
    }

    final builder = BytesBuilder(copy: false);
    if (responseBody != null) {
      var totalBytes = 0;
      await for (final chunk in responseBody.stream) {
        totalBytes += chunk.length;
        if (totalBytes > maxBytes) {
          throw UnsafeRemoteUrlException(
            'Remote response exceeded maximum allowed size ($maxBytes bytes).',
          );
        }
        builder.add(chunk);
      }
    }
    return (
      bytes: builder.takeBytes(),
      contentType: response.headers.value('content-type'),
      statusCode: statusCode,
    );
  }

  void _recordAudit({
    required Uri uri,
    required DateTime startedAt,
    required ExternalCallOutcome outcome,
    int? statusCode,
  }) {
    final now = DateTime.now().toUtc();
    final duration =
        now.difference(startedAt).inMilliseconds.clamp(0, 1 << 31);
    final record = ExternalCallAuditRecord.forRequest(
      requestUri: uri,
      capabilityId: 'characterImport',
      dataTypes: const {
        ExternalDataType.metadata,
        ExternalDataType.characterCard,
      },
      outcome: outcome,
      costAttribution: ExternalCostAttribution.noExternalCharge,
      statusCode: statusCode,
      durationMilliseconds: duration,
      timestamp: now,
    );
    unawaited(_auditRepository.record(record).catchError((_) {}));
  }

  static bool _isSafePathSegment(String segment) {
    return segment.isNotEmpty &&
        segment != '.' &&
        segment != '..' &&
        !segment.contains('/') &&
        !segment.contains('\\') &&
        !segment.contains('?');
  }

  Future<UrlImportResult> importFromUrl(String url) async {
    // S25: Validate scheme (https:// only), reject local/private hosts, and
    // verify DNS resolution points exclusively to public IPs before dispatching.
    final validatedUri = await _validatePublicHttpsUrl(url);
    final normalizedUrl = validatedUri.toString();
    final source = identifySource(normalizedUrl);

    switch (source) {
      case UrlSource.nativeTavern:
        return await _importFromNativeTavern(validatedUri, normalizedUrl);
      case UrlSource.chub:
        return await _importFromChub(validatedUri, normalizedUrl);
      case UrlSource.janitorAI:
        return await _importFromJanitorAI(normalizedUrl);
      case UrlSource.pygmalion:
        return await _importFromPygmalion(validatedUri, normalizedUrl);
      case UrlSource.risurealm:
        return await _importFromRisurealm(validatedUri, normalizedUrl);
      case UrlSource.aiCharacterCards:
        return await _importFromAICharacterCards(validatedUri, normalizedUrl);
      case UrlSource.directPng:
        return await _importFromDirectPng(validatedUri, normalizedUrl);
      case UrlSource.directJson:
        return await _importFromDirectJson(validatedUri, normalizedUrl);
      case UrlSource.unknown:
        return await _importFromUnknownUrl(validatedUri, normalizedUrl);
    }
  }

  /// NativeTavern: Auto-detect format from community URL
  /// URL format: https://nativetavern.com/characters/{id} or direct file links
  Future<UrlImportResult> _importFromNativeTavern(
    Uri uri,
    String url,
  ) async {
    try {
      final response = await _getPublicHttpsBytes(
        uri,
        maxBytes: _maxPngBytes,
      );

      if (response.statusCode == 404) {
        throw Exception('Character not found on NativeTavern');
      }
      if (response.statusCode == 200) {
        final bytes = response.bytes;
        final contentType = response.contentType ?? '';

        if (contentType.contains('image/png') || _isPngBytes(bytes)) {
          final character = await _importService.importFromPngBytes(bytes);
          return UrlImportResult(
            character: character,
            source: UrlSource.nativeTavern,
            sourceUrl: url,
          );
        }

        if (bytes.length > _maxJsonBytes) {
          throw UnsafeRemoteUrlException(
            'Remote JSON response exceeds maximum allowed size ($_maxJsonBytes bytes).',
          );
        }
        final jsonStr = utf8.decode(bytes);
        final character = await _importService.importFromJson(jsonStr);
        return UrlImportResult(
          character: character,
          source: UrlSource.nativeTavern,
          sourceUrl: url,
        );
      }
      throw Exception('NativeTavern returned status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      if (e.response?.statusCode == 404) {
        throw Exception('Character not found on NativeTavern');
      }
      throw Exception('Failed to download from NativeTavern: ${e.message}');
    }
  }

  /// Chub.ai: GET metadata to find avatar PNG URL, then download the PNG
  /// which contains embedded character card data.
  /// URL format: https://chub.ai/characters/{author}/{name}
  Future<UrlImportResult> _importFromChub(Uri uri, String url) async {
    final pathSegments = uri.pathSegments;

    String? author;
    String? name;
    for (int i = 0; i < pathSegments.length - 1; i++) {
      if (pathSegments[i] == 'characters' && i + 2 < pathSegments.length) {
        author = pathSegments[i + 1];
        name = pathSegments[i + 2];
        break;
      }
    }

    if (author == null ||
        name == null ||
        !_isSafePathSegment(author) ||
        !_isSafePathSegment(name)) {
      throw Exception(
          'Invalid Chub.ai URL. Expected: https://chub.ai/characters/{author}/{name}');
    }

    final metaUri = Uri.https(
      'api.chub.ai',
      '/api/characters/$author/$name',
      {'full': 'true'},
    );

    try {
      // Step 1: Get character metadata to find avatar PNG URL
      final metaResponse = await _getPublicHttpsBytes(
        metaUri,
        maxBytes: _maxJsonBytes,
        headers: const {'Accept': 'application/json'},
      );

      if (metaResponse.statusCode == 404) {
        throw Exception('Character not found on Chub.ai');
      }
      if (metaResponse.statusCode != 200) {
        throw Exception(
            'Chub.ai API returned status ${metaResponse.statusCode}');
      }

      final metaData =
          jsonDecode(utf8.decode(metaResponse.bytes)) as Map<String, dynamic>;

      final node = metaData['node'] as Map<String, dynamic>?;
      if (node == null) {
        throw Exception('Invalid Chub.ai response: missing character data');
      }

      // Step 2: Download the avatar PNG which has embedded character card data.
      // Validate avatarUrl with assertPublicHttpsDestination before fetching!
      final avatarUrl = node['max_res_url']?.toString();
      if (avatarUrl != null && avatarUrl.isNotEmpty) {
        final avatarUri = await _validatePublicHttpsUrl(avatarUrl);
        final pngResponse = await _getPublicHttpsBytes(
          avatarUri,
          maxBytes: _maxPngBytes,
        );

        if (pngResponse.statusCode == 200 && _isPngBytes(pngResponse.bytes)) {
          try {
            final character =
                await _importService.importFromPngBytes(pngResponse.bytes);
            return UrlImportResult(
              character: character,
              source: UrlSource.chub,
              sourceUrl: url,
            );
          } on UnsafeRemoteUrlException {
            rethrow;
          } catch (_) {
            // PNG didn't have embedded data, fall through to JSON parsing
          }
        }
      }

      // Fallback: parse character data from the metadata definition field
      final definition = node['definition'] as Map<String, dynamic>?;
      if (definition != null) {
        final character = _parseChubDefinition(definition);
        return UrlImportResult(
          character: character,
          source: UrlSource.chub,
          sourceUrl: url,
        );
      }

      throw Exception(
          'Could not extract character data from Chub.ai response');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      if (e.response?.statusCode == 404) {
        throw Exception('Character not found on Chub.ai');
      }
      throw Exception('Failed to download from Chub.ai: ${e.message}');
    }
  }

  Character _parseChubDefinition(Map<String, dynamic> defn) {
    final now = DateTime.now();
    final id = now.millisecondsSinceEpoch.toString() +
        (now.microsecond % 1000).toString().padLeft(3, '0');

    return Character(
      id: id,
      name: defn['name']?.toString() ?? '',
      description: defn['description']?.toString() ?? '',
      personality: defn['personality']?.toString() ??
          defn['tavern_personality']?.toString() ??
          '',
      scenario: defn['scenario']?.toString() ?? '',
      firstMessage: defn['first_message']?.toString() ?? '',
      alternateGreetings: _parseStringList(defn['alternate_greetings']),
      exampleMessages: defn['example_dialogs']?.toString() ?? '',
      systemPrompt: defn['system_prompt']?.toString() ?? '',
      postHistoryInstructions:
          defn['post_history_instructions']?.toString() ?? '',
      creatorNotes: defn['creator_notes']?.toString() ?? '',
      tags: _parseStringList(defn['tags']),
      creator: defn['creator']?.toString() ?? '',
      version: defn['character_version']?.toString() ?? '',
      extensions: defn['extensions'] as Map<String, dynamic>? ?? {},
      createdAt: now,
      modifiedAt: now,
    );
  }

  /// JanitorAI: POST to api.jannyai.com/api/v1/download to get downloadUrl,
  /// then download the PNG from that URL.
  /// URL format: https://janitorai.com/characters/{uuid}
  Future<UrlImportResult> _importFromJanitorAI(String url) async {
    final uuid = _extractUuid(url);

    if (uuid == null) {
      throw Exception('Invalid JanitorAI URL. Could not find character UUID.');
    }

    final apiUri = Uri.https('api.jannyai.com', '/api/v1/download');

    try {
      final response = await _postPublicHttpsJson(
        apiUri,
        body: {'characterId': uuid},
        maxBytes: _maxJsonBytes,
      );

      if (response.statusCode == 403) {
        throw Exception(
          'JanitorAI is protected by Cloudflare and cannot be accessed directly. '
          'Please download the character card PNG from the JanitorAI website and import it as a local file.',
        );
      }
      if (response.statusCode == 404) {
        throw Exception('Character not found on JanitorAI');
      }

      if (response.statusCode == 200) {
        final data =
            jsonDecode(utf8.decode(response.bytes)) as Map<String, dynamic>;

        final downloadUrl = data['downloadUrl']?.toString();
        if (downloadUrl == null || downloadUrl.isEmpty) {
          throw Exception('JanitorAI did not return a download URL');
        }

        // Validate server-provided downloadUrl against SSRF/scheme/private-IP!
        final downloadUri = await _validatePublicHttpsUrl(downloadUrl);
        final cardResponse = await _getPublicHttpsBytes(
          downloadUri,
          maxBytes: _maxPngBytes,
        );

        if (cardResponse.statusCode == 200) {
          final character =
              await _importService.importFromPngBytes(cardResponse.bytes);
          return UrlImportResult(
            character: character,
            source: UrlSource.janitorAI,
            sourceUrl: url,
          );
        }
        throw Exception('Failed to download character card from JanitorAI');
      }
      throw Exception('JanitorAI API returned status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      if (e.response?.statusCode == 403) {
        throw Exception(
          'JanitorAI is protected by Cloudflare and cannot be accessed directly. '
          'Please download the character card PNG from the JanitorAI website and import it as a local file.',
        );
      }
      if (e.response?.statusCode == 404) {
        throw Exception('Character not found on JanitorAI');
      }
      throw Exception('Failed to download from JanitorAI: ${e.message}');
    }
  }

  /// Pygmalion Chat: GET https://server.pygmalion.chat/api/export/character/{id}/v2
  /// URL format: https://pygmalion.chat/character/{id}
  Future<UrlImportResult> _importFromPygmalion(Uri uri, String url) async {
    final pathSegments = uri.pathSegments;

    String? characterId;
    for (int i = 0; i < pathSegments.length; i++) {
      if (pathSegments[i] == 'character' && i + 1 < pathSegments.length) {
        characterId = pathSegments[i + 1];
        break;
      }
    }

    if (characterId == null || !_isSafePathSegment(characterId)) {
      throw Exception(
          'Invalid Pygmalion Chat URL. Expected: https://pygmalion.chat/character/{id}');
    }

    final exportUri = Uri.https(
      'server.pygmalion.chat',
      '/api/export/character/$characterId/v2',
    );

    try {
      final response = await _getPublicHttpsBytes(
        exportUri,
        maxBytes: _maxJsonBytes,
        headers: const {'Accept': 'application/json'},
      );

      if (response.statusCode == 404) {
        throw Exception('Character not found on Pygmalion Chat');
      }
      if (response.statusCode == 200) {
        final jsonStr = utf8.decode(response.bytes);
        final character = await _importService.importFromJson(jsonStr);
        return UrlImportResult(
          character: character,
          source: UrlSource.pygmalion,
          sourceUrl: url,
        );
      }
      throw Exception(
          'Pygmalion Chat API returned status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      if (e.response?.statusCode == 404) {
        throw Exception('Character not found on Pygmalion Chat');
      }
      throw Exception('Failed to download from Pygmalion Chat: ${e.message}');
    }
  }

  /// RisuRealm: GET https://realm.risuai.net/api/v1/download/{format}/{id}
  /// URL format: https://realm.risuai.net/character/{hash}
  Future<UrlImportResult> _importFromRisurealm(Uri uri, String url) async {
    final pathSegments = uri.pathSegments;

    String? characterId;
    for (int i = 0; i < pathSegments.length; i++) {
      if (pathSegments[i] == 'character' && i + 1 < pathSegments.length) {
        characterId = pathSegments[i + 1];
        break;
      }
    }

    if (characterId == null && pathSegments.isNotEmpty) {
      characterId = pathSegments.last;
    }

    if (characterId == null || !_isSafePathSegment(characterId)) {
      throw Exception(
          'Invalid RisuRealm URL. Expected: https://realm.risuai.net/character/{id}');
    }

    final downloadUri = Uri.https(
      'realm.risuai.net',
      '/api/v1/download/png-v3/$characterId',
      {'non_commercial': 'true'},
    );

    try {
      final response = await _getPublicHttpsBytes(
        downloadUri,
        maxBytes: _maxPngBytes,
      );

      if (response.statusCode == 403 || response.statusCode == 400) {
        return await _importFromRisurealmJson(characterId, url);
      }
      if (response.statusCode == 404) {
        throw Exception('Character not found on RisuRealm');
      }

      if (response.statusCode == 200) {
        final bytes = response.bytes;
        if (_isPngBytes(bytes)) {
          final character = await _importService.importFromPngBytes(bytes);
          return UrlImportResult(
            character: character,
            source: UrlSource.risurealm,
            sourceUrl: url,
          );
        }

        if (bytes.length > _maxJsonBytes) {
          throw UnsafeRemoteUrlException(
            'Remote JSON response exceeds maximum allowed size ($_maxJsonBytes bytes).',
          );
        }
        final jsonStr = utf8.decode(bytes);
        final character = await _importService.importFromJson(jsonStr);
        return UrlImportResult(
          character: character,
          source: UrlSource.risurealm,
          sourceUrl: url,
        );
      }
      throw Exception('RisuRealm API returned status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      if (e.response?.statusCode == 403 || e.response?.statusCode == 400) {
        return await _importFromRisurealmJson(characterId, url);
      }
      if (e.response?.statusCode == 404) {
        throw Exception('Character not found on RisuRealm');
      }
      throw Exception('Failed to download from RisuRealm: ${e.message}');
    }
  }

  Future<UrlImportResult> _importFromRisurealmJson(
    String characterId,
    String url,
  ) async {
    final jsonUri = Uri.https(
      'realm.risuai.net',
      '/api/v1/download/json-v3/$characterId',
      {'non_commercial': 'true'},
    );
    final response = await _getPublicHttpsBytes(
      jsonUri,
      maxBytes: _maxJsonBytes,
      headers: const {'Accept': 'application/json'},
    );

    if (response.statusCode == 200) {
      final jsonStr = utf8.decode(response.bytes);
      final character = await _importService.importFromJson(jsonStr);
      return UrlImportResult(
        character: character,
        source: UrlSource.risurealm,
        sourceUrl: url,
      );
    }
    throw Exception('RisuRealm JSON fallback failed: ${response.statusCode}');
  }

  /// AI Character Cards: GET https://aicharactercards.com/wp-json/pngapi/v1/image/{id}
  /// URL format: https://aicharactercards.com/character-cards/{slug}/
  Future<UrlImportResult> _importFromAICharacterCards(
    Uri uri,
    String url,
  ) async {
    final pathSegments = uri.pathSegments.where((s) => s.isNotEmpty).toList();

    String? slug;
    for (int i = 0; i < pathSegments.length; i++) {
      if (pathSegments[i] == 'character-cards' && i + 1 < pathSegments.length) {
        slug = pathSegments[i + 1];
        break;
      }
    }

    if (slug == null && pathSegments.isNotEmpty) {
      slug = pathSegments.last;
    }

    if (slug == null) {
      throw Exception('Invalid AI Character Cards URL');
    }

    final numericId = int.tryParse(slug);
    if (numericId != null) {
      return await _downloadAICCById(numericId, url);
    }

    try {
      final response = await _getPublicHttpsBytes(
        uri,
        maxBytes: _maxPngBytes,
      );

      if (response.statusCode == 200) {
        final bytes = response.bytes;
        if (_isPngBytes(bytes)) {
          final character = await _importService.importFromPngBytes(bytes);
          return UrlImportResult(
            character: character,
            source: UrlSource.aiCharacterCards,
            sourceUrl: url,
          );
        }

        if (bytes.length > _maxJsonBytes) {
          throw UnsafeRemoteUrlException(
            'Remote HTML page exceeds maximum allowed size ($_maxJsonBytes bytes).',
          );
        }
        final html = utf8.decode(bytes);
        final pngMatch = RegExp(
                r'https://aicharactercards\.com/wp-json/pngapi/v1/image/(\d+)')
            .firstMatch(html);
        if (pngMatch != null) {
          final id = int.parse(pngMatch.group(1)!);
          return await _downloadAICCById(id, url);
        }

        throw Exception(
            'Could not find character card on AI Character Cards page');
      }
      throw Exception(
          'AI Character Cards returned status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      throw Exception(
          'Failed to download from AI Character Cards: ${e.message}');
    }
  }

  Future<UrlImportResult> _downloadAICCById(int id, String url) async {
    final imageUri = Uri.https(
      'aicharactercards.com',
      '/wp-json/pngapi/v1/image/$id',
    );
    final response = await _getPublicHttpsBytes(
      imageUri,
      maxBytes: _maxPngBytes,
    );

    if (response.statusCode == 200) {
      final character = await _importService.importFromPngBytes(response.bytes);
      return UrlImportResult(
        character: character,
        source: UrlSource.aiCharacterCards,
        sourceUrl: url,
      );
    }
    throw Exception(
        'AI Character Cards image API returned ${response.statusCode}');
  }

  /// Direct PNG link
  Future<UrlImportResult> _importFromDirectPng(Uri uri, String url) async {
    try {
      final response = await _getPublicHttpsBytes(
        uri,
        maxBytes: _maxPngBytes,
      );

      if (response.statusCode == 200) {
        final character =
            await _importService.importFromPngBytes(response.bytes);
        return UrlImportResult(
          character: character,
          source: UrlSource.directPng,
          sourceUrl: url,
        );
      }
      throw Exception('Failed to download PNG: status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      throw Exception('Failed to download PNG: ${e.message}');
    }
  }

  /// Direct JSON link
  Future<UrlImportResult> _importFromDirectJson(Uri uri, String url) async {
    try {
      final response = await _getPublicHttpsBytes(
        uri,
        maxBytes: _maxJsonBytes,
        headers: const {'Accept': 'application/json'},
      );

      if (response.statusCode == 200) {
        final jsonStr = utf8.decode(response.bytes);
        final character = await _importService.importFromJson(jsonStr);
        return UrlImportResult(
          character: character,
          source: UrlSource.directJson,
          sourceUrl: url,
        );
      }
      throw Exception('Failed to download JSON: status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      throw Exception('Failed to download JSON: ${e.message}');
    }
  }

  /// Auto-detect format from an unknown URL
  Future<UrlImportResult> _importFromUnknownUrl(Uri uri, String url) async {
    try {
      final response = await _getPublicHttpsBytes(
        uri,
        maxBytes: _maxPngBytes,
      );

      if (response.statusCode == 200) {
        final bytes = response.bytes;
        final contentType = response.contentType ?? '';

        // Try PNG first
        if (contentType.contains('image/png') || _isPngBytes(bytes)) {
          try {
            final character = await _importService.importFromPngBytes(bytes);
            return UrlImportResult(
              character: character,
              source: UrlSource.directPng,
              sourceUrl: url,
            );
          } on UnsafeRemoteUrlException {
            rethrow;
          } catch (_) {}
        }

        // Try JSON
        if (contentType.contains('json') ||
            contentType.contains('text') ||
            !_isPngBytes(bytes)) {
          if (bytes.length > _maxJsonBytes) {
            throw UnsafeRemoteUrlException(
              'Remote JSON response exceeds maximum allowed size ($_maxJsonBytes bytes).',
            );
          }
          try {
            final jsonStr = utf8.decode(bytes);
            final character = await _importService.importFromJson(jsonStr);
            return UrlImportResult(
              character: character,
              source: UrlSource.directJson,
              sourceUrl: url,
            );
          } on UnsafeRemoteUrlException {
            rethrow;
          } catch (_) {}
        }

        throw Exception(
            'Could not parse character data from the URL. The file may not contain valid character card data.');
      }
      throw Exception('Failed to download: status ${response.statusCode}');
    } on UnsafeRemoteUrlException {
      rethrow;
    } on DioException catch (e) {
      throw Exception('Failed to download from URL: ${e.message}');
    }
  }

  bool _isPngBytes(Uint8List bytes) {
    if (bytes.length < 8) return false;
    return bytes[0] == 0x89 &&
        bytes[1] == 0x50 &&
        bytes[2] == 0x4E &&
        bytes[3] == 0x47;
  }

  /// Extract UUID from any URL
  String? _extractUuid(String url) {
    final match = RegExp(
      r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
    ).firstMatch(url);
    return match?.group(0);
  }

  List<String> _parseStringList(dynamic value) {
    if (value == null) return [];
    if (value is List) {
      return value
          .map((e) => e?.toString() ?? '')
          .where((s) => s.isNotEmpty)
          .toList();
    }
    return [];
  }
}
