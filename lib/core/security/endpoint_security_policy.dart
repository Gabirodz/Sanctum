import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Decision returned by [EndpointSecurityPolicy] when evaluating a URL.
enum EndpointCleartextDecision {
  allowedHttps,
  allowedLoopback,
  allowedLanOptIn,
  blockedPublicHttp,
  blockedLanHttp,
  blockedPrivateHost,
  invalidScheme,
  invalidUrl,
}

/// Structured result of validating an API or remote-resource endpoint.
@immutable
class EndpointValidationResult {
  final bool allowed;
  final EndpointCleartextDecision decision;
  final String? errorMessage;
  final bool isLoopback;
  final bool isPrivateLan;
  final String? normalizedHost;

  const EndpointValidationResult({
    required this.allowed,
    required this.decision,
    this.errorMessage,
    this.isLoopback = false,
    this.isPrivateLan = false,
    this.normalizedHost,
  });

  bool get canOptInLanHttp =>
      !allowed && decision == EndpointCleartextDecision.blockedLanHttp;
}

/// Thrown when a Dart HTTP request attempts cleartext `http://` to a host not
/// permitted by [EndpointSecurityPolicy] (S5).
class CleartextHttpBlockedException implements Exception {
  final Uri uri;
  final EndpointCleartextDecision decision;
  final String message;

  const CleartextHttpBlockedException({
    required this.uri,
    required this.decision,
    required this.message,
  });

  @override
  String toString() => 'CleartextHttpBlockedException: $message';
}

/// Thrown when an untrusted remote resource URL (image, URL import, etc.)
/// violates scheme, host, private-IP, redirect, or size bounds (S5, S21, S25).
class UnsafeRemoteUrlException implements Exception {
  final String message;

  const UnsafeRemoteUrlException(this.message);

  @override
  String toString() => 'UnsafeRemoteUrlException: $message';
}

/// Persisted per-host allowlist for explicit LAN `http://` opt-ins (S5).
///
/// Only RFC1918 / ULA / link-local numeric IP hosts may be added; public
/// hosts and hostnames are always refused.
class LanHttpAllowlistStore extends ChangeNotifier {
  static const String prefsKey = 'security_lan_http_allowed_hosts_v1';

  static final LanHttpAllowlistStore instance = LanHttpAllowlistStore();

  final Set<String> _hosts = <String>{};
  SharedPreferences? _prefs;

  Set<String> get allowedHosts => Set<String>.unmodifiable(_hosts);

  Future<void> attachPreferences(SharedPreferences prefs) async {
    _prefs = prefs;
    final stored = prefs.getStringList(prefsKey) ?? const <String>[];
    _hosts
      ..clear()
      ..addAll(stored.where(_isValidLanEntry));
    notifyListeners();
  }

  /// Replaces the in-memory set (primarily for tests).
  void replaceForTesting(Iterable<String> entries) {
    _hosts
      ..clear()
      ..addAll(entries.map((e) => e.trim().toLowerCase()).where(_isValidLanEntry));
    notifyListeners();
  }

  bool isAllowed(Uri uri) {
    final host = EndpointSecurityPolicy._stripBrackets(
      uri.host.trim().toLowerCase(),
    );
    if (host.isEmpty) return false;
    if (_hosts.contains(host)) return true;
    if (uri.hasPort) {
      final hostPort =
          host.contains(':') ? '[$host]:${uri.port}' : '$host:${uri.port}';
      return _hosts.contains(hostPort);
    }
    return false;
  }

  Future<bool> allowHost(String rawHostOrHostPort) async {
    final normalized = rawHostOrHostPort.trim().toLowerCase();
    if (!_isValidLanEntry(normalized)) {
      return false;
    }
    final changed = _hosts.add(normalized);
    if (changed) {
      await _persist();
      notifyListeners();
    }
    return true;
  }

  Future<void> removeHost(String rawHostOrHostPort) async {
    final normalized = rawHostOrHostPort.trim().toLowerCase();
    if (_hosts.remove(normalized)) {
      await _persist();
      notifyListeners();
    }
  }

  Future<void> clear() async {
    _hosts.clear();
    await _persist();
    notifyListeners();
  }

  Future<void> _persist() async {
    final prefs = _prefs;
    if (prefs == null) return;
    await prefs.setStringList(prefsKey, _hosts.toList()..sort());
  }

  static bool _isValidLanEntry(String entry) {
    if (entry.isEmpty) return false;
    final uri = Uri.tryParse('http://$entry');
    if (uri == null || uri.host.isEmpty) return false;
    return EndpointSecurityPolicy.isPrivateLanHost(uri.host);
  }
}

/// Shared Dart-level network endpoint policy (S5, S21, S25).
///
/// Android's `network_security_config.xml` does not govern `dart:io` sockets,
/// so every Dart HTTP client, settings validator, remote image loader, and URL
/// importer enforces this policy directly.
abstract final class EndpointSecurityPolicy {
  /// Loopback & Android emulator host addresses permitted for cleartext HTTP.
  static bool isLoopbackHost(String rawHost) {
    final host = _stripBrackets(rawHost.trim().toLowerCase());
    if (host.isEmpty) return false;
    if (host == 'localhost' || host == '10.0.2.2') {
      return true;
    }
    final addr = InternetAddress.tryParse(host);
    if (addr == null) return false;
    return _isLoopbackAddress(addr);
  }

  /// Numeric private/LAN/link-local IP addresses (excluding loopback).
  ///
  /// Does not treat `*.local` hostnames as local (mDNS/DNS spoofing risk, R21).
  static bool isPrivateLanHost(String rawHost) {
    final host = _stripBrackets(rawHost.trim().toLowerCase());
    if (host.isEmpty || isLoopbackHost(host)) return false;
    final addr = InternetAddress.tryParse(host);
    if (addr == null) return false;
    return _isPrivateOrLinkLocalAddress(addr);
  }

  /// Returns `true` if [address] is non-public (loopback, private RFC1918,
  /// CGNAT, link-local / cloud metadata 169.254.169.254, ULA, multicast, or
  /// unspecified `0.0.0.0` / `::`).
  static bool isBlockedInternalIp(InternetAddress address) {
    if (address.isLoopback || address.isLinkLocal || address.isMulticast) {
      return true;
    }
    final bytes = address.rawAddress;
    if (address.type == InternetAddressType.IPv4) {
      return _isNonPublicIpv4Bytes(bytes);
    }
    // IPv6
    if (bytes.length != 16) return true;
    // Unspecified ::
    if (bytes.every((b) => b == 0)) return true;
    // Loopback ::1
    if (bytes.take(15).every((b) => b == 0) && bytes[15] == 1) return true;
    // IPv4-mapped IPv6 (::ffff:a.b.c.d)
    final isV4Mapped = bytes.take(10).every((b) => b == 0) &&
        bytes[10] == 0xff &&
        bytes[11] == 0xff;
    if (isV4Mapped) {
      return _isNonPublicIpv4Bytes(bytes.sublist(12, 16));
    }
    // Unique local fc00::/7
    if ((bytes[0] & 0xfe) == 0xfc) return true;
    // Link-local fe80::/10
    if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) return true;
    // Multicast ff00::/8
    if (bytes[0] == 0xff) return true;
    // Documentation 2001:db8::/32
    if (bytes[0] == 0x20 &&
        bytes[1] == 0x01 &&
        bytes[2] == 0x0d &&
        bytes[3] == 0xb8) {
      return true;
    }
    return false;
  }

  static bool _isLoopbackAddress(InternetAddress address) {
    if (address.isLoopback) return true;
    final bytes = address.rawAddress;
    if (address.type == InternetAddressType.IPv4 && bytes.length == 4) {
      return bytes[0] == 127 ||
          (bytes[0] == 10 &&
              bytes[1] == 0 &&
              bytes[2] == 2 &&
              bytes[3] == 2);
    }
    if (address.type == InternetAddressType.IPv6 && bytes.length == 16) {
      final isV4Mapped = bytes.take(10).every((b) => b == 0) &&
          bytes[10] == 0xff &&
          bytes[11] == 0xff;
      if (isV4Mapped) {
        return bytes[12] == 127;
      }
      return bytes.take(15).every((b) => b == 0) && bytes[15] == 1;
    }
    return false;
  }

  static bool _isPrivateOrLinkLocalAddress(InternetAddress address) {
    final bytes = address.rawAddress;
    if (address.type == InternetAddressType.IPv4 && bytes.length == 4) {
      if (bytes[0] == 10) return true;
      if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
      if (bytes[0] == 192 && bytes[1] == 168) return true;
      if (bytes[0] == 169 && bytes[1] == 254) return true;
      if (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127) return true;
      return false;
    }
    if (address.type == InternetAddressType.IPv6 && bytes.length == 16) {
      final isV4Mapped = bytes.take(10).every((b) => b == 0) &&
          bytes[10] == 0xff &&
          bytes[11] == 0xff;
      if (isV4Mapped) {
        final b = bytes.sublist(12, 16);
        return b[0] == 10 ||
            (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
            (b[0] == 192 && b[1] == 168) ||
            (b[0] == 169 && b[1] == 254) ||
            (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
      }
      final isUla = (bytes[0] & 0xfe) == 0xfc;
      final isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
      return isUla || isLinkLocal;
    }
    return false;
  }

  static bool _isNonPublicIpv4Bytes(List<int> bytes) {
    if (bytes.length != 4) return true;
    final b0 = bytes[0];
    final b1 = bytes[1];
    final b2 = bytes[2];
    if (b0 == 0) return true; // 0.0.0.0/8 "this network"
    if (b0 == 10) return true; // 10.0.0.0/8 private
    if (b0 == 100 && b1 >= 64 && b1 <= 127) return true; // 100.64.0.0/10 CGNAT
    if (b0 == 127) return true; // 127.0.0.0/8 loopback
    if (b0 == 169 && b1 == 254) return true; // 169.254.0.0/16 link-local / IMDS
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return true; // 172.16.0.0/12 private
    if (b0 == 192 && b1 == 0 && b2 == 0) return true; // 192.0.0.0/24 IETF
    if (b0 == 192 && b1 == 0 && b2 == 2) return true; // TEST-NET-1
    if (b0 == 192 && b1 == 168) return true; // 192.168.0.0/16 private
    if (b0 == 198 && (b1 == 18 || b1 == 19)) return true; // benchmark
    if (b0 == 198 && b1 == 51 && b2 == 100) return true; // TEST-NET-2
    if (b0 == 203 && b1 == 0 && b2 == 113) return true; // TEST-NET-3
    if (b0 >= 224) return true; // multicast & reserved
    return false;
  }

  static String _stripBrackets(String host) {
    if (host.startsWith('[') && host.endsWith(']') && host.length > 2) {
      return host.substring(1, host.length - 1);
    }
    return host;
  }

  /// Validates an API endpoint URL (LLM, TTS, STT, embeddings, image-gen, MCP).
  ///
  /// - `https://` is always allowed.
  /// - `http://` is allowed for loopback (`localhost`, `127.0.0.1`, `::1`,
  ///   `10.0.2.2`), or for numeric LAN IPs explicitly present in
  ///   [allowedLanHttpHosts].
  /// - Cleartext `http://` to public hosts is always blocked.
  static EndpointValidationResult validateApiEndpoint(
    Uri uri, {
    Set<String>? allowedLanHttpHosts,
  }) {
    final scheme = uri.scheme.toLowerCase();
    final host = uri.host.trim().toLowerCase();
    if (host.isEmpty) {
      return const EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.invalidUrl,
        errorMessage: 'Endpoint URL must include a valid host.',
      );
    }
    if (scheme == 'https') {
      return EndpointValidationResult(
        allowed: true,
        decision: EndpointCleartextDecision.allowedHttps,
        isLoopback: isLoopbackHost(host),
        isPrivateLan: isPrivateLanHost(host),
        normalizedHost: host,
      );
    }
    if (scheme != 'http') {
      return EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.invalidScheme,
        errorMessage:
            'Only https:// endpoints (or loopback/opted-in LAN http://) are supported.',
        normalizedHost: host,
      );
    }

    if (isLoopbackHost(host)) {
      return EndpointValidationResult(
        allowed: true,
        decision: EndpointCleartextDecision.allowedLoopback,
        isLoopback: true,
        normalizedHost: host,
      );
    }

    if (isPrivateLanHost(host)) {
      final hostPort = uri.hasPort
          ? (host.contains(':') ? '[$host]:${uri.port}' : '$host:${uri.port}')
          : host;
      final allowed = allowedLanHttpHosts != null
          ? (allowedLanHttpHosts.contains(host) ||
              allowedLanHttpHosts.contains(hostPort))
          : LanHttpAllowlistStore.instance.isAllowed(uri);
      if (allowed) {
        return EndpointValidationResult(
          allowed: true,
          decision: EndpointCleartextDecision.allowedLanOptIn,
          isPrivateLan: true,
          normalizedHost: host,
        );
      }
      return EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.blockedLanHttp,
        isPrivateLan: true,
        normalizedHost: host,
        errorMessage:
            'Cleartext HTTP to LAN host "$hostPort" is blocked by default. '
            'Use https:// or explicitly allow this LAN host in Security settings.',
      );
    }

    return EndpointValidationResult(
      allowed: false,
      decision: EndpointCleartextDecision.blockedPublicHttp,
      normalizedHost: host,
      errorMessage:
          'Cleartext HTTP to public host "$host" is blocked. Use https:// instead.',
    );
  }

  /// Parses [rawUrl] and validates it with [validateApiEndpoint].
  static EndpointValidationResult validateApiEndpointString(
    String rawUrl, {
    Set<String>? allowedLanHttpHosts,
  }) {
    final trimmed = rawUrl.trim();
    if (trimmed.isEmpty) {
      return const EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.invalidUrl,
        errorMessage: 'Endpoint URL cannot be empty.',
      );
    }
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      return const EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.invalidUrl,
        errorMessage: 'Enter a valid URL starting with https://.',
      );
    }
    return validateApiEndpoint(
      uri,
      allowedLanHttpHosts: allowedLanHttpHosts,
    );
  }

  /// Strictly validates a public `https://` resource URL (remote chat images,
  /// chat backgrounds, URL character imports — S21, S25).
  ///
  /// Rejects non-HTTPS schemes, `localhost`, `*.local`, and literal non-public
  /// IP addresses (loopback, RFC1918, link-local, metadata, multicast).
  static EndpointValidationResult validatePublicHttpsUrl(Uri uri) {
    final scheme = uri.scheme.toLowerCase();
    final host = _stripBrackets(uri.host.trim().toLowerCase())
        .replaceFirst(RegExp(r'\.+$'), '');
    if (host.isEmpty) {
      return const EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.invalidUrl,
        errorMessage: 'URL must include a valid host.',
      );
    }
    if (scheme != 'https') {
      return EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.invalidScheme,
        normalizedHost: host,
        errorMessage: 'Only https:// URLs are permitted.',
      );
    }
    if (host == 'localhost' ||
        host.endsWith('.localhost') ||
        host.endsWith('.local') ||
        host.endsWith('.internal')) {
      return EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.blockedPrivateHost,
        isLoopback: host == 'localhost' || host.endsWith('.localhost'),
        normalizedHost: host,
        errorMessage: 'Local or internal host "$host" is not permitted.',
      );
    }
    final literalIp = InternetAddress.tryParse(host);
    if (literalIp != null && isBlockedInternalIp(literalIp)) {
      return EndpointValidationResult(
        allowed: false,
        decision: EndpointCleartextDecision.blockedPrivateHost,
        isLoopback: _isLoopbackAddress(literalIp),
        isPrivateLan: _isPrivateOrLinkLocalAddress(literalIp),
        normalizedHost: host,
        errorMessage:
            'Private, loopback, or link-local IP "$host" is not permitted.',
      );
    }
    return EndpointValidationResult(
      allowed: true,
      decision: EndpointCleartextDecision.allowedHttps,
      normalizedHost: host,
    );
  }

  /// Validates [uri] as public `https://` AND resolves DNS to ensure no
  /// returned IP address is private, loopback, link-local, or metadata (SSRF
  /// defense for S21 & S25).
  static Future<List<InternetAddress>> assertPublicHttpsDestination(
    Uri uri, {
    Future<List<InternetAddress>> Function(String host)? dnsLookup,
  }) async {
    final check = validatePublicHttpsUrl(uri);
    if (!check.allowed) {
      throw UnsafeRemoteUrlException(
        check.errorMessage ?? 'Blocked unsafe remote URL.',
      );
    }
    final host = _stripBrackets(uri.host.trim().toLowerCase());
    final literalIp = InternetAddress.tryParse(host);
    if (literalIp != null) {
      return <InternetAddress>[literalIp];
    }
    final lookup = dnsLookup ?? InternetAddress.lookup;
    final addresses = await lookup(host);
    if (addresses.isEmpty) {
      throw UnsafeRemoteUrlException('Could not resolve host "$host".');
    }
    for (final addr in addresses) {
      if (isBlockedInternalIp(addr)) {
        throw UnsafeRemoteUrlException(
          'Host "$host" resolved to blocked non-public address ${addr.address}.',
        );
      }
    }
    return addresses;
  }

  /// Fetches a public `https://` resource (such as a remote image or character
  /// import) with:
  /// - strict `https://` + DNS public-IP verification (SSRF protection)
  /// - `followRedirects = false` (no redirect to cleartext or private hosts)
  /// - streaming byte-count cap ([maxBytes]) before buffering in RAM.
  static Future<({Uint8List bytes, String? contentType, int statusCode})>
      fetchPublicHttpsBytes(
    Uri uri, {
    int maxBytes = 15 * 1024 * 1024,
    Duration timeout = const Duration(seconds: 20),
    Map<String, String>? headers,
    HttpClient? httpClient,
    Future<List<InternetAddress>> Function(String host)? dnsLookup,
  }) async {
    await assertPublicHttpsDestination(uri, dnsLookup: dnsLookup);

    final ownsClient = httpClient == null;
    final client = httpClient ??
        (HttpClient()
          ..connectionTimeout = timeout
          ..idleTimeout = const Duration(seconds: 10));
    try {
      final request = await client.getUrl(uri).timeout(timeout);
      request.followRedirects = false;
      request.maxRedirects = 0;
      headers?.forEach((key, value) => request.headers.set(key, value));

      final response = await request.close().timeout(timeout);
      if (response.statusCode >= 300 && response.statusCode < 400) {
        await response.drain<void>();
        throw UnsafeRemoteUrlException(
          'Redirects are blocked for remote fetches (HTTP ${response.statusCode}).',
        );
      }

      final declaredLength = response.contentLength;
      if (declaredLength > maxBytes) {
        await response.drain<void>();
        throw UnsafeRemoteUrlException(
          'Remote response exceeds maximum allowed size ($maxBytes bytes).',
        );
      }

      final builder = BytesBuilder(copy: false);
      var totalBytes = 0;
      await for (final chunk in response.timeout(timeout)) {
        totalBytes += chunk.length;
        if (totalBytes > maxBytes) {
          throw UnsafeRemoteUrlException(
            'Remote response exceeded maximum allowed size ($maxBytes bytes).',
          );
        }
        builder.add(chunk);
      }
      return (
        bytes: builder.takeBytes(),
        contentType: response.headers.contentType?.mimeType,
        statusCode: response.statusCode,
      );
    } finally {
      if (ownsClient) {
        client.close(force: true);
      }
    }
  }
}
