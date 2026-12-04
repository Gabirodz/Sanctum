import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Default maximum inflated byte size for a single PNG text chunk (16 MiB).
const int defaultMaxPngInflatedBytes = 16 * 1024 * 1024;

const int _zlibFeedChunkSize = 4096;

/// Extracts a named textual metadata value from a PNG file.
///
/// Character cards in the wild use tEXt, compressed zTXt, and international
/// iTXt chunks. SillyTavern V3 cards may also use the `ccv3` keyword.
///
/// Throws a [FormatException] if a matching text chunk (or its inflated zTXt /
/// iTXt payload) exceeds [maxInflatedBytes].
String? extractPngTextChunk(
  Uint8List bytes,
  String keyword, {
  int maxInflatedBytes = defaultMaxPngInflatedBytes,
}) {
  if (maxInflatedBytes <= 0) {
    throw ArgumentError.value(
      maxInflatedBytes,
      'maxInflatedBytes',
      'Must be positive.',
    );
  }
  const signature = <int>[137, 80, 78, 71, 13, 10, 26, 10];
  if (bytes.length < signature.length) return null;
  for (var index = 0; index < signature.length; index++) {
    if (bytes[index] != signature[index]) return null;
  }

  var offset = 8;
  while (offset + 12 <= bytes.length) {
    final length = (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
    final typeStart = offset + 4;
    final dataStart = offset + 8;
    final dataEnd = dataStart + length;
    final chunkEnd = dataEnd + 4;
    if (length < 0 || dataEnd < dataStart || chunkEnd > bytes.length) {
      return null;
    }

    final type = ascii.decode(bytes.sublist(typeStart, dataStart));
    final data = bytes.sublist(dataStart, dataEnd);
    final value = switch (type) {
      'tEXt' => _decodeText(data, keyword, maxInflatedBytes),
      'zTXt' => _decodeCompressedText(data, keyword, maxInflatedBytes),
      'iTXt' => _decodeInternationalText(data, keyword, maxInflatedBytes),
      _ => null,
    };
    if (value != null) return value;
    if (type == 'IEND') return null;
    offset = chunkEnd;
  }
  return null;
}

String? _decodeText(List<int> data, String keyword, int maxInflatedBytes) {
  final separator = data.indexOf(0);
  if (separator <= 0) return null;
  if (latin1.decode(data.sublist(0, separator)) != keyword) return null;
  final payloadLength = data.length - (separator + 1);
  if (payloadLength > maxInflatedBytes) {
    throw _PngInflateLimitException(maxInflatedBytes);
  }
  return latin1.decode(data.sublist(separator + 1));
}

String? _decodeCompressedText(
  List<int> data,
  String keyword,
  int maxInflatedBytes,
) {
  final separator = data.indexOf(0);
  if (separator <= 0 || separator + 2 > data.length) return null;
  if (latin1.decode(data.sublist(0, separator)) != keyword) return null;
  if (data[separator + 1] != 0) return null;
  try {
    final inflated = _boundedZlibDecode(
      data.sublist(separator + 2),
      maxInflatedBytes,
    );
    return latin1.decode(inflated);
  } on _PngInflateLimitException {
    rethrow;
  } catch (_) {
    return null;
  }
}

String? _decodeInternationalText(
  List<int> data,
  String keyword,
  int maxInflatedBytes,
) {
  final keywordEnd = data.indexOf(0);
  if (keywordEnd <= 0 || keywordEnd + 3 > data.length) return null;
  if (latin1.decode(data.sublist(0, keywordEnd)) != keyword) return null;

  final compressionFlag = data[keywordEnd + 1];
  final compressionMethod = data[keywordEnd + 2];
  var cursor = keywordEnd + 3;
  final languageEnd = data.indexOf(0, cursor);
  if (languageEnd < 0) return null;
  cursor = languageEnd + 1;
  final translatedKeywordEnd = data.indexOf(0, cursor);
  if (translatedKeywordEnd < 0) return null;
  cursor = translatedKeywordEnd + 1;

  try {
    final List<int>? payload;
    if (compressionFlag == 1) {
      payload = compressionMethod == 0
          ? _boundedZlibDecode(data.sublist(cursor), maxInflatedBytes)
          : null;
    } else {
      final rawLength = data.length - cursor;
      if (rawLength > maxInflatedBytes) {
        throw _PngInflateLimitException(maxInflatedBytes);
      }
      payload = data.sublist(cursor);
    }
    return payload == null ? null : utf8.decode(payload);
  } on _PngInflateLimitException {
    rethrow;
  } catch (_) {
    return null;
  }
}

Uint8List _boundedZlibDecode(List<int> compressed, int maxInflatedBytes) {
  final outputSink = _BoundedByteSink(maxInflatedBytes);
  final decoderSink = ZLibDecoder().startChunkedConversion(outputSink);
  try {
    for (var offset = 0; offset < compressed.length; offset += _zlibFeedChunkSize) {
      final end = offset + _zlibFeedChunkSize;
      final slice = compressed.sublist(
        offset,
        end > compressed.length ? compressed.length : end,
      );
      decoderSink.add(slice);
    }
    decoderSink.close();
  } on _PngInflateLimitException {
    rethrow;
  }
  return outputSink.takeBytes();
}

final class _PngInflateLimitException extends FormatException {
  _PngInflateLimitException(int maxInflatedBytes)
      : super(
          'PNG text chunk exceeds maximum inflated size of '
          '$maxInflatedBytes bytes.',
        );
}

final class _BoundedByteSink extends ByteConversionSinkBase {
  final int maxBytes;
  final BytesBuilder _builder = BytesBuilder(copy: false);
  int _totalBytes = 0;

  _BoundedByteSink(this.maxBytes);

  @override
  void add(List<int> chunk) {
    _totalBytes += chunk.length;
    if (_totalBytes > maxBytes) {
      _builder.clear();
      throw _PngInflateLimitException(maxBytes);
    }
    _builder.add(chunk);
  }

  @override
  void addSlice(List<int> chunk, int start, int end, bool isLast) {
    final sliceLength = end - start;
    _totalBytes += sliceLength;
    if (_totalBytes > maxBytes) {
      _builder.clear();
      throw _PngInflateLimitException(maxBytes);
    }
    _builder.add(chunk.sublist(start, end));
    if (isLast) {
      close();
    }
  }

  @override
  void close() {}

  Uint8List takeBytes() => _builder.takeBytes();
}
