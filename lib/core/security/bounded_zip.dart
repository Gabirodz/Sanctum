import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';

/// Thrown when a file or ZIP archive violates a configured size, entry count,
/// symlink, or decompression budget limit.
class BoundedZipException implements Exception {
  final String message;

  const BoundedZipException(this.message);

  @override
  String toString() => 'BoundedZipException: $message';
}

/// Hard resource limits enforced during ZIP reading and streaming inflation.
class BoundedZipLimits {
  final int maxCompressedBytes;
  final int maxEntries;
  final int maxEntryUncompressedBytes;
  final int maxTotalUncompressedBytes;

  const BoundedZipLimits({
    required this.maxCompressedBytes,
    required this.maxEntries,
    required this.maxEntryUncompressedBytes,
    required this.maxTotalUncompressedBytes,
  });
}

/// Shared byte-budget tracker across all entries in one ZIP extraction pass.
class BoundedZipBudget {
  final int maxTotalBytes;
  int _consumed = 0;

  BoundedZipBudget(this.maxTotalBytes);

  int get consumed => _consumed;

  void consume(int byteCount) {
    if (byteCount < 0) {
      throw const BoundedZipException('Negative byte count in archive stream.');
    }
    if (_consumed + byteCount > maxTotalBytes) {
      throw BoundedZipException(
        'Archive total decompressed size exceeds limit of $maxTotalBytes bytes.',
      );
    }
    _consumed += byteCount;
  }
}

/// Streaming [OutputStream] sink that enforces hard per-entry and total
/// decompressed byte limits on ACTUAL written bytes, ignoring attacker-supplied
/// ZIP header sizes and aborting mid-inflate the instant a limit is crossed.
class BoundedOutputStream extends OutputStream {
  final int maxEntryBytes;
  final BoundedZipBudget totalBudget;
  final OutputMemoryStream _inner;
  int _entryWritten = 0;

  BoundedOutputStream({
    required this.maxEntryBytes,
    required this.totalBudget,
    super.byteOrder = ByteOrder.littleEndian,
  }) : _inner = OutputMemoryStream(byteOrder: byteOrder);

  @override
  int get length => _inner.length;

  void _checkAndCharge(int count) {
    if (count <= 0) return;
    if (_entryWritten + count > maxEntryBytes) {
      throw BoundedZipException(
        'Archive entry decompressed size exceeds limit of $maxEntryBytes bytes.',
      );
    }
    totalBudget.consume(count);
    _entryWritten += count;
  }

  /// Never pre-allocate based on untrusted ZIP header `uncompressedSize`.
  @override
  void reserve(int total) {
    // Intentionally a no-op to prevent header-driven OOM allocations.
  }

  @override
  void clear() {
    _inner.clear();
    _entryWritten = 0;
  }

  @override
  void flush() {
    _inner.flush();
  }

  @override
  void writeByte(int value) {
    _checkAndCharge(1);
    _inner.writeByte(value);
  }

  @override
  void writeBytes(List<int> bytes, {int? length}) {
    final count = length ?? bytes.length;
    if (count < 0 || count > bytes.length) {
      throw const BoundedZipException('Invalid writeBytes length.');
    }
    _checkAndCharge(count);
    _inner.writeBytes(bytes, length: count);
  }

  @override
  void writeRange(Uint8List bytes, int start, int end) {
    if (start < 0 || end < start || end > bytes.length) {
      throw const BoundedZipException('Invalid writeRange bounds.');
    }
    _checkAndCharge(end - start);
    _inner.writeRange(bytes, start, end);
  }

  @override
  void writeStream(InputStream stream) {
    final savedPos = stream.position;
    try {
      while (!stream.isEOS) {
        final remaining = stream.length;
        if (remaining <= 0) break;
        final chunkSize = remaining < 32768 ? remaining : 32768;
        final chunk = stream.readBytes(chunkSize).toUint8List();
        if (chunk.isEmpty) break;
        _checkAndCharge(chunk.length);
        _inner.writeBytes(chunk);
      }
    } finally {
      stream.setPosition(savedPos);
    }
  }

  @override
  void writeBackReference(int distance, int count) {
    if (count < 0 || distance <= 0) {
      throw const BoundedZipException('Invalid LZ77 back-reference.');
    }
    _checkAndCharge(count);
    _inner.writeBackReference(distance, count);
  }

  @override
  Uint8List subset(int start, [int? end]) => _inner.subset(start, end);

  @override
  Uint8List getBytes() => _inner.getBytes();
}

/// Decoded ZIP entry paired with its verified decompressed bytes.
class BoundedZipEntry {
  final String name;
  final Uint8List bytes;
  final int mode;

  const BoundedZipEntry({
    required this.name,
    required this.bytes,
    required this.mode,
  });
}

/// Reads [file] into memory while enforcing [maxBytes] BEFORE reading from disk
/// (`file.length()`) AND on the actual streamed byte count (S24).
Future<Uint8List> readBoundedFileBytes(
  File file, {
  required int maxBytes,
  String label = 'file',
}) =>
    BoundedZipReader.readFileWithCap(file, maxBytes: maxBytes, label: label);

/// Reads [file] as text while enforcing [maxBytes] BEFORE reading from disk
/// (`file.length()`) AND on the actual streamed byte count (S24).
Future<String> readBoundedFileString(
  File file, {
  required int maxBytes,
  String label = 'file',
  Encoding encoding = utf8,
}) =>
    BoundedZipReader.readFileStringWithCap(
      file,
      maxBytes: maxBytes,
      label: label,
      encoding: encoding,
    );

/// Validates an already-loaded byte buffer against [maxBytes] (S24).
Uint8List checkBoundedBytes(
  Uint8List bytes, {
  required int maxBytes,
  String label = 'file',
}) {
  if (bytes.length > maxBytes) {
    throw BoundedZipException(
      'The $label exceeds the maximum allowed size of $maxBytes bytes.',
    );
  }
  return bytes;
}

/// Zero-trust bounded file reader and ZIP extractor that enforces limits before
/// reading from disk and during streaming decompression rather than trusting
/// attacker-controlled ZIP header sizes (R4 / R12 / S24).
class BoundedZipReader {
  BoundedZipReader._();

  /// Checks [file] length BEFORE reading and streams it into memory while
  /// enforcing [maxBytes] on actual bytes read.
  static Future<Uint8List> readFileWithCap(
    File file, {
    required int maxBytes,
    String label = 'file',
  }) async {
    if (maxBytes < 0) {
      throw BoundedZipException('Invalid byte cap ($maxBytes) for $label.');
    }
    final declaredLength = await file.length();
    if (declaredLength > maxBytes) {
      throw BoundedZipException(
        'The $label exceeds the maximum allowed size of $maxBytes bytes.',
      );
    }
    final builder = BytesBuilder(copy: false);
    var total = 0;
    await for (final chunk in file.openRead()) {
      total += chunk.length;
      if (total > maxBytes) {
        throw BoundedZipException(
          'The $label exceeds the maximum allowed size of $maxBytes bytes.',
        );
      }
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  /// Checks [file] length BEFORE reading, streams bytes up to [maxBytes], and
  /// decodes them using [encoding] (defaults to UTF-8).
  static Future<String> readFileStringWithCap(
    File file, {
    required int maxBytes,
    String label = 'file',
    Encoding encoding = utf8,
  }) async {
    final bytes = await readFileWithCap(
      file,
      maxBytes: maxBytes,
      label: label,
    );
    return encoding.decode(bytes);
  }

  /// Reads [file] with [limits.maxCompressedBytes] cap and decodes matching ZIP
  /// entries one-by-one via [onEntry], avoiding holding every inflated entry in
  /// memory simultaneously (S24).
  static Future<void> extractZipFileBounded(
    File file, {
    required BoundedZipLimits limits,
    required FutureOr<void> Function(BoundedZipEntry entry) onEntry,
    bool verifyCrc = true,
    bool rejectSymlinks = true,
    bool Function(String entryName)? entryFilter,
  }) async {
    final bytes = await readFileWithCap(
      file,
      maxBytes: limits.maxCompressedBytes,
      label: 'ZIP archive',
    );
    await extractZipBytesBounded(
      bytes,
      limits: limits,
      onEntry: onEntry,
      verifyCrc: verifyCrc,
      rejectSymlinks: rejectSymlinks,
      entryFilter: entryFilter,
    );
  }

  /// Streaming visitor variant of [decodeZipBytesBounded] that inflates and
  /// delivers one [BoundedZipEntry] at a time to [onEntry], letting callers
  /// discard or persist each entry immediately instead of retaining all entries
  /// in RAM simultaneously (S24).
  static Future<void> extractZipBytesBounded(
    Uint8List bytes, {
    required BoundedZipLimits limits,
    required FutureOr<void> Function(BoundedZipEntry entry) onEntry,
    bool verifyCrc = true,
    bool rejectSymlinks = true,
    bool Function(String entryName)? entryFilter,
  }) async {
    if (bytes.length > limits.maxCompressedBytes) {
      throw BoundedZipException(
        'ZIP archive exceeds maximum compressed size of ${limits.maxCompressedBytes} bytes.',
      );
    }

    final input = InputMemoryStream(bytes, byteOrder: ByteOrder.littleEndian);
    final directory = ZipDirectory();
    try {
      directory.read(input, verify: true);
    } on BoundedZipException {
      rethrow;
    } catch (error) {
      throw BoundedZipException('ZIP archive structure is invalid: $error');
    }

    if (directory.filePosition < 0) {
      throw const BoundedZipException(
        'ZIP archive is missing its end-of-central-directory record.',
      );
    }
    if (directory.fileHeaders.length > limits.maxEntries) {
      throw BoundedZipException(
        'ZIP archive contains ${directory.fileHeaders.length} entries, exceeding limit of ${limits.maxEntries}.',
      );
    }

    final totalBudget = BoundedZipBudget(limits.maxTotalUncompressedBytes);

    for (final zfh in directory.fileHeaders) {
      final zf = zfh.file;
      if (zf == null) continue;

      final mode = zfh.externalFileAttributes;
      final entryMode = mode >> 16;

      final isSymlink =
          (zfh.versionMadeBy >> 8 == 3) && ((entryMode & 0xf000) == 0xa000);
      if (isSymlink) {
        if (rejectSymlinks) {
          throw BoundedZipException(
            'Symbolic links are not allowed in archive: ${zf.filename}',
          );
        }
        continue;
      }

      final isDirectory = zf.filename.endsWith('/') ||
          zf.filename.endsWith('\\') ||
          (zfh.versionMadeBy >> 8 == 0 && (mode & 0x10) != 0) ||
          (zfh.versionMadeBy >> 8 == 3 && (entryMode & 0xf000) == 0x4000);
      if (isDirectory) continue;

      if (entryFilter != null && !entryFilter(zf.filename)) {
        continue;
      }

      zf.verify = verifyCrc;
      zf.throwOnError = true;

      final boundedOut = BoundedOutputStream(
        maxEntryBytes: limits.maxEntryUncompressedBytes,
        totalBudget: totalBudget,
      );
      try {
        zf.decompress(boundedOut);
      } on BoundedZipException {
        rethrow;
      } catch (error) {
        throw BoundedZipException(
          'Failed to safely decompress ZIP entry "${zf.filename}": $error',
        );
      }

      await onEntry(
        BoundedZipEntry(
          name: zf.filename,
          bytes: boundedOut.getBytes(),
          mode: entryMode,
        ),
      );
    }
  }

  /// Reads [file] with [limits.maxCompressedBytes] cap and decodes its ZIP
  /// entries using streaming bounded inflation.
  static Future<List<BoundedZipEntry>> decodeZipFileBounded(
    File file, {
    required BoundedZipLimits limits,
    bool verifyCrc = true,
    bool rejectSymlinks = true,
    bool Function(String entryName)? entryFilter,
  }) async {
    final bytes = await readFileWithCap(
      file,
      maxBytes: limits.maxCompressedBytes,
      label: 'ZIP archive',
    );
    return decodeZipBytesBounded(
      bytes,
      limits: limits,
      verifyCrc: verifyCrc,
      rejectSymlinks: rejectSymlinks,
      entryFilter: entryFilter,
    );
  }

  /// Parses the ZIP central directory without inflating entries, validates
  /// entry count and rejects symlinks, then inflates matching file entries
  /// through [BoundedOutputStream] so actual inflated bytes can never exceed
  /// [limits.maxEntryUncompressedBytes] or [limits.maxTotalUncompressedBytes]
  /// even when ZIP headers lie about their sizes.
  static List<BoundedZipEntry> decodeZipBytesBounded(
    Uint8List bytes, {
    required BoundedZipLimits limits,
    bool verifyCrc = true,
    bool rejectSymlinks = true,
    bool Function(String entryName)? entryFilter,
  }) {
    if (bytes.length > limits.maxCompressedBytes) {
      throw BoundedZipException(
        'ZIP archive exceeds maximum compressed size of ${limits.maxCompressedBytes} bytes.',
      );
    }

    final input = InputMemoryStream(bytes, byteOrder: ByteOrder.littleEndian);
    final directory = ZipDirectory();
    try {
      directory.read(input, verify: true);
    } on BoundedZipException {
      rethrow;
    } catch (error) {
      throw BoundedZipException('ZIP archive structure is invalid: $error');
    }

    if (directory.filePosition < 0) {
      throw const BoundedZipException(
        'ZIP archive is missing its end-of-central-directory record.',
      );
    }
    if (directory.fileHeaders.length > limits.maxEntries) {
      throw BoundedZipException(
        'ZIP archive contains ${directory.fileHeaders.length} entries, exceeding limit of ${limits.maxEntries}.',
      );
    }

    final totalBudget = BoundedZipBudget(limits.maxTotalUncompressedBytes);
    final results = <BoundedZipEntry>[];

    for (final zfh in directory.fileHeaders) {
      final zf = zfh.file;
      if (zf == null) continue;

      final mode = zfh.externalFileAttributes;
      final entryMode = mode >> 16;

      final isSymlink =
          (zfh.versionMadeBy >> 8 == 3) && ((entryMode & 0xf000) == 0xa000);
      if (isSymlink) {
        if (rejectSymlinks) {
          throw BoundedZipException(
            'Symbolic links are not allowed in archive: ${zf.filename}',
          );
        }
        continue;
      }

      final isDirectory = zf.filename.endsWith('/') ||
          zf.filename.endsWith('\\') ||
          (zfh.versionMadeBy >> 8 == 0 && (mode & 0x10) != 0) ||
          (zfh.versionMadeBy >> 8 == 3 && (entryMode & 0xf000) == 0x4000);
      if (isDirectory) continue;

      if (entryFilter != null && !entryFilter(zf.filename)) {
        continue;
      }

      // Do NOT trust zf.uncompressedSize to pre-accept or pre-allocate.
      // Enable verify/throwOnError so header/CRC lies are also detected, while
      // BoundedOutputStream hard-aborts mid-inflate at actual byte limits.
      zf.verify = verifyCrc;
      zf.throwOnError = true;

      final boundedOut = BoundedOutputStream(
        maxEntryBytes: limits.maxEntryUncompressedBytes,
        totalBudget: totalBudget,
      );
      try {
        zf.decompress(boundedOut);
      } on BoundedZipException {
        rethrow;
      } catch (error) {
        throw BoundedZipException(
          'Failed to safely decompress ZIP entry "${zf.filename}": $error',
        );
      }

      results.add(
        BoundedZipEntry(
          name: zf.filename,
          bytes: boundedOut.getBytes(),
          mode: entryMode,
        ),
      );
    }

    return results;
  }
}
