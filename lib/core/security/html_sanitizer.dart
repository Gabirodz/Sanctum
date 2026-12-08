import 'package:flutter/material.dart';
import 'package:html/dom.dart' as dom;
import 'package:html/parser.dart' as html_parser;
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:url_launcher/url_launcher.dart';

/// Strict allowlist HTML & CSS sanitizer and Content-Security-Policy builder
/// for untrusted chat messages and character cards rendered in WebViews.
class HtmlSanitizer {
  HtmlSanitizer._();

  /// Elements removed together with their entire subtree (no text preserved).
  static const Set<String> _dropSubtreeTags = {
    'script',
    'iframe',
    'frame',
    'frameset',
    'object',
    'embed',
    'applet',
    'form',
    'input',
    'button',
    'select',
    'textarea',
    'optgroup',
    'option',
    'fieldset',
    'legend',
    'label',
    'datalist',
    'output',
    'base',
    'meta',
    'link',
    'noscript',
    'template',
    'title',
    'head',
    'svg',
    'math',
    'audio',
    'video',
    'source',
    'track',
    'portal',
    'canvas',
    'map',
    'area',
    'param',
    'dialog',
    'slot',
    'picture',
    'marquee',
    'bgsound',
    'isindex',
    'keygen',
  };

  /// Safe formatting and layout elements permitted in sanitized HTML.
  static const Set<String> _allowedTags = {
    'div',
    'span',
    'p',
    'br',
    'hr',
    'b',
    'strong',
    'i',
    'em',
    'u',
    's',
    'del',
    'ins',
    'mark',
    'small',
    'sub',
    'sup',
    'strike',
    'q',
    'cite',
    'abbr',
    'kbd',
    'samp',
    'var',
    'time',
    'wbr',
    'bdi',
    'bdo',
    'ruby',
    'rt',
    'rp',
    'code',
    'pre',
    'blockquote',
    'h1',
    'h2',
    'h3',
    'h4',
    'h5',
    'h6',
    'ul',
    'ol',
    'li',
    'dl',
    'dt',
    'dd',
    'table',
    'thead',
    'tbody',
    'tfoot',
    'tr',
    'th',
    'td',
    'caption',
    'colgroup',
    'col',
    'details',
    'summary',
    'section',
    'article',
    'header',
    'footer',
    'nav',
    'aside',
    'figure',
    'figcaption',
    'main',
    'center',
    'a',
    'img',
    'style',
  };

  static const Set<String> _globalAllowedAttrs = {
    'class',
    'id',
    'title',
    'dir',
    'lang',
    'style',
    'align',
    'valign',
  };

  static const Map<String, Set<String>> _tagAllowedAttrs = {
    'a': {'href'},
    'img': {'src', 'alt', 'width', 'height'},
    'td': {'colspan', 'rowspan', 'scope'},
    'th': {'colspan', 'rowspan', 'scope'},
    'col': {'span'},
    'colgroup': {'span'},
    'ol': {'start', 'type', 'reversed'},
    'details': {'open'},
    'time': {'datetime'},
    'table': {'border', 'cellpadding', 'cellspacing'},
  };

  static const Set<String> _blockedCssProperties = {
    'behavior',
    '-moz-binding',
    'binding',
  };

  static final RegExp _controlCharsRe = RegExp(r'[\x00-\x1F\x7F]');
  static final RegExp _cssControlCharsRe = RegExp(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]');
  static final RegExp _safeClassRe = RegExp(r'^[a-zA-Z0-9_\-\s]+$');
  static final RegExp _safeIdRe = RegExp(r'^[a-zA-Z0-9_\-]+$');
  static final RegExp _safeLangRe = RegExp(r'^[a-zA-Z0-9\-]+$');
  static final RegExp _safeDimensionRe = RegExp(r'^\d{1,4}(px|%)?$', caseSensitive: false);
  static final RegExp _safeCssPropertyRe = RegExp(r'^[a-zA-Z_-][a-zA-Z0-9_-]*$');
  static final RegExp _safeDataImageRe = RegExp(
    r'^data:image/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=\s]+$',
    caseSensitive: false,
  );
  static final RegExp _forbiddenUrlSchemesRe = RegExp(
    r'\b(javascript|vbscript|livescript|mocha|file|intent)\s*:|\bcontent\s*:\s*//|\bdata\s*:\s*(text/html|image/svg\+xml|application/)',
    caseSensitive: false,
  );

  /// Build the strict Content-Security-Policy `<meta>` tag for sandboxed HTML.
  static String buildStrictCspMetaTag({required bool blockRemoteImages}) {
    final imgSrc = blockRemoteImages ? 'data:' : 'data: https:';
    return '<meta http-equiv="Content-Security-Policy" '
        'content="default-src \'none\'; '
        'style-src \'unsafe-inline\'; '
        'img-src $imgSrc; '
        'font-src data:; '
        'script-src \'none\'; '
        'connect-src \'none\'; '
        'frame-src \'none\'; '
        'form-action \'none\'; '
        'base-uri \'none\';">';
  }

  /// Returns true only for safe base64 raster data URIs (png/jpeg/jpg/gif/webp).
  /// Explicitly rejects SVG, HTML, and all other `data:` payloads.
  static bool isSafeDataImageUrl(String rawUrl) {
    final cleaned = rawUrl.trim();
    if (cleaned.isEmpty || _controlCharsRe.hasMatch(cleaned)) {
      return false;
    }
    return _safeDataImageRe.hasMatch(cleaned);
  }

  /// Validates an `<img src>` URL against the current remote-image policy.
  ///
  /// - When [blockRemoteImages] is `true`, only safe base64 raster `data:image/*`
  ///   URIs are permitted.
  /// - When [blockRemoteImages] is `false`, `https://` URIs with a non-empty host
  ///   and safe base64 raster `data:image/*` URIs are permitted.
  /// - Cleartext `http://`, `javascript:`, `file:`, `content:`, `intent:`,
  ///   `data:image/svg+xml`, `data:text/html`, and relative paths are ALWAYS rejected.
  static String? sanitizeImageSrc(
    String rawUrl, {
    required bool blockRemoteImages,
  }) {
    final cleaned = rawUrl.trim();
    if (cleaned.isEmpty || _controlCharsRe.hasMatch(cleaned)) {
      return null;
    }
    if (isSafeDataImageUrl(cleaned)) {
      return cleaned.replaceAll(RegExp(r'\s+'), '');
    }
    if (blockRemoteImages) {
      return null;
    }
    final uri = Uri.tryParse(cleaned);
    if (uri == null) return null;
    // UC3-4: Enforce the same public-HTTPS / private-IP / local-host filter
    // used by SafeNetworkImageProvider so HTML WebViews cannot probe loopback,
    // RFC1918 LAN, link-local, or cloud metadata HTTPS endpoints.
    final validation = EndpointSecurityPolicy.validatePublicHttpsUrl(uri);
    if (validation.allowed) {
      return uri.toString();
    }
    return null;
  }

  /// Sanitize untrusted HTML using a strict DOM allowlist.
  ///
  /// - Drops dangerous elements and their entire subtrees (`script`, `iframe`,
  ///   `object`, `embed`, `form`, `meta`, `base`, `link`, `svg`, `math`, etc.).
  /// - Strips all `on*` event handlers and non-allowlisted attributes.
  /// - Sanitizes both `<style>` blocks and inline `style=""` attributes to prevent
  ///   CSS beacons (`url(...)`, `@import`, `@font-face`) and legacy JS traps.
  /// - Restricts `<a href>` to `https:`/`mailto:` and `<img src>` according to
  ///   [blockRemoteImages].
  static String sanitize(
    String rawHtml, {
    bool blockRemoteImages = true,
    bool openDetails = false,
  }) {
    if (rawHtml.isEmpty) return '';
    final fragment = html_parser.parseFragment(rawHtml);
    _sanitizeChildren(
      fragment,
      blockRemoteImages: blockRemoteImages,
      openDetails: openDetails,
    );
    return fragment.outerHtml;
  }

  static void _sanitizeChildren(
    dom.Node parent, {
    required bool blockRemoteImages,
    required bool openDetails,
  }) {
    final children = parent.nodes.toList(growable: false);
    for (final node in children) {
      if (node is dom.Text) {
        continue;
      }
      if (node is! dom.Element) {
        // Strip comments, doctypes, and processing instructions.
        node.remove();
        continue;
      }

      final tag = (node.localName ?? '').toLowerCase();
      if (_dropSubtreeTags.contains(tag)) {
        node.remove();
        continue;
      }

      if (!_allowedTags.contains(tag)) {
        // Unwrap unknown elements while still sanitizing their children.
        _sanitizeChildren(
          node,
          blockRemoteImages: blockRemoteImages,
          openDetails: openDetails,
        );
        final surviving = node.nodes.toList(growable: false);
        for (final child in surviving) {
          parent.insertBefore(child, node);
        }
        node.remove();
        continue;
      }

      if (tag == 'style') {
        node.attributes.clear();
        final cleanedCss = sanitizeStyleSheet(node.text);
        if (cleanedCss.isEmpty) {
          node.remove();
        } else {
          node.nodes
            ..clear()
            ..add(dom.Text(cleanedCss));
        }
        continue;
      }

      final keepElement = _sanitizeElementAttributes(
        node,
        tag,
        blockRemoteImages: blockRemoteImages,
        openDetails: openDetails,
      );
      if (!keepElement) {
        node.remove();
        continue;
      }

      _sanitizeChildren(
        node,
        blockRemoteImages: blockRemoteImages,
        openDetails: openDetails,
      );
    }
  }

  /// Returns `false` if the element itself should be removed (e.g., an `<img>`
  /// whose `src` was blocked or invalid).
  static bool _sanitizeElementAttributes(
    dom.Element element,
    String tag, {
    required bool blockRemoteImages,
    required bool openDetails,
  }) {
    final tagSpecific = _tagAllowedAttrs[tag] ?? const <String>{};
    final originalEntries = element.attributes.entries.toList(growable: false);
    element.attributes.clear();

    var hasValidImgSrc = false;
    var hasValidHref = false;

    for (final entry in originalEntries) {
      final rawKey = entry.key;
      // Drop any namespaced attribute (e.g., xlink:href, xml:base).
      if (rawKey is! String) continue;

      final attrName = rawKey.toLowerCase().trim();
      if (attrName.isEmpty || attrName.startsWith('on')) continue;

      final allowed = _globalAllowedAttrs.contains(attrName) ||
          tagSpecific.contains(attrName);
      if (!allowed) continue;

      final rawValue = entry.value;
      switch (attrName) {
        case 'href':
          if (tag == 'a') {
            final uri = ExternalUrlGuard.parseAllowedExternalUri(rawValue);
            if (uri != null) {
              element.attributes['href'] = uri.toString();
              hasValidHref = true;
            }
          }
          break;
        case 'src':
          if (tag == 'img') {
            final safeSrc = sanitizeImageSrc(
              rawValue,
              blockRemoteImages: blockRemoteImages,
            );
            if (safeSrc != null) {
              element.attributes['src'] = safeSrc;
              hasValidImgSrc = true;
            }
          }
          break;
        case 'style':
          final safeStyle = sanitizeInlineStyle(rawValue);
          if (safeStyle.isNotEmpty) {
            element.attributes['style'] = safeStyle;
          }
          break;
        case 'class':
          final trimmed = rawValue.trim();
          if (trimmed.isNotEmpty && _safeClassRe.hasMatch(trimmed)) {
            element.attributes['class'] = trimmed;
          }
          break;
        case 'id':
          final trimmed = rawValue.trim();
          if (trimmed.isNotEmpty &&
              trimmed != 'measure-root' &&
              _safeIdRe.hasMatch(trimmed)) {
            element.attributes['id'] = trimmed;
          }
          break;
        case 'title':
        case 'alt':
        case 'datetime':
          final cleaned = rawValue.replaceAll(_controlCharsRe, '').trim();
          if (cleaned.isNotEmpty) {
            element.attributes[attrName] = cleaned;
          }
          break;
        case 'dir':
          final lower = rawValue.trim().toLowerCase();
          if (lower == 'ltr' || lower == 'rtl' || lower == 'auto') {
            element.attributes['dir'] = lower;
          }
          break;
        case 'lang':
          final trimmed = rawValue.trim();
          if (trimmed.isNotEmpty && _safeLangRe.hasMatch(trimmed)) {
            element.attributes['lang'] = trimmed;
          }
          break;
        case 'align':
          final lower = rawValue.trim().toLowerCase();
          if (lower == 'left' ||
              lower == 'right' ||
              lower == 'center' ||
              lower == 'justify') {
            element.attributes['align'] = lower;
          }
          break;
        case 'valign':
          final lower = rawValue.trim().toLowerCase();
          if (lower == 'top' ||
              lower == 'middle' ||
              lower == 'bottom' ||
              lower == 'baseline') {
            element.attributes['valign'] = lower;
          }
          break;
        case 'width':
        case 'height':
          final trimmed = rawValue.trim();
          if (_safeDimensionRe.hasMatch(trimmed)) {
            element.attributes[attrName] = trimmed;
          }
          break;
        case 'colspan':
        case 'rowspan':
        case 'span':
          final parsed = int.tryParse(rawValue.trim());
          if (parsed != null && parsed >= 1 && parsed <= 100) {
            element.attributes[attrName] = parsed.toString();
          }
          break;
        case 'scope':
          final lower = rawValue.trim().toLowerCase();
          if (lower == 'row' ||
              lower == 'col' ||
              lower == 'rowgroup' ||
              lower == 'colgroup') {
            element.attributes['scope'] = lower;
          }
          break;
        case 'start':
          final parsed = int.tryParse(rawValue.trim());
          if (parsed != null && parsed >= -10000 && parsed <= 10000) {
            element.attributes['start'] = parsed.toString();
          }
          break;
        case 'type':
          final trimmed = rawValue.trim();
          if (tag == 'ol' &&
              (trimmed == '1' ||
                  trimmed == 'a' ||
                  trimmed == 'A' ||
                  trimmed == 'i' ||
                  trimmed == 'I')) {
            element.attributes['type'] = trimmed;
          }
          break;
        case 'reversed':
        case 'open':
          element.attributes[attrName] = '';
          break;
        case 'border':
          final trimmed = rawValue.trim();
          if (trimmed == '0' || trimmed == '1') {
            element.attributes['border'] = trimmed;
          }
          break;
        case 'cellpadding':
        case 'cellspacing':
          final parsed = int.tryParse(rawValue.trim());
          if (parsed != null && parsed >= 0 && parsed <= 50) {
            element.attributes[attrName] = parsed.toString();
          }
          break;
      }
    }

    if (tag == 'img' && !hasValidImgSrc) {
      return false;
    }
    if (tag == 'a' && hasValidHref) {
      element.attributes['rel'] = 'noopener noreferrer';
    }
    if (tag == 'details' && openDetails) {
      element.attributes['open'] = '';
    }
    return true;
  }

  /// Sanitize an inline `style="..."` attribute value.
  static String sanitizeInlineStyle(String rawStyle) {
    if (rawStyle.trim().isEmpty) return '';
    final normalized = _normalizeCss(rawStyle);
    if (normalized.isEmpty) return '';

    final declarations = _splitCssDeclarations(normalized);
    final safeDeclarations = <String>[];
    for (final rawDecl in declarations) {
      final decl = _sanitizeCssDeclaration(rawDecl);
      if (decl != null) {
        safeDeclarations.add(decl);
      }
    }
    return safeDeclarations.join('; ');
  }

  /// Sanitize a `<style>` stylesheet block.
  ///
  /// Strips comments, decodes CSS escape obfuscations, removes `@import`,
  /// `@charset`, `@namespace`, and `@font-face` rules, removes `<` (preventing
  /// `</style>` breakout), and strips all external `url(...)`, `image-set(...)`,
  /// `expression(...)`, and dangerous schemes/properties.
  static String sanitizeStyleSheet(String rawCss) {
    if (rawCss.trim().isEmpty) return '';
    var css = _normalizeCss(rawCss);
    // Prevent any raw-text breakout such as `</style>`.
    css = css.replaceAll('<', '');
    // Remove dangerous at-rules before scanning blocks.
    css = _stripAtRules(css);
    // Sanitize declarations inside `{ ... }` blocks (dropping declarations with
    // disallowed `url(...)`, `image-set(...)`, `expression(...)`, etc.).
    css = _sanitizeRuleBlocks(css);
    // Final defense-in-depth sweep on selectors/residual text and backslashes (R27).
    css = _stripDangerousCssFunctions(css).sanitized;
    css = css.replaceAll('\\', '');
    if (_forbiddenUrlSchemesRe.hasMatch(css) ||
        RegExp(r'@\s*import\b', caseSensitive: false).hasMatch(css) ||
        RegExp(r'\bexpression\s*\(', caseSensitive: false).hasMatch(css)) {
      css = css
          .replaceAll(_forbiddenUrlSchemesRe, '')
          .replaceAll(RegExp(r'@\s*import[^;}\n]*;?', caseSensitive: false), '')
          .replaceAll(RegExp(r'\bexpression\s*\([^)]*\)', caseSensitive: false), '');
    }
    return css.trim();
  }

  static String _normalizeCss(String input) {
    var s = input.replaceAll(_cssControlCharsRe, '');
    // Strip comments, decode CSS backslash escapes, then strip comments again
    // to defeat escape-encoded comment splitting.
    s = _stripCssComments(s);
    s = _decodeCssEscapes(s);
    s = _stripCssComments(s);
    return s;
  }

  static String _stripCssComments(String input) {
    final out = StringBuffer();
    var i = 0;
    while (i < input.length) {
      if (i + 1 < input.length && input[i] == '/' && input[i + 1] == '*') {
        final end = input.indexOf('*/', i + 2);
        if (end == -1) {
          break;
        }
        i = end + 2;
      } else {
        out.write(input[i]);
        i++;
      }
    }
    return out.toString();
  }

  /// Decodes CSS backslash escapes (`\75`, `\000072 `, `\r`, line continuations)
  /// so obfuscated tokens like `\75\72\6c(...)` or `\40import` become plain text
  /// before allowlist/denylist checks.
  static String _decodeCssEscapes(String input) {
    final out = StringBuffer();
    var i = 0;
    while (i < input.length) {
      if (input[i] != '\\') {
        out.write(input[i]);
        i++;
        continue;
      }
      if (i + 1 >= input.length) {
        break;
      }
      final next = input[i + 1];
      // Line continuation: backslash + newline is removed in CSS.
      if (next == '\n' || next == '\f') {
        i += 2;
        continue;
      }
      if (next == '\r') {
        i += (i + 2 < input.length && input[i + 2] == '\n') ? 3 : 2;
        continue;
      }
      if (_isHexDigit(next.codeUnitAt(0))) {
        var j = i + 1;
        while (j < input.length &&
            j - (i + 1) < 6 &&
            _isHexDigit(input.codeUnitAt(j))) {
          j++;
        }
        final hex = input.substring(i + 1, j);
        // Optional single whitespace character terminates a hex escape in CSS.
        if (j < input.length) {
          final ws = input[j];
          if (ws == ' ' || ws == '\t' || ws == '\n' || ws == '\f') {
            j++;
          } else if (ws == '\r') {
            j += (j + 1 < input.length && input[j + 1] == '\n') ? 2 : 1;
          }
        }
        final cp = int.tryParse(hex, radix: 16);
        if (cp != null &&
            cp > 0 &&
            cp <= 0x10FFFF &&
            !(cp >= 0xD800 && cp <= 0xDFFF)) {
          // Drop control chars (except tab/newline) after decoding.
          if (cp >= 0x20 && cp != 0x7F) {
            out.writeCharCode(cp);
          }
        }
        i = j;
        continue;
      }
      // Escaped literal character (e.g. `u\rl(` -> `url(`).
      out.write(next);
      i += 2;
    }
    return out.toString();
  }

  static bool _isHexDigit(int codeUnit) {
    return (codeUnit >= 0x30 && codeUnit <= 0x39) ||
        (codeUnit >= 0x41 && codeUnit <= 0x46) ||
        (codeUnit >= 0x61 && codeUnit <= 0x66);
  }

  static bool _isIdentChar(int codeUnit) {
    return (codeUnit >= 0x30 && codeUnit <= 0x39) ||
        (codeUnit >= 0x41 && codeUnit <= 0x5A) ||
        (codeUnit >= 0x61 && codeUnit <= 0x7A) ||
        codeUnit == 0x2D || // -
        codeUnit == 0x5F; // _
  }

  /// Removes `@import`, `@charset`, `@namespace` statements and `@font-face` blocks.
  static String _stripAtRules(String css) {
    final out = StringBuffer();
    final lower = css.toLowerCase();
    var i = 0;

    while (i < css.length) {
      if (css[i] == '@') {
        var j = i + 1;
        while (j < css.length && _isWhitespace(css.codeUnitAt(j))) {
          j++;
        }
        final nameStart = j;
        while (j < css.length && _isIdentChar(css.codeUnitAt(j))) {
          j++;
        }
        final atName = lower.substring(nameStart, j);

        if (atName == 'import' || atName == 'charset' || atName == 'namespace') {
          i = _skipStatement(css, j);
          continue;
        }
        if (atName == 'font-face') {
          i = _skipBlock(css, j);
          continue;
        }
      }
      out.write(css[i]);
      i++;
    }
    return out.toString();
  }

  static bool _isWhitespace(int codeUnit) {
    return codeUnit == 0x20 ||
        codeUnit == 0x09 ||
        codeUnit == 0x0A ||
        codeUnit == 0x0D ||
        codeUnit == 0x0C;
  }

  static int _skipStatement(String css, int start) {
    var i = start;
    String? quote;
    var parenDepth = 0;
    while (i < css.length) {
      final ch = css[i];
      if (quote != null) {
        if (ch == quote) quote = null;
      } else {
        if (ch == '"' || ch == "'") {
          quote = ch;
        } else if (ch == '(') {
          parenDepth++;
        } else if (ch == ')' && parenDepth > 0) {
          parenDepth--;
        } else if (parenDepth == 0 && ch == ';') {
          return i + 1;
        } else if (parenDepth == 0 && (ch == '}' || ch == '\n')) {
          return ch == '}' ? i : i + 1;
        }
      }
      i++;
    }
    return css.length;
  }

  static int _skipBlock(String css, int start) {
    var i = start;
    String? quote;
    var braceDepth = 0;
    var seenOpen = false;
    while (i < css.length) {
      final ch = css[i];
      if (quote != null) {
        if (ch == quote) quote = null;
      } else {
        if (ch == '"' || ch == "'") {
          quote = ch;
        } else if (ch == '{') {
          braceDepth++;
          seenOpen = true;
        } else if (ch == '}') {
          if (braceDepth > 0) braceDepth--;
          if (seenOpen && braceDepth == 0) {
            return i + 1;
          }
        } else if (!seenOpen && ch == ';') {
          return i + 1;
        }
      }
      i++;
    }
    return css.length;
  }

  /// Strips `url(...)` (unless it is a safe base64 raster `data:image/*` URI),
  /// `image-set(...)`, `-webkit-image-set(...)`, `expression(...)`, and `src(...)`.
  ///
  /// Returns both the sanitized text and whether any disallowed function call
  /// was encountered.
  static ({String sanitized, bool hadBlockedFunction})
      _stripDangerousCssFunctions(String css) {
    const blockedFunctions = <String>{
      'url',
      'image-set',
      '-webkit-image-set',
      'expression',
      'src',
    };

    final out = StringBuffer();
    final lower = css.toLowerCase();
    var hadBlocked = false;
    var i = 0;

    while (i < css.length) {
      final ch = css[i];
      // Preserve quoted strings intact unless they are inside a matched function.
      if (ch == '"' || ch == "'") {
        final end = _findClosingQuote(css, i);
        out.write(css.substring(i, end));
        i = end;
        continue;
      }

      final prevIsIdent = i > 0 && _isIdentChar(css.codeUnitAt(i - 1));
      if (!prevIsIdent && _isIdentChar(css.codeUnitAt(i))) {
        var j = i;
        while (j < css.length && _isIdentChar(css.codeUnitAt(j))) {
          j++;
        }
        final fnName = lower.substring(i, j);
        var k = j;
        while (k < css.length && _isWhitespace(css.codeUnitAt(k))) {
          k++;
        }
        if (blockedFunctions.contains(fnName) && k < css.length && css[k] == '(') {
          final closeIdx = _findClosingParen(css, k);
          final innerRaw = css.substring(
            k + 1,
            closeIdx > k ? closeIdx - 1 : css.length,
          );
          if (fnName == 'url') {
            final unquoted = _unquoteCssString(innerRaw.trim());
            if (isSafeDataImageUrl(unquoted)) {
              final compact = unquoted.replaceAll(RegExp(r'\s+'), '');
              out.write('url("$compact")');
            } else {
              hadBlocked = true;
            }
          } else {
            hadBlocked = true;
          }
          i = closeIdx;
          continue;
        }
      }

      out.write(ch);
      i++;
    }
    return (sanitized: out.toString(), hadBlockedFunction: hadBlocked);
  }

  static int _findClosingQuote(String input, int start) {
    final quote = input[start];
    var i = start + 1;
    while (i < input.length) {
      if (input[i] == quote) {
        return i + 1;
      }
      i++;
    }
    return input.length;
  }

  static int _findClosingParen(String input, int openParenIndex) {
    var depth = 0;
    String? quote;
    var i = openParenIndex;
    while (i < input.length) {
      final ch = input[i];
      if (quote != null) {
        if (ch == quote) quote = null;
      } else {
        if (ch == '"' || ch == "'") {
          quote = ch;
        } else if (ch == '(') {
          depth++;
        } else if (ch == ')') {
          depth--;
          if (depth == 0) {
            return i + 1;
          }
        }
      }
      i++;
    }
    return input.length;
  }

  static String _unquoteCssString(String value) {
    if (value.length >= 2) {
      final first = value[0];
      final last = value[value.length - 1];
      if ((first == '"' && last == '"') || (first == "'" && last == "'")) {
        return value.substring(1, value.length - 1).trim();
      }
    }
    return value;
  }

  static List<String> _splitCssDeclarations(String block) {
    final parts = <String>[];
    final current = StringBuffer();
    String? quote;
    var parenDepth = 0;

    for (var i = 0; i < block.length; i++) {
      final ch = block[i];
      if (quote != null) {
        current.write(ch);
        if (ch == quote) quote = null;
      } else {
        if (ch == '"' || ch == "'") {
          quote = ch;
          current.write(ch);
        } else if (ch == '(') {
          parenDepth++;
          current.write(ch);
        } else if (ch == ')' && parenDepth > 0) {
          parenDepth--;
          current.write(ch);
        } else if (ch == ';' && parenDepth == 0) {
          parts.add(current.toString());
          current.clear();
        } else {
          current.write(ch);
        }
      }
    }
    if (current.isNotEmpty) {
      parts.add(current.toString());
    }
    return parts;
  }

  static String? _sanitizeCssDeclaration(String rawDecl) {
    final trimmed = rawDecl.trim();
    if (trimmed.isEmpty) return null;

    // R27: Reject any declaration that still contains a backslash after CSS
    // escape decoding (e.g., double-escaped `\5c 75rl(...)` -> `\75rl(...)`).
    if (trimmed.contains('\\')) return null;

    final colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) return null;

    final prop = trimmed.substring(0, colonIdx).trim().toLowerCase();
    if (!_safeCssPropertyRe.hasMatch(prop) || _blockedCssProperties.contains(prop)) {
      return null;
    }

    final rawValue = trimmed.substring(colonIdx + 1).trim();
    if (rawValue.isEmpty) return null;

    // Drop the declaration outright if it references any blocked CSS function
    // (external `url(...)`, `image-set(...)`, `expression(...)`, `src(...)`).
    final stripped = _stripDangerousCssFunctions(rawValue);
    if (stripped.hadBlockedFunction) {
      return null;
    }
    final value = stripped.sanitized.trim();
    if (value.isEmpty) return null;

    // Reject residual dangerous tokens, backslashes (R27), or schemes.
    if (value.contains('\\') ||
        value.contains('<') ||
        value.contains('>') ||
        _forbiddenUrlSchemesRe.hasMatch(value) ||
        RegExp(r'@\s*import\b', caseSensitive: false).hasMatch(value) ||
        RegExp(r'\bexpression\s*\(', caseSensitive: false).hasMatch(value)) {
      return null;
    }

    // U-5: `position: fixed` lets untrusted HTML pin a full-viewport overlay
    // (for example a disguised link) above the rest of the message content.
    if (prop == 'position' &&
        RegExp(r'\bfixed\b', caseSensitive: false).hasMatch(value)) {
      return null;
    }

    return '$prop: $value';
  }

  /// Walks `{ ... }` blocks in a stylesheet, preserving nested `@media`/`@keyframes`
  /// while sanitizing leaf declaration lists inside style rules.
  static String _sanitizeRuleBlocks(String css) {
    final out = StringBuffer();
    var i = 0;
    while (i < css.length) {
      final openIdx = css.indexOf('{', i);
      if (openIdx == -1) {
        // Ignore stray trailing non-block text outside `{ ... }`.
        break;
      }
      final selector = css.substring(i, openIdx).trim();
      final closeIdx = _findMatchingBrace(css, openIdx);
      final inner = css.substring(
        openIdx + 1,
        closeIdx > openIdx ? closeIdx - 1 : css.length,
      );

      // Reject selectors containing forbidden tokens or residual backslashes (R27).
      if (selector.isEmpty ||
          selector.contains('\\') ||
          _forbiddenUrlSchemesRe.hasMatch(selector) ||
          RegExp(r'@\s*(import|charset|namespace|font-face)\b', caseSensitive: false)
              .hasMatch(selector)) {
        i = closeIdx;
        continue;
      }

      // If inner itself contains `{`, recurse (e.g., @media or @keyframes).
      if (inner.contains('{')) {
        final sanitizedInner = _sanitizeRuleBlocks(inner);
        if (sanitizedInner.trim().isNotEmpty) {
          out.write('$selector { $sanitizedInner }\n');
        }
      } else {
        final decls = _splitCssDeclarations(inner);
        final safeDecls = <String>[];
        for (final rawDecl in decls) {
          final safe = _sanitizeCssDeclaration(rawDecl);
          if (safe != null) safeDecls.add(safe);
        }
        if (safeDecls.isNotEmpty) {
          out.write('$selector { ${safeDecls.join('; ')}; }\n');
        }
      }
      i = closeIdx;
    }
    return out.toString();
  }

  static int _findMatchingBrace(String input, int openBraceIndex) {
    var depth = 0;
    String? quote;
    var i = openBraceIndex;
    while (i < input.length) {
      final ch = input[i];
      if (quote != null) {
        if (ch == quote) quote = null;
      } else {
        if (ch == '"' || ch == "'") {
          quote = ch;
        } else if (ch == '{') {
          depth++;
        } else if (ch == '}') {
          depth--;
          if (depth == 0) {
            return i + 1;
          }
        }
      }
      i++;
    }
    return input.length;
  }
}

/// Shared guard for validating and confirming external URL launches initiated
/// from untrusted chat content (Markdown links and WebView link taps).
class ExternalUrlGuard {
  ExternalUrlGuard._();

  static final RegExp _controlCharsRe = RegExp(r'[\x00-\x1F\x7F]');

  /// Allows ONLY `https` (with a non-empty host) and `mailto` (with a non-empty
  /// recipient path). Explicitly rejects `http`, `intent`, `file`, `content`,
  /// `javascript`, `vbscript`, `tel`, `sms`, `data`, and all other schemes.
  static bool isAllowedExternalUri(Uri uri) {
    final scheme = uri.scheme.toLowerCase();
    if (scheme == 'https') {
      return uri.host.trim().isNotEmpty;
    }
    if (scheme == 'mailto') {
      return uri.path.trim().isNotEmpty;
    }
    return false;
  }

  /// Parses [rawUrl] and returns a validated [Uri] if allowed, or `null` if
  /// malformed or using a disallowed scheme.
  static Uri? parseAllowedExternalUri(String rawUrl) {
    final trimmed = rawUrl.trim();
    if (trimmed.isEmpty || _controlCharsRe.hasMatch(trimmed)) {
      return null;
    }
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !isAllowedExternalUri(uri)) {
      return null;
    }
    return uri;
  }

  /// Validates [rawUrl], shows a confirmation dialog displaying the complete
  /// destination URL, and launches it externally ONLY after explicit confirmation.
  ///
  /// When [rawUrl] uses a disallowed scheme, displays a SnackBar explaining that
  /// the unsafe link scheme was blocked and returns `false`.
  static Future<bool> confirmAndLaunchExternalUrl(
    BuildContext context,
    String rawUrl, {
    Future<bool> Function(Uri)? launcher,
  }) async {
    final uri = parseAllowedExternalUri(rawUrl);
    if (uri == null) {
      if (context.mounted) {
        final parsedRaw = Uri.tryParse(rawUrl.trim());
        final rawScheme = parsedRaw?.scheme.toLowerCase() ?? '';
        final message = rawScheme == 'http'
            ? 'Blocked insecure link (http:). Only https and mailto links are allowed.'
            : rawScheme.isNotEmpty
                ? 'Blocked unsafe link scheme ($rawScheme:). Only https and mailto links are allowed.'
                : 'Blocked invalid or unsafe external link.';
        ScaffoldMessenger.maybeOf(context)?.showSnackBar(
          SnackBar(
            content: Text(message),
            duration: const Duration(seconds: 3),
          ),
        );
      }
      return false;
    }

    if (!context.mounted) return false;

    final fullUrl = uri.toString();
    final isMailto = uri.scheme.toLowerCase() == 'mailto';

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Row(
          children: [
            Icon(isMailto ? Icons.email_outlined : Icons.open_in_new, size: 22),
            const SizedBox(width: 8),
            Expanded(
              child: Text(isMailto ? 'Open Email Link?' : 'Open External Link?'),
            ),
          ],
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              isMailto
                  ? 'You are about to open this email address in an external app:'
                  : 'You are about to open this external URL outside Sanctum:',
            ),
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: Theme.of(dialogContext)
                    .colorScheme
                    .surfaceContainerHighest
                    .withValues(alpha: 0.6),
                borderRadius: BorderRadius.circular(8),
              ),
              child: SelectableText(
                fullUrl,
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 12,
                ),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: const Text('Open'),
          ),
        ],
      ),
    );

    if (confirmed != true) return false;

    if (launcher != null) {
      return launcher(uri);
    }
    return launchUrl(uri, mode: LaunchMode.externalApplication);
  }
}
