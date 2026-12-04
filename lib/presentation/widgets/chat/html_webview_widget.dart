import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_inappwebview/flutter_inappwebview.dart';
import 'package:html/dom.dart' as dom;
import 'package:html/parser.dart' as html_parser;
import 'package:native_tavern/core/security/html_sanitizer.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';

/// Widget that renders complex HTML content inside a hardened, JavaScript-disabled
/// WebView with allowlist HTML/CSS sanitization and a strict CSP.
class HtmlWebViewWidget extends StatefulWidget {
  final String htmlContent;
  final Color backgroundColor;
  final Color textColor;
  final double? fontSize;
  final VoidCallback? onLongPress;

  /// Unique key to force rebuild when content changes significantly.
  final String? contentKey;

  /// When `true` (default), remote images are stripped from the sanitized HTML,
  /// blocked by CSP (`img-src data:`), and blocked at the WebView network layer.
  final bool blockRemoteImages;

  /// Optional external URL launcher override (used in tests).
  final Future<bool> Function(Uri)? urlLauncher;

  const HtmlWebViewWidget({
    super.key,
    required this.htmlContent,
    this.backgroundColor = Colors.transparent,
    this.textColor = AppTheme.textPrimary,
    this.fontSize,
    this.onLongPress,
    this.contentKey,
    this.blockRemoteImages = true,
    this.urlLauncher,
  });

  /// Build the hardened [InAppWebViewSettings] used for untrusted chat HTML.
  static InAppWebViewSettings buildHardenedSettings({
    required bool blockRemoteImages,
  }) {
    return InAppWebViewSettings(
      transparentBackground: true,
      disableHorizontalScroll: false,
      disableVerticalScroll: false,
      supportZoom: false,
      javaScriptEnabled: false,
      javaScriptCanOpenWindowsAutomatically: false,
      allowFileAccess: false,
      allowContentAccess: false,
      allowFileAccessFromFileURLs: false,
      allowUniversalAccessFromFileURLs: false,
      supportMultipleWindows: false,
      blockNetworkImage: blockRemoteImages,
      blockNetworkLoads: blockRemoteImages,
      mediaPlaybackRequiresUserGesture: true,
      allowsInlineMediaPlayback: false,
      useShouldOverrideUrlLoading: true,
      allowsBackForwardNavigationGestures: false,
      iframeAllowFullscreen: false,
      thirdPartyCookiesEnabled: false,
      geolocationEnabled: false,
    );
  }

  /// Build the sanitized, CSP-protected, scriptless HTML document rendered in the WebView.
  static String buildSafeHtmlDocument({
    required String rawHtml,
    required Color textColor,
    required double fontSize,
    required bool blockRemoteImages,
  }) {
    final textColorHex = _colorToRgba(textColor);
    final sanitizedContent = HtmlSanitizer.sanitize(
      rawHtml,
      blockRemoteImages: blockRemoteImages,
      openDetails: true,
    );
    final cspMeta = HtmlSanitizer.buildStrictCspMetaTag(
      blockRemoteImages: blockRemoteImages,
    );

    return '''
<!DOCTYPE html>
<html>
<head>
  $cspMeta
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
  <style>
    * {
      box-sizing: border-box;
      -webkit-tap-highlight-color: transparent;
    }
    html, body {
      margin: 0;
      padding: 0;
      background-color: transparent;
      color: $textColorHex;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      font-size: ${fontSize}px;
      line-height: 1.5;
      width: 100%;
      height: auto;
      min-height: 0;
      word-wrap: break-word;
      overflow-wrap: anywhere;
    }
    #measure-root {
      display: flow-root;
      width: 100%;
      padding: 8px;
    }
    details, details[open], summary {
      overflow: visible;
    }
    img {
      max-width: 100%;
      height: auto;
      border-radius: 8px;
      display: block;
    }
    a {
      color: #7C4DFF;
      text-decoration: underline;
    }
    h1, h2, h3, h4, h5, h6 {
      margin-top: 0.5em;
      margin-bottom: 0.3em;
      font-weight: bold;
    }
    h1 { font-size: 1.8em; }
    h2 { font-size: 1.5em; }
    h3 { font-size: 1.3em; }
    h4 { font-size: 1.1em; }
    p {
      margin: 0 0 0.5em 0;
    }
    table {
      border-collapse: collapse;
      max-width: 100%;
    }
    ::-webkit-scrollbar {
      width: 6px;
      height: 6px;
    }
    ::-webkit-scrollbar-track {
      background: transparent;
    }
    ::-webkit-scrollbar-thumb {
      background: rgba(255,255,255,0.2);
      border-radius: 3px;
    }
  </style>
</head>
<body>
<div id="measure-root">
$sanitizedContent
</div>
</body>
</html>
''';
  }

  static String _colorToRgba(Color color) {
    final r = (color.r * 255).round();
    final g = (color.g * 255).round();
    final b = (color.b * 255).round();
    return 'rgba($r, $g, $b, ${color.a})';
  }

  @override
  State<HtmlWebViewWidget> createState() => _HtmlWebViewWidgetState();
}

class _HtmlWebViewWidgetState extends State<HtmlWebViewWidget> {
  static const double _minHeight = 60.0;
  static const double _defaultMaxHeight = 420.0;
  static const double _expandedMaxHeight = 1200.0;
  static const double _expandToggleThreshold = 240.0;

  late double _estimatedHeight;
  late double _contentHeight;
  double? _nativeMeasuredHeight;
  bool _isExpanded = false;
  bool _isLoading = true;
  bool _hasError = false;
  String? _errorMessage;
  InAppWebViewController? _webViewController;
  int _heightUpdateCount = 0;
  bool _isReloading = false;

  @override
  void initState() {
    super.initState();
    _estimatedHeight = _computeInitialHeight();
    _contentHeight = _estimatedHeight.clamp(_minHeight, _defaultMaxHeight);

    // Auto-hide loading indicator after a short fallback timeout.
    Future.delayed(const Duration(seconds: 2), () {
      if (mounted && _isLoading) {
        setState(() => _isLoading = false);
      }
    });
  }

  @override
  void dispose() {
    debugPrint('🌐 WebView disposing');
    _webViewController = null;
    super.dispose();
  }

  @override
  void didUpdateWidget(HtmlWebViewWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    final contentChanged = widget.htmlContent != oldWidget.htmlContent;
    final keyChanged =
        widget.contentKey != oldWidget.contentKey && widget.contentKey != null;
    final styleChanged = widget.fontSize != oldWidget.fontSize ||
        widget.textColor != oldWidget.textColor;
    final policyChanged =
        widget.blockRemoteImages != oldWidget.blockRemoteImages;

    if (contentChanged || keyChanged || styleChanged || policyChanged) {
      debugPrint(
        '🌐 didUpdateWidget: contentChanged=$contentChanged, '
        'keyChanged=$keyChanged, styleChanged=$styleChanged, '
        'policyChanged=$policyChanged',
      );
      _reloadContent(updateSettings: policyChanged);
    }
  }

  double _computeInitialHeight() {
    final sanitized = HtmlSanitizer.sanitize(
      widget.htmlContent,
      blockRemoteImages: widget.blockRemoteImages,
      openDetails: true,
    );
    return estimateHtmlWebViewHeight(
      sanitized,
      fontSize: widget.fontSize ?? 14.0,
    );
  }

  double get _effectiveContainerHeight {
    final target = _nativeMeasuredHeight ?? _contentHeight;
    final cap = _isExpanded ? _expandedMaxHeight : _defaultMaxHeight;
    return target.clamp(_minHeight, cap);
  }

  bool get _showExpandToggle {
    final candidate = _nativeMeasuredHeight ?? _estimatedHeight;
    return candidate >= _expandToggleThreshold;
  }

  Future<void> _reloadContent({bool updateSettings = false}) async {
    if (_isReloading) {
      debugPrint('🌐 Reload already in progress, skipping');
      return;
    }

    final controller = _webViewController;
    if (controller != null && mounted) {
      _isReloading = true;
      final nextEstimate = _computeInitialHeight();
      setState(() {
        _isLoading = true;
        _hasError = false;
        _errorMessage = null;
        _heightUpdateCount = 0;
        _nativeMeasuredHeight = null;
        _estimatedHeight = nextEstimate;
        _contentHeight = nextEstimate.clamp(_minHeight, _defaultMaxHeight);
      });

      try {
        if (updateSettings) {
          await controller.setSettings(
            settings: HtmlWebViewWidget.buildHardenedSettings(
              blockRemoteImages: widget.blockRemoteImages,
            ),
          );
        }
        await controller.loadData(
          data: _buildHtml(),
          mimeType: 'text/html',
          encoding: 'utf-8',
          baseUrl: WebUri('about:blank'),
        );
      } catch (e) {
        debugPrint('🌐 Error reloading content: $e');
        if (mounted) {
          setState(() => _isLoading = false);
        }
      } finally {
        _isReloading = false;
      }
    }
  }

  String _buildHtml() {
    return HtmlWebViewWidget.buildSafeHtmlDocument(
      rawHtml: widget.htmlContent,
      textColor: widget.textColor,
      fontSize: widget.fontSize ?? 14.0,
      blockRemoteImages: widget.blockRemoteImages,
    );
  }

  void _handleContentSizeChanged(Size newContentSize) {
    if (!mounted) return;
    final measured = newContentSize.height;
    if (!measured.isFinite || measured <= 10) return;

    _heightUpdateCount++;
    final resolved = resolveHtmlWebViewHeight(
      currentHeight: _nativeMeasuredHeight ?? _contentHeight,
      measuredHeight: measured,
      updateCount: _heightUpdateCount,
    );
    if (resolved == null) return;

    setState(() {
      _nativeMeasuredHeight = resolved;
      _contentHeight = resolved;
      _isLoading = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final fullHtml = _buildHtml();

    if (_hasError) {
      return Container(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Icon(Icons.error_outline, color: Colors.orange),
            const SizedBox(height: 8),
            Text(
              'Failed to render HTML content',
              style: TextStyle(color: widget.textColor),
            ),
            if (_errorMessage != null)
              Text(
                _errorMessage!,
                style: const TextStyle(color: AppTheme.textMuted, fontSize: 12),
              ),
          ],
        ),
      );
    }

    return GestureDetector(
      onLongPress: widget.onLongPress,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          AnimatedContainer(
            duration: const Duration(milliseconds: 200),
            curve: Curves.easeOut,
            clipBehavior: Clip.hardEdge,
            decoration: const BoxDecoration(),
            constraints: const BoxConstraints(minHeight: _minHeight),
            height: _effectiveContainerHeight,
            child: Stack(
              children: [
                InAppWebView(
                  initialData: InAppWebViewInitialData(
                    data: fullHtml,
                    mimeType: 'text/html',
                    encoding: 'utf-8',
                    baseUrl: WebUri('about:blank'),
                  ),
                  initialSettings: HtmlWebViewWidget.buildHardenedSettings(
                    blockRemoteImages: widget.blockRemoteImages,
                  ),
                  onWebViewCreated: (controller) {
                    debugPrint('🌐 WebView created (JS disabled, CSP active)');
                    _webViewController = controller;
                  },
                  onContentSizeChanged:
                      (controller, oldContentSize, newContentSize) {
                    _handleContentSizeChanged(newContentSize);
                  },
                  onLoadStart: (controller, url) {
                    debugPrint('🌐 WebView load start: $url');
                  },
                  onLoadStop: (controller, url) {
                    debugPrint('🌐 WebView load stop: $url');
                    if (mounted && _isLoading) {
                      setState(() => _isLoading = false);
                    }
                  },
                  onReceivedError: (controller, request, error) {
                    if (request.isForMainFrame == true) {
                      debugPrint(
                        '🌐 WebView error: ${error.type} - ${error.description}',
                      );
                      if (mounted) {
                        setState(() {
                          _hasError = true;
                          _errorMessage = error.description;
                          _isLoading = false;
                        });
                      }
                    }
                  },
                  onCreateWindow: (controller, createWindowAction) async {
                    // Never allow untrusted HTML to spawn popups/windows.
                    return false;
                  },
                  shouldOverrideUrlLoading:
                      (controller, navigationAction) async {
                    return evaluateWebViewNavigationAction(
                      navigationAction,
                      onUserTapExternalUrl: (url) {
                        if (!mounted) return;
                        unawaited(
                          ExternalUrlGuard.confirmAndLaunchExternalUrl(
                            context,
                            url,
                            launcher: widget.urlLauncher,
                          ),
                        );
                      },
                    );
                  },
                ),
                if (_isLoading)
                  Positioned.fill(
                    child: Container(
                      color: AppTheme.darkCard,
                      child: const Center(
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            CircularProgressIndicator(strokeWidth: 2),
                            SizedBox(height: 8),
                            Text(
                              'Loading content...',
                              style: TextStyle(
                                color: AppTheme.textMuted,
                                fontSize: 12,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
          if (_showExpandToggle)
            Align(
              alignment: Alignment.centerRight,
              child: TextButton.icon(
                key: const Key('html-webview-expand-toggle'),
                style: TextButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                ),
                icon: Icon(
                  _isExpanded ? Icons.unfold_less : Icons.unfold_more,
                  size: 16,
                ),
                label: Text(
                  _isExpanded ? 'Collapse' : 'Expand',
                  style: const TextStyle(fontSize: 12),
                ),
                onPressed: () {
                  setState(() {
                    _isExpanded = !_isExpanded;
                    if (_isExpanded &&
                        (_nativeMeasuredHeight == null ||
                            _nativeMeasuredHeight! <= _defaultMaxHeight)) {
                      _contentHeight = (_estimatedHeight * 1.4)
                          .clamp(_defaultMaxHeight + 180.0, _expandedMaxHeight);
                    }
                  });
                },
              ),
            ),
        ],
      ),
    );
  }
}

/// Returns `true` only when a WebView [NavigationAction] was explicitly
/// triggered by a user gesture on the main frame (never a redirect, subframe,
/// meta-refresh, or scriptless auto-navigation).
///
/// On Android WebView `hasGesture` is `bool?`; any value other than `true` is
/// treated as NOT user-initiated unless iOS/macOS WKWebView (where `hasGesture`
/// is always `null`) explicitly reports [NavigationType.LINK_ACTIVATED].
bool isUserInitiatedWebViewNavigation(NavigationAction action) {
  if (!action.isForMainFrame) return false;
  if (action.isRedirect == true) return false;
  if (action.hasGesture == true) return true;
  if (action.hasGesture == false) return false;
  return action.navigationType == NavigationType.LINK_ACTIVATED;
}

/// Decides the [NavigationActionPolicy] for a sandboxed chat HTML WebView.
///
/// - Allows ONLY the initial main-frame `about:blank` document load.
/// - Cancels ALL other navigations so the WebView never leaves `about:blank`.
/// - Calls [onUserTapExternalUrl] ONLY when [isUserInitiatedWebViewNavigation]
///   is `true`.
NavigationActionPolicy evaluateWebViewNavigationAction(
  NavigationAction navigationAction, {
  void Function(String url)? onUserTapExternalUrl,
}) {
  final rawUrl = navigationAction.request.url?.toString();
  if (rawUrl == null || rawUrl.isEmpty) {
    return NavigationActionPolicy.CANCEL;
  }

  if (rawUrl == 'about:blank') {
    final isInitialDocumentLoad = navigationAction.isForMainFrame &&
        navigationAction.hasGesture != true &&
        navigationAction.navigationType != NavigationType.LINK_ACTIVATED;
    return isInitialDocumentLoad
        ? NavigationActionPolicy.ALLOW
        : NavigationActionPolicy.CANCEL;
  }

  if (!isUserInitiatedWebViewNavigation(navigationAction)) {
    return NavigationActionPolicy.CANCEL;
  }

  onUserTapExternalUrl?.call(rawUrl);
  return NavigationActionPolicy.CANCEL;
}

/// Estimate an initial container height for sanitized HTML when JavaScript is
/// disabled, based on text length, block/table structure, images, and explicit
/// pixel height hints.
double estimateHtmlWebViewHeight(
  String sanitizedHtml, {
  double fontSize = 14.0,
}) {
  if (sanitizedHtml.trim().isEmpty) return 60.0;

  final fragment = html_parser.parseFragment(sanitizedHtml);
  final lineHeight = fontSize * 1.5;

  var estimated = 24.0; // Base container padding
  var textChars = 0;
  var blockBreaks = 0;
  var tableRows = 0;
  var listItems = 0;
  var headings = 0;
  var images = 0;
  var explicitPxHeight = 0.0;

  final heightHintRe = RegExp(
    r'(?:^|;)\s*(?:min-)?height\s*:\s*(\d{2,4})px',
    caseSensitive: false,
  );

  void walk(dom.Node node) {
    if (node is dom.Text) {
      final trimmed = node.text.trim();
      if (trimmed.isNotEmpty) {
        textChars += trimmed.length;
      }
      return;
    }
    if (node is dom.Element) {
      final tag = (node.localName ?? '').toLowerCase();
      if (tag == 'style') return;

      final style = node.attributes['style'];
      if (style != null) {
        for (final match in heightHintRe.allMatches(style)) {
          final px = double.tryParse(match.group(1) ?? '');
          if (px != null && px > explicitPxHeight && px <= 1200) {
            explicitPxHeight = px;
          }
        }
      }

      switch (tag) {
        case 'p':
        case 'div':
        case 'section':
        case 'article':
        case 'blockquote':
        case 'pre':
        case 'br':
        case 'hr':
          blockBreaks++;
          break;
        case 'tr':
          tableRows++;
          break;
        case 'li':
          listItems++;
          break;
        case 'h1':
        case 'h2':
        case 'h3':
        case 'h4':
        case 'h5':
        case 'h6':
          headings++;
          break;
        case 'img':
          images++;
          break;
      }

      for (final child in node.nodes) {
        walk(child);
      }
    }
  }

  for (final node in fragment.nodes) {
    walk(node);
  }

  // Approximate ~38 characters per wrapped line in a typical mobile chat bubble.
  final wrappedLines = textChars > 0 ? (textChars / 38.0).ceil() : 0;
  estimated += wrappedLines * lineHeight;
  estimated += (blockBreaks.clamp(0, 20)) * (lineHeight * 0.45);
  estimated += tableRows * (lineHeight * 1.4);
  estimated += listItems * (lineHeight * 0.6);
  estimated += headings * (lineHeight * 0.8);
  estimated += images * 180.0;

  if (explicitPxHeight > 0) {
    estimated = estimated > (explicitPxHeight + 24.0)
        ? estimated
        : (explicitPxHeight + 24.0);
  }

  return estimated.clamp(60.0, 1200.0);
}

/// Check if HTML content is complex enough to warrant WebView rendering
bool isComplexHtml(String html) {
  // Check for complex CSS features that flutter_html doesn't support well
  final complexPatterns = [
    RegExp(r'display:\s*flex', caseSensitive: false),
    RegExp(r'display:\s*grid', caseSensitive: false),
    RegExp(r'box-shadow:', caseSensitive: false),
    RegExp(r'transition:', caseSensitive: false),
    RegExp(r'transform:', caseSensitive: false),
    RegExp(r'animation:', caseSensitive: false),
    RegExp(r'@keyframes', caseSensitive: false),
    RegExp(r'object-fit:', caseSensitive: false),
    RegExp(r'background:\s*linear-gradient', caseSensitive: false),
    RegExp(r'background:\s*radial-gradient', caseSensitive: false),
    RegExp(r'overflow:\s*(hidden|auto|scroll)', caseSensitive: false),
    RegExp(r'height:\s*\d+', caseSensitive: false),
    RegExp(r'<[^>]+style="[^"]{10,}"', caseSensitive: false),
  ];

  for (final pattern in complexPatterns) {
    if (pattern.hasMatch(html)) {
      return true;
    }
  }

  // Check for multiple nested divs with styles (likely a complex layout)
  final styledDivCount =
      RegExp(r'<div[^>]*style="[^"]*"[^>]*>', caseSensitive: false)
          .allMatches(html)
          .length;
  if (styledDivCount >= 3) {
    return true;
  }

  return false;
}

/// Decide the Flutter WebView height from a content measurement.
/// Always grows to fit content; only shrinks during early layout.
double? resolveHtmlWebViewHeight({
  required double currentHeight,
  required double measuredHeight,
  required int updateCount,
}) {
  if (measuredHeight <= 10 || measuredHeight >= 50000) return null;
  final newHeight = measuredHeight + 12;
  final diff = (newHeight - currentHeight).abs();
  if (diff < 1) return null;
  if (newHeight > currentHeight) return newHeight;
  if (updateCount <= 6) return newHeight;
  return null;
}
