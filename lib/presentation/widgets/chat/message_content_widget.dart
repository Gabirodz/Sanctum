import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_markdown/flutter_markdown.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:markdown/markdown.dart' as md;
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/core/security/html_sanitizer.dart';
import 'package:native_tavern/core/security/safe_network_image_provider.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/presentation/widgets/chat/html_webview_widget.dart';

/// Widget that renders message content with support for Markdown
///
/// This widget renders content using Markdown renderer. For complex HTML content
/// (with flexbox, grid, shadows, etc.), it uses a sandboxed WebView for CSS support.
/// Simple HTML tags are converted to Markdown equivalents.
/// - Markdown: bold, italic, strikethrough, code blocks, lists, links, etc.
/// - Complex HTML: rendered via sanitized, JS-disabled WebView with strict CSP
/// - Text selection with context menu (copy, select all)
class MessageContentWidget extends StatefulWidget {
  final String content;
  final Color textColor;
  final bool selectable;
  final double? fontSize;
  final Color? actionTextColor;
  final bool italicizeActions;
  final Color? dialogueTextColor;
  final Color? boldTextColor;
  final VoidCallback? onCopy;
  final void Function(String)? onCopySelection;
  final VoidCallback? onLongPress;

  /// Whether the message is currently being streamed (AI is still generating)
  /// When true, WebView will not be used even for complex HTML to avoid rendering issues
  final bool isStreaming;

  /// Optional message ID for tracking content changes and forcing re-renders
  final String? messageId;

  /// Optional override for blocking automatic remote image loading.
  /// When `null`, reads `appSettingsProvider.chatAppearance.blockRemoteImages`
  /// (failing closed to `true` if no [ProviderScope] is available).
  final bool? blockRemoteImages;

  /// Optional external URL launcher override (used in tests).
  final Future<bool> Function(Uri)? urlLauncher;

  const MessageContentWidget({
    super.key,
    required this.content,
    required this.textColor,
    this.selectable = true,
    this.fontSize,
    this.actionTextColor,
    this.italicizeActions = true,
    this.dialogueTextColor,
    this.boldTextColor,
    this.onCopy,
    this.onCopySelection,
    this.onLongPress,
    this.isStreaming = false,
    this.messageId,
    this.blockRemoteImages,
    this.urlLauncher,
  });

  @override
  State<MessageContentWidget> createState() => _MessageContentWidgetState();
}

class _MessageContentWidgetState extends State<MessageContentWidget> {
  String? _selectedText;

  /// Content key for forcing WebView re-render after streaming ends
  int _contentVersion = 0;

  /// Per-image explicit opt-in URLs approved by the user for this message
  /// when `blockRemoteImages` is enabled.
  final Set<String> _approvedRemoteImageUrls = <String>{};

  /// Cached subtree: during streaming every chunk rebuilds all visible
  /// bubbles; returning an identical widget instance for unchanged content
  /// lets Flutter skip re-parsing markdown/HTML for those bubbles
  Widget? _cachedWidget;
  String? _cachedContent;
  bool? _cachedStreaming;
  Color? _cachedColor;
  double? _cachedFontSize;
  Color? _cachedActionTextColor;
  bool? _cachedItalicizeActions;
  Color? _cachedDialogueTextColor;
  Color? _cachedBoldTextColor;
  int? _cachedVersion;
  Brightness? _cachedBrightness;
  bool? _cachedBlockRemoteImages;
  int? _cachedApprovedImageCount;

  @override
  void didUpdateWidget(MessageContentWidget oldWidget) {
    super.didUpdateWidget(oldWidget);

    if (oldWidget.messageId != widget.messageId ||
        oldWidget.content != widget.content) {
      _approvedRemoteImageUrls.clear();
    }

    // Detect when streaming ends - this is the key moment to re-render
    if (oldWidget.isStreaming && !widget.isStreaming) {
      // Streaming just ended, increment content version to force WebView reload
      setState(() {
        _contentVersion++;
      });
    }
  }

  /// Check if content contains HTML tags
  bool _containsHtml(String text) {
    // Common HTML tags used in SillyTavern
    final htmlPattern = RegExp(
      r'<\s*(b|i|u|s|em|strong|br|p|div|span|a|ul|ol|li|h[1-6]|blockquote|pre|code|hr|img|table|tr|td|th|font|center|sub|sup|mark|del|ins|small|big|q|cite|abbr|details|summary|style|script|iframe|form|meta)(\s|>|/>)',
      caseSensitive: false,
    );
    return htmlPattern.hasMatch(text);
  }

  void _copyToClipboard(String text) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(AppLocalizations.of(context).copiedToClipboard),
        duration: const Duration(seconds: 1),
      ),
    );
  }

  void _showContextMenu(BuildContext context, Offset position) {
    // If onLongPress callback is provided, use it instead of showing copy menu
    if (widget.onLongPress != null) {
      widget.onLongPress!();
      return;
    }

    final RenderBox overlay =
        Overlay.of(context).context.findRenderObject() as RenderBox;

    showMenu<String>(
      context: context,
      position: RelativeRect.fromRect(
        Rect.fromLTWH(position.dx, position.dy, 0, 0),
        Offset.zero & overlay.size,
      ),
      items: [
        PopupMenuItem<String>(
          value: 'copy',
          child: Row(
            children: [
              const Icon(Icons.copy, size: 20),
              const SizedBox(width: 8),
              Text(AppLocalizations.of(context).copy),
            ],
          ),
        ),
        PopupMenuItem<String>(
          value: 'copy_all',
          child: Row(
            children: [
              const Icon(Icons.select_all, size: 20),
              const SizedBox(width: 8),
              Text(AppLocalizations.of(context).copyAll),
            ],
          ),
        ),
      ],
    ).then((value) {
      if (value == 'copy') {
        if (_selectedText != null && _selectedText!.isNotEmpty) {
          _copyToClipboard(_selectedText!);
          widget.onCopySelection?.call(_selectedText!);
        } else {
          _copyToClipboard(widget.content);
          widget.onCopy?.call();
        }
      } else if (value == 'copy_all') {
        _copyToClipboard(widget.content);
        widget.onCopy?.call();
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    if (widget.content.isEmpty) {
      return const SizedBox.shrink();
    }

    if (widget.blockRemoteImages != null) {
      return _buildWithPolicy(
        context,
        blockRemoteImages: widget.blockRemoteImages!,
      );
    }

    final hasProviderScope = context
            .findAncestorWidgetOfExactType<UncontrolledProviderScope>() !=
        null;
    if (!hasProviderScope) {
      return _buildWithPolicy(context, blockRemoteImages: true);
    }

    return Consumer(
      builder: (consumerContext, ref, _) {
        var blockRemoteImages = true;
        try {
          blockRemoteImages = ref.watch(
            appSettingsProvider
                .select((s) => s.chatAppearance.blockRemoteImages),
          );
        } catch (_) {
          // Fail closed when appSettingsProvider dependencies are not bound.
          blockRemoteImages = true;
        }
        return _buildWithPolicy(
          consumerContext,
          blockRemoteImages: blockRemoteImages,
        );
      },
    );
  }

  Widget _buildWithPolicy(
    BuildContext context, {
    required bool blockRemoteImages,
  }) {
    final brightness = Theme.of(context).brightness;
    final approvedCount = _approvedRemoteImageUrls.length;
    if (_cachedWidget != null &&
        _cachedContent == widget.content &&
        _cachedStreaming == widget.isStreaming &&
        _cachedColor == widget.textColor &&
        _cachedFontSize == widget.fontSize &&
        _cachedActionTextColor == widget.actionTextColor &&
        _cachedItalicizeActions == widget.italicizeActions &&
        _cachedDialogueTextColor == widget.dialogueTextColor &&
        _cachedBoldTextColor == widget.boldTextColor &&
        _cachedVersion == _contentVersion &&
        _cachedBrightness == brightness &&
        _cachedBlockRemoteImages == blockRemoteImages &&
        _cachedApprovedImageCount == approvedCount) {
      return _cachedWidget!;
    }

    final result = _buildContent(
      context,
      blockRemoteImages: blockRemoteImages,
    );
    _cachedWidget = result;
    _cachedContent = widget.content;
    _cachedStreaming = widget.isStreaming;
    _cachedColor = widget.textColor;
    _cachedFontSize = widget.fontSize;
    _cachedActionTextColor = widget.actionTextColor;
    _cachedItalicizeActions = widget.italicizeActions;
    _cachedDialogueTextColor = widget.dialogueTextColor;
    _cachedBoldTextColor = widget.boldTextColor;
    _cachedVersion = _contentVersion;
    _cachedBrightness = brightness;
    _cachedBlockRemoteImages = blockRemoteImages;
    _cachedApprovedImageCount = approvedCount;
    return result;
  }

  Widget _buildContent(
    BuildContext context, {
    required bool blockRemoteImages,
  }) {
    final hasHtml = _containsHtml(widget.content);
    final useWebView =
        hasHtml && !widget.isStreaming && isComplexHtml(widget.content);

    Widget contentWidget;

    // If content has complex HTML (flexbox, grid, shadows, etc.) AND streaming is complete,
    // use the sanitized, JS-disabled WebView for CSS support. During streaming, always use
    // Markdown to avoid rendering issues with constantly updating content.
    if (useWebView) {
      final contentKey =
          '${widget.messageId ?? widget.content.hashCode}_v${_contentVersion}_${widget.fontSize}_${widget.textColor.toARGB32()}_bri$blockRemoteImages';
      contentWidget = HtmlWebViewWidget(
        htmlContent: widget.content,
        textColor: widget.textColor,
        fontSize: widget.fontSize,
        onLongPress: widget.onLongPress,
        contentKey: contentKey,
        blockRemoteImages: blockRemoteImages,
        urlLauncher: widget.urlLauncher,
      );
    } else {
      final processedContent =
          hasHtml ? _convertHtmlToMarkdown(widget.content) : widget.content;
      contentWidget = _buildMarkdownContent(
        context,
        processedContent,
        blockRemoteImages: blockRemoteImages,
      );
    }

    // Wrap with gesture detector for context menu (except for WebView which handles its own)
    if (useWebView) {
      return contentWidget;
    }

    return GestureDetector(
      onSecondaryTapDown: (details) =>
          _showContextMenu(context, details.globalPosition),
      onLongPressStart: (details) =>
          _showContextMenu(context, details.globalPosition),
      child: contentWidget,
    );
  }

  /// Convert simple HTML tags to Markdown equivalents
  String _convertHtmlToMarkdown(String html) {
    var result = html;

    // Strip dangerous element subtrees before converting simple formatting HTML.
    result = result.replaceAll(
      RegExp(
        r'<\s*(script|style|iframe|frame|frameset|object|embed|applet|noscript|template|svg|math|form)\b[^>]*>[\s\S]*?<\s*/\s*\1\s*>',
        caseSensitive: false,
      ),
      '',
    );

    // Convert bold tags
    result = result.replaceAllMapped(
      RegExp(r'<(b|strong)>(.*?)</\1>', caseSensitive: false, dotAll: true),
      (m) => '**${m.group(2)}**',
    );

    // Convert italic tags
    result = result.replaceAllMapped(
      RegExp(r'<(i|em)>(.*?)</\1>', caseSensitive: false, dotAll: true),
      (m) => '*${m.group(2)}*',
    );

    // Convert underline to bold (Markdown doesn't have underline)
    result = result.replaceAllMapped(
      RegExp(r'<u>(.*?)</u>', caseSensitive: false, dotAll: true),
      (m) => '**${m.group(1)}**',
    );

    // Convert strikethrough
    result = result.replaceAllMapped(
      RegExp(r'<(s|del|strike)>(.*?)</\1>', caseSensitive: false, dotAll: true),
      (m) => '~~${m.group(2)}~~',
    );

    // Convert code tags
    result = result.replaceAllMapped(
      RegExp(r'<code>(.*?)</code>', caseSensitive: false, dotAll: true),
      (m) => '`${m.group(1)}`',
    );

    // Convert pre tags to code blocks
    result = result.replaceAllMapped(
      RegExp(r'<pre>(.*?)</pre>', caseSensitive: false, dotAll: true),
      (m) => '\n```\n${m.group(1)}\n```\n',
    );

    // Convert headers
    result = result.replaceAllMapped(
      RegExp(r'<h1[^>]*>(.*?)</h1>', caseSensitive: false, dotAll: true),
      (m) => '\n# ${m.group(1)}\n',
    );
    result = result.replaceAllMapped(
      RegExp(r'<h2[^>]*>(.*?)</h2>', caseSensitive: false, dotAll: true),
      (m) => '\n## ${m.group(1)}\n',
    );
    result = result.replaceAllMapped(
      RegExp(r'<h3[^>]*>(.*?)</h3>', caseSensitive: false, dotAll: true),
      (m) => '\n### ${m.group(1)}\n',
    );
    result = result.replaceAllMapped(
      RegExp(r'<h4[^>]*>(.*?)</h4>', caseSensitive: false, dotAll: true),
      (m) => '\n#### ${m.group(1)}\n',
    );
    result = result.replaceAllMapped(
      RegExp(r'<h5[^>]*>(.*?)</h5>', caseSensitive: false, dotAll: true),
      (m) => '\n##### ${m.group(1)}\n',
    );
    result = result.replaceAllMapped(
      RegExp(r'<h6[^>]*>(.*?)</h6>', caseSensitive: false, dotAll: true),
      (m) => '\n###### ${m.group(1)}\n',
    );

    // Convert links
    result = result.replaceAllMapped(
      RegExp(
        r'<a[^>]*href="([^"]*)"[^>]*>(.*?)</a>',
        caseSensitive: false,
        dotAll: true,
      ),
      (m) => '[${m.group(2)}](${m.group(1)})',
    );

    // Convert images - keep as Markdown image syntax (gated by imageBuilder)
    result = result.replaceAllMapped(
      RegExp(r'<img[^>]*src="([^"]*)"[^>]*/?\s*>', caseSensitive: false),
      (m) => '![image](${m.group(1)})',
    );

    // Convert blockquote
    result = result.replaceAllMapped(
      RegExp(
        r'<blockquote[^>]*>(.*?)</blockquote>',
        caseSensitive: false,
        dotAll: true,
      ),
      (m) {
        final content = m.group(1) ?? '';
        final lines =
            content.split('\n').map((line) => '> ${line.trim()}').join('\n');
        return '\n$lines\n';
      },
    );

    // Convert horizontal rule
    result =
        result.replaceAll(RegExp(r'<hr\s*/?\s*>', caseSensitive: false), '\n---\n');

    // Convert line breaks
    result = result.replaceAll(RegExp(r'<br\s*/?\s*>', caseSensitive: false), '\n');

    // Convert paragraphs
    result = result.replaceAllMapped(
      RegExp(r'<p[^>]*>(.*?)</p>', caseSensitive: false, dotAll: true),
      (m) => '\n${m.group(1)}\n',
    );

    // Convert divs to paragraphs
    result = result.replaceAllMapped(
      RegExp(r'<div[^>]*>(.*?)</div>', caseSensitive: false, dotAll: true),
      (m) => '\n${m.group(1)}\n',
    );

    // Convert unordered lists
    result = result.replaceAllMapped(
      RegExp(r'<ul[^>]*>(.*?)</ul>', caseSensitive: false, dotAll: true),
      (m) {
        final content = m.group(1) ?? '';
        return content.replaceAllMapped(
          RegExp(r'<li[^>]*>(.*?)</li>', caseSensitive: false, dotAll: true),
          (li) => '- ${li.group(1)?.trim()}\n',
        );
      },
    );

    // Convert ordered lists
    result = result.replaceAllMapped(
      RegExp(r'<ol[^>]*>(.*?)</ol>', caseSensitive: false, dotAll: true),
      (m) {
        final content = m.group(1) ?? '';
        var index = 1;
        return content.replaceAllMapped(
          RegExp(r'<li[^>]*>(.*?)</li>', caseSensitive: false, dotAll: true),
          (li) => '${index++}. ${li.group(1)?.trim()}\n',
        );
      },
    );

    // Remove remaining HTML tags (span, font, center, etc.)
    result = result.replaceAll(RegExp(r'<[^>]+>'), '');

    // Clean up multiple newlines
    result = result.replaceAll(RegExp(r'\n{3,}'), '\n\n');

    // Decode HTML entities
    result = _decodeHtmlEntities(result);

    return result.trim();
  }

  /// Decode common HTML entities
  String _decodeHtmlEntities(String text) {
    return text
        .replaceAll('&nbsp;', ' ')
        .replaceAll('&amp;', '&')
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&#39;', "'")
        .replaceAll('&apos;', "'")
        .replaceAll('&mdash;', '—')
        .replaceAll('&ndash;', '–')
        .replaceAll('&hellip;', '…')
        .replaceAll('&copy;', '©')
        .replaceAll('&reg;', '®')
        .replaceAll('&trade;', '™');
  }

  Widget _buildMarkdownContent(
    BuildContext context,
    String content, {
    required bool blockRemoteImages,
  }) {
    final effectiveFontSize = widget.fontSize ?? 14.0;
    final dialogueColor = widget.dialogueTextColor;

    return SelectionArea(
      onSelectionChanged: (selection) {
        _selectedText = selection?.plainText;
      },
      child: MarkdownBody(
        key: ValueKey(
          Object.hash(
            dialogueColor?.toARGB32(),
            widget.actionTextColor?.toARGB32(),
            widget.italicizeActions,
            widget.boldTextColor?.toARGB32(),
            effectiveFontSize,
            widget.textColor.toARGB32(),
            blockRemoteImages,
            _approvedRemoteImageUrls.length,
          ),
        ),
        data: content,
        selectable:
            false, // Must be false when wrapped in SelectionArea to avoid conflict
        shrinkWrap: true,
        softLineBreak: true, // Enable soft line breaks for proper text wrapping
        inlineSyntaxes:
            dialogueColor != null ? [_DialogueQuoteSyntax()] : null,
        builders: dialogueColor != null
            ? <String, MarkdownElementBuilder>{
                'dialogue': _DialogueElementBuilder(
                  dialogueColor: dialogueColor,
                  fontSize: effectiveFontSize,
                ),
              }
            : const <String, MarkdownElementBuilder>{},
        imageBuilder: (uri, title, alt) => _buildImageWidget(
          context,
          uri,
          title,
          alt,
          blockRemoteImages: blockRemoteImages,
        ),
        styleSheet: MarkdownStyleSheet(
          p: TextStyle(
            color: widget.textColor,
            fontSize: effectiveFontSize,
          ),
          strong: TextStyle(
            color: widget.boldTextColor ?? widget.textColor,
            fontWeight: FontWeight.bold,
          ),
          em: TextStyle(
            color: widget.actionTextColor ?? widget.textColor,
            fontStyle: widget.italicizeActions
                ? FontStyle.italic
                : FontStyle.normal,
          ),
          del: TextStyle(
            color: widget.textColor,
            decoration: TextDecoration.lineThrough,
          ),
          code: TextStyle(
            color: widget.textColor,
            backgroundColor: AppTheme.darkBackground.withValues(alpha: 0.5),
            fontFamily: 'monospace',
            fontSize: effectiveFontSize * 0.9,
          ),
          codeblockDecoration: BoxDecoration(
            color: AppTheme.darkBackground.withValues(alpha: 0.5),
            borderRadius: BorderRadius.circular(8),
          ),
          codeblockPadding: const EdgeInsets.all(12),
          blockquote: const TextStyle(
            color: AppTheme.textSecondary,
            fontStyle: FontStyle.italic,
          ),
          blockquoteDecoration: const BoxDecoration(
            border: Border(
              left: BorderSide(
                color: AppTheme.primaryColor,
                width: 3,
              ),
            ),
          ),
          blockquotePadding: const EdgeInsets.only(left: 12),
          h1: TextStyle(
            color: widget.textColor,
            fontSize: effectiveFontSize * 1.8,
            fontWeight: FontWeight.bold,
          ),
          h2: TextStyle(
            color: widget.textColor,
            fontSize: effectiveFontSize * 1.5,
            fontWeight: FontWeight.bold,
          ),
          h3: TextStyle(
            color: widget.textColor,
            fontSize: effectiveFontSize * 1.3,
            fontWeight: FontWeight.bold,
          ),
          h4: TextStyle(
            color: widget.textColor,
            fontSize: effectiveFontSize * 1.1,
            fontWeight: FontWeight.bold,
          ),
          h5: TextStyle(
            color: widget.textColor,
            fontSize: effectiveFontSize,
            fontWeight: FontWeight.bold,
          ),
          h6: TextStyle(
            color: widget.textColor,
            fontSize: effectiveFontSize * 0.9,
            fontWeight: FontWeight.bold,
          ),
          a: const TextStyle(
            color: AppTheme.primaryColor,
            decoration: TextDecoration.underline,
          ),
          listBullet: TextStyle(
            color: widget.textColor,
          ),
          horizontalRuleDecoration: const BoxDecoration(
            border: Border(
              bottom: BorderSide(
                color: AppTheme.darkDivider,
                width: 1,
              ),
            ),
          ),
        ),
        onTapLink: (text, href, title) {
          if (href != null && href.isNotEmpty) {
            ExternalUrlGuard.confirmAndLaunchExternalUrl(
              context,
              href,
              launcher: widget.urlLauncher,
            );
          }
        },
      ),
    );
  }

  Widget _buildImageWidget(
    BuildContext context,
    Uri uri,
    String? title,
    String? alt, {
    required bool blockRemoteImages,
  }) {
    final rawUrl = uri.toString().trim();
    final scheme = uri.scheme.toLowerCase();

    // 1. Safe inline base64 raster data URI: render directly without network I/O.
    if (HtmlSanitizer.isSafeDataImageUrl(rawUrl)) {
      final bytes = _decodeDataImage(rawUrl);
      if (bytes != null) {
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 8),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(8),
            child: Image.memory(
              bytes,
              fit: BoxFit.contain,
              errorBuilder: (context, error, stackTrace) =>
                  _buildBrokenImageBox(),
            ),
          ),
        );
      }
      return _buildBlockedImageCard(
        context,
        key: const Key('blocked-invalid-image-card'),
        icon: Icons.broken_image_outlined,
        title: 'Invalid inline image blocked',
        subtitle: alt?.isNotEmpty == true ? alt! : 'Malformed data image',
      );
    }

    // 2. Cleartext HTTP images: always block to avoid plaintext leaks / MITM.
    if (scheme == 'http') {
      final host = uri.host.isNotEmpty ? uri.host : rawUrl;
      return _buildBlockedImageCard(
        context,
        key: const Key('blocked-cleartext-image-card'),
        icon: Icons.no_encryption_outlined,
        title: 'Insecure HTTP image blocked',
        subtitle:
            '$host — Cleartext HTTP images are blocked to protect your privacy.',
        urlPreview: rawUrl,
      );
    }

    // 3. Reject non-HTTPS schemes (file:, content:, javascript:, intent:, etc.).
    if (scheme != 'https' || uri.host.trim().isEmpty) {
      return _buildBlockedImageCard(
        context,
        key: const Key('blocked-unsafe-scheme-image-card'),
        icon: Icons.block,
        title: 'Blocked unsupported image source',
        subtitle: scheme.isNotEmpty
            ? 'Image scheme "$scheme:" is not allowed.'
            : 'Invalid image URL.',
      );
    }

    // 4. Reject private, loopback, link-local, or local/internal hosts (S21).
    final publicCheck = EndpointSecurityPolicy.validatePublicHttpsUrl(uri);
    if (!publicCheck.allowed) {
      return _buildBlockedImageCard(
        context,
        key: const Key('blocked-private-host-image-card'),
        icon: Icons.block,
        title: 'Blocked private or local image host',
        subtitle: publicCheck.errorMessage ??
            'Private, loopback, or local image hosts are not permitted.',
        urlPreview: rawUrl,
      );
    }

    // 5. Remote HTTPS image: require explicit per-image opt-in when blocked.
    final isApproved = _approvedRemoteImageUrls.contains(rawUrl);
    if (blockRemoteImages && !isApproved) {
      return _buildBlockedImageCard(
        context,
        key: const Key('blocked-remote-image-card'),
        icon: Icons.hide_image_outlined,
        title: alt != null && alt.trim().isNotEmpty && alt.trim() != 'image'
            ? 'Remote image blocked: ${alt.trim()}'
            : 'Remote image blocked',
        subtitle: uri.host,
        urlPreview: rawUrl,
        onLoadPressed: () {
          setState(() {
            _approvedRemoteImageUrls.add(rawUrl);
          });
        },
      );
    }

    // 6. Allowed public HTTPS image (loaded via SafeNetworkImageProvider:
    // no redirects, DNS private-IP SSRF guard, bounded size, no disk cache).
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(8),
        child: Image(
          key: const Key('safe-remote-network-image'),
          image: SafeNetworkImageProvider(rawUrl),
          fit: BoxFit.contain,
          loadingBuilder: (context, child, loadingProgress) {
            if (loadingProgress == null) return child;
            return Container(
              height: 200,
              color: AppTheme.darkBackground,
              child: const Center(
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
            );
          },
          errorBuilder: (context, error, stackTrace) => _buildBrokenImageBox(),
        ),
      ),
    );
  }

  Uint8List? _decodeDataImage(String dataUri) {
    final commaIdx = dataUri.indexOf(',');
    if (commaIdx == -1 || commaIdx + 1 >= dataUri.length) return null;
    try {
      final b64 = dataUri.substring(commaIdx + 1).replaceAll(RegExp(r'\s+'), '');
      return base64Decode(b64);
    } catch (_) {
      return null;
    }
  }

  Widget _buildBrokenImageBox() {
    return Container(
      height: 150,
      color: AppTheme.darkBackground,
      child: const Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(Icons.broken_image, color: AppTheme.textMuted),
          SizedBox(height: 4),
          Text(
            'Image failed to load',
            style: TextStyle(
              color: AppTheme.textMuted,
              fontSize: 12,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBlockedImageCard(
    BuildContext context, {
    Key? key,
    required IconData icon,
    required String title,
    required String subtitle,
    String? urlPreview,
    VoidCallback? onLoadPressed,
  }) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Container(
        key: key,
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: AppTheme.darkBackground.withValues(alpha: 0.65),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: AppTheme.darkDivider,
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            Row(
              children: [
                Icon(icon, size: 18, color: AppTheme.textMuted),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    title,
                    style: TextStyle(
                      color: widget.textColor,
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                    ),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              subtitle,
              style: const TextStyle(
                color: AppTheme.textSecondary,
                fontSize: 12,
              ),
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
            if (urlPreview != null) ...[
              const SizedBox(height: 4),
              Text(
                urlPreview,
                style: const TextStyle(
                  color: AppTheme.textMuted,
                  fontFamily: 'monospace',
                  fontSize: 11,
                ),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ],
            if (onLoadPressed != null) ...[
              const SizedBox(height: 8),
              OutlinedButton.icon(
                key: const Key('load-remote-image-button'),
                style: OutlinedButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                ),
                icon: const Icon(Icons.download_outlined, size: 16),
                label: const Text('Load Image'),
                onPressed: onLoadPressed,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// Inline Markdown syntax matching `"quoted dialogue"` and `“quoted dialogue”`
/// without crossing newlines or swallowing inline code spans or markdown links.
class _DialogueQuoteSyntax extends md.InlineSyntax {
  _DialogueQuoteSyntax()
      : super(
          r'"(?:(?!\]\()[^"\n`])+"|\u201C(?:(?!\]\()[^\u201D\n`])+\u201D',
        );

  @override
  bool onMatch(md.InlineParser parser, Match match) {
    final matched = match.group(0);
    if (matched == null || matched.isEmpty) {
      return false;
    }
    parser.addNode(md.Element.text('dialogue', matched));
    return true;
  }
}

/// Renders `<dialogue>` elements as inline `Text.rich` spans so
/// `flutter_markdown` merges them cleanly with adjacent paragraph spans.
class _DialogueElementBuilder extends MarkdownElementBuilder {
  final Color dialogueColor;
  final double fontSize;

  _DialogueElementBuilder({
    required this.dialogueColor,
    required this.fontSize,
  });

  @override
  Widget? visitElementAfterWithContext(
    BuildContext context,
    md.Element element,
    TextStyle? preferredStyle,
    TextStyle? parentStyle,
  ) {
    final baseStyle = parentStyle ?? preferredStyle ?? const TextStyle();
    return Text.rich(
      TextSpan(
        text: element.textContent,
        style: baseStyle.copyWith(
          color: dialogueColor,
          fontSize: baseStyle.fontSize ?? fontSize,
        ),
      ),
    );
  }
}
