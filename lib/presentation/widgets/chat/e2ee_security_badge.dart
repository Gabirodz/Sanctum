import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/domain/models/chutes_e2ee.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart'
    show VeniceTofuPinStatus;
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';

import 'venice_security_inspector_sheet.dart';

final _chutesSecurityService = Provider.autoDispose<LLMService>((ref) {
  final service = ref.watch(llmServiceProvider);
  ref.listen(llmConfigProvider, (previous, next) {
    if (previous != null &&
        (previous.provider == LLMProvider.chutes ||
            next.provider == LLMProvider.chutes) &&
        (previous.provider != next.provider ||
            previous.apiUrl != next.apiUrl ||
            previous.model != next.model ||
            previous.apiKey != next.apiKey)) {
      service.clearChutesSecurity();
    }
  });
  return service;
});

class E2eeSecurityBadge extends ConsumerWidget {
  const E2eeSecurityBadge({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final config = ref.watch(llmConfigProvider);
    if (config.provider == LLMProvider.venice) {
      return VeniceSecurityBadge(
        isE2eeModelHint: true,
        onTap: () => VeniceSecurityInspectorSheet.show(context),
      );
    }
    if (config.provider != LLMProvider.chutes) return const SizedBox.shrink();
    final service = ref.watch(_chutesSecurityService);
    return ValueListenableBuilder(
      valueListenable: service.chutesSecurityState,
      builder: (context, state, _) {
        final (label, icon, color) = switch (state.status) {
          ChutesSecurityStatus.idle => (
              'Chutes E2EE',
              Icons.lock_outline,
              null
            ),
          ChutesSecurityStatus.verifying => (
              'Verifying',
              Icons.hourglass_top,
              null
            ),
          ChutesSecurityStatus.attested => (
              'TDX verified',
              Icons.verified_user_outlined,
              Colors.teal
            ),
          ChutesSecurityStatus.verified => (
              'Encrypted reply',
              Icons.lock_outline,
              Colors.teal
            ),
          ChutesSecurityStatus.failed => (
              'E2EE failed',
              Icons.gpp_bad_outlined,
              Theme.of(context).colorScheme.error
            ),
        };
        return IconButton(
          tooltip: label,
          color: color,
          icon: Icon(icon),
          onPressed: () => showModalBottomSheet<void>(
            context: context,
            isScrollControlled: true,
            builder: (_) => _ChutesSecurityInspector(
              service: service,
              config: config,
              isCurrentConfig: () {
                if (!context.mounted) return false;
                final current = ref.read(llmConfigProvider);
                return current.provider == config.provider &&
                    current.apiUrl == config.apiUrl &&
                    current.apiKey == config.apiKey &&
                    current.model == config.model;
              },
            ),
          ),
        );
      },
    );
  }
}

class _ChutesSecurityInspector extends StatefulWidget {
  final LLMService service;
  final LLMConfig config;
  final bool Function() isCurrentConfig;

  const _ChutesSecurityInspector({
    required this.service,
    required this.config,
    required this.isCurrentConfig,
  });

  @override
  State<_ChutesSecurityInspector> createState() =>
      _ChutesSecurityInspectorState();
}

class _ChutesSecurityInspectorState extends State<_ChutesSecurityInspector> {
  bool _busy = false;

  Future<void> _run(Future<void> Function() action) async {
    if (_busy || !widget.isCurrentConfig()) return;
    setState(() => _busy = true);
    try {
      await action();
    } catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(error.toString())),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _confirm(ChutesAttestation attestation) async {
    final pinned = attestation.pin.pinned?.measurements;
    final observed = attestation.pin.observed;
    final changed = pinned?.diffFields(observed).join(', ') ?? '';
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Approve changed enclave fingerprint?'),
        content: Text(
          'Changed registers: $changed\n'
          'Remembered: ${pinned?.shortFingerprint}\n'
          'New: ${observed.shortFingerprint}',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Approve fingerprint'),
          ),
        ],
      ),
    );
    if (confirmed == true && mounted) {
      await _run(() => widget.service
          .acceptChangedChutesEnclave(widget.config, attestation));
    }
  }

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder(
      valueListenable: widget.service.chutesSecurityState,
      builder: (context, state, _) {
        final attestation = state.attestation;
        final quote = attestation?.quote;
        final changed = attestation?.pin.status == VeniceTofuPinStatus.changed;
        final gpu = state.gpu;
        final disabled =
            _busy || state.status == ChutesSecurityStatus.verifying;
        return SafeArea(
          child: ConstrainedBox(
            constraints: BoxConstraints(
                maxHeight: MediaQuery.sizeOf(context).height * .8),
            child: ListView(
              shrinkWrap: true,
              padding: const EdgeInsets.all(20),
              children: [
                Text('Chutes enclave security',
                    style: Theme.of(context).textTheme.titleLarge),
                Text(widget.config.model.isEmpty
                    ? 'Select a confidential model in AI settings.'
                    : widget.config.model),
                const Text('ML-KEM-768 + ChaCha20-Poly1305'),
                if (state.error case final error?) Text(error),
                if (attestation != null && quote != null) ...[
                  const SizedBox(height: 12),
                  const Text(
                      'Intel TDX quote, PCK chain, CRL, and instance key binding verified'),
                  const Text('Intel platform patch status is unchecked.'),
                  const Text('Workload fingerprint is trusted on first use.'),
                  Text('Instance: ${attestation.instanceId}'),
                  Text('Chute: ${attestation.chuteId}'),
                  Text(
                      'Fingerprint: ${attestation.pin.observed.shortFingerprint}'),
                  ExpansionTile(
                    title: const Text('TDX measurements'),
                    children: [
                      SelectableText(
                        'MRTD: ${quote.mrtd}\nRTMR0: ${quote.rtmr0}\nRTMR1: ${quote.rtmr1}\n'
                        'RTMR2: ${quote.rtmr2}\nRTMR3: ${quote.rtmr3}',
                      ),
                    ],
                  ),
                  if (changed)
                    FilledButton(
                      onPressed: disabled ? null : () => _confirm(attestation),
                      child: const Text('Review changed fingerprint'),
                    ),
                  if (attestation.gpuEvidence != null)
                    OutlinedButton(
                      onPressed: disabled || changed
                          ? null
                          : () => _run(widget.service.verifyChutesGpu),
                      child: const Text('Verify NVIDIA GPU'),
                    ),
                  if (gpu == null)
                    Text(attestation.gpuEvidence == null
                        ? 'NVIDIA GPU evidence unavailable'
                        : 'NVIDIA GPU verification has not been run'),
                  if (gpu != null)
                    Text(gpu.verified
                        ? 'NVIDIA GPU verified'
                        : gpu.error ?? 'NVIDIA GPU verification failed'),
                ],
                FilledButton.tonal(
                  onPressed: disabled || widget.config.model.isEmpty
                      ? null
                      : () => _run(() =>
                          widget.service.verifyChutesEnclave(widget.config)),
                  child: Text(disabled ? 'Verifying…' : 'Verify enclave'),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}
