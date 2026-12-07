# Security Fixes Report — 2026-12-06

Implementation of the findings in [security-reaudit-2026-12-06.md](security-reaudit-2026-12-06.md) (S1–S30). Each finding there now carries a **Status (2026-12-06)** line. This file summarizes the round, states what the new Venice attestation model does and does not prove, and lists what still needs a device.

## User decisions applied

| Decision | Result |
|---|---|
| Venice is always E2EE and strict | Non-strict mode and "Require E2EE off" were removed. The flags are fixed `true` getters in `LLMConfig`. Backups, presets and connection profiles cannot turn them off. Closes S13 and S14. |
| LAN `http://` allowed with a warning | Public `http://` is refused in Dart (`ExternalCallAuditInterceptor`, `EndpointSecurityPolicy`). Loopback and `10.0.2.2` are allowed. A numeric private-LAN IP needs a per-host opt-in after a warning. The opt-in is stored in `LanHttpAllowlistStore` and can be revoked in Security settings. |
| Venice enclave measurements: trust on first use | Implemented and persisted in the vault. See below. |
| System speech-to-text on-device only | System STT refuses to listen without on-device recognition. Remote STT providers (ElevenLabs, OpenAI-compatible, self-hosted) remain selectable behind remote-AI consent. |

## What the Venice attestation now proves

Every production attestation now checks:

1. The quote chains to Intel's root, as before.
2. The quoting enclave is Intel's TD_QE: MRSIGNER `dc9e2a7c…54a8c5`, ISVPRODID 2, ISVSVN ≥ 1. Values were taken from Intel PCS on 2026-12-06. This check applies automatically when no custom trusted roots are configured, which is the production default.
3. The E2EE key is bound to the quote (`keyBoundLocally`). The attestation cache is keyed by evaluation mode, so a TEE-only result is never reused for an E2EE send.
4. **Trust-on-first-use (TOFU) measurement pin.** The first successful attestation for an `(apiUrl, model)` pair stores MRTD and RTMR0–3 in the vault (`global_states` key `venice_tofu_measurement_pins`, via `DatabaseVeniceTofuPinStore`). Later attestations must match. A mismatch fails closed: nothing is sent, the badge turns red ("Code Changed"), and the inspector shows the old and new values until the user explicitly accepts the new ones.

What TOFU does **not** prove:

- It does not prove the first measurements match what Venice intends to run. It only proves the code has not changed since the first use on this device. If the first attestation was already from modified code, TOFU pins that code.
- A legitimate Venice update will look the same as a malicious change. The user must press "Accept" after a real update, and the app cannot tell the two apart.
- There is no TCB-info or CRL check yet, so a platform with a revoked or out-of-date TCB still passes.
- Pins are per device. They are deliberately not restorable from a backup (`venice_tofu_measurement_pins` is a blocked restore key), so a restored device starts a new TOFU history.

Badge meanings: green "E2EE Verified" only with vendor-allowlist measurement pins (none are shipped today); cyan "TDX Attested (TOFU)" for a matching TOFU pin; red "Code Changed" for a mismatch.

## Work completed in this session (on top of the parallel implementation)

- **TOFU pins persist across restarts.** `vault_gate_app.dart` now passes `DatabaseVeniceTofuPinStore(database)` to `LLMService`. Before this, pins lived in memory and were lost at every restart. New test: a pin made by one `LLMService` blocks a changed enclave in a fresh `LLMService` over the same database (`venice_tofu_and_qe_identity_test.dart`).
- **Encrypted chat export UI (S29).** The export dialog shows a plaintext warning and has an **Encrypted** action. It asks for a passphrase twice, with the same strength rules as backups, and shares an AES-256-GCM `.ntc.enc` file. Chat import accepts `.ntc.enc` and asks for the passphrase. A wrong passphrase shows a generic error. New shared widgets: `lib/presentation/widgets/common/export_passphrase_dialogs.dart`. New strings are in `app_en.arb`, and other locales fall back to English. New test: `test/chat_export_encryption_ui_test.dart`.
- **Stale tests updated.**
  - `html_sanitizer_and_webview_security_test.dart` now finds the `safe-remote-network-image` key instead of `CachedNetworkImage`.
  - `mcp_client_manager_test.dart` uses a safe read-only fixture and adds a test that persistent always-allow is refused for a high-risk tool.
  - `database_migration_harness_test.dart` now expects the synthetic `active_config` key to be dropped on restore, which is the S2 allowlist working as intended.
- `endpoint_security_policy.dart` imports `dart:typed_data` directly.

## Review items checked

- **MCP redirects (S12).** Checked against mcp_dart 2.4.0 in the pub cache. Both `StreamableHttpClientTransport` and `SseClientTransport` call `http.Client()` once, in their constructors. The app builds them inside `http.runWithClient`, so every request goes through the no-redirect, audited client. mcp_dart has no other HTTP call sites. The factory's inner `http.Client()` runs in the outer zone and does not recurse. This was checked by reading the code; there is no live-server test.
- **Backup restore (S1).** With an existing config and no endpoint import, the restore keeps the local `provider`, `apiKey`, `apiUrl`, `customHeaders` and `openRouterProvider`. A provider switch also keeps the local model. Venice flags are pinned to `true`. The M9 test still asserts that a backup cannot inject `apiUrl`.

## Verification

- `flutter test`: 830 passed, 2 skipped, 5 failed on the first full run. After the fixes above:
  - `database_migration_harness_test.dart` now passes.
  - The other 4 failures also fail on the starting commit `5140a77`, so this work did not cause them. They are Windows-environment issues:
    - `live2d_release_gate_test.dart`: SHA-256 mismatches, because the Windows checkout converts line endings to CRLF.
    - `stt_remote_adapter_test.dart` (3 tests): `tearDown` cannot delete the temp directory because the audio file handle is still open.
- `dart analyze lib test`: 0 errors. The total went from 1273 issues at `5140a77` to 1251. The only new warning is one more `unnecessary_non_null_assertion` in `ai_config_screen.dart`, which already had 86 of the same kind.

## Still needs a device or live service

- **S5:** confirm that `http://` to a public host is now refused, and that a LAN host works only after the opt-in, on a real Android device.
- **S6 / TD_QE:** run one attestation against live Venice with a real Intel PCK chain. Parsing has only been tested with synthetic quotes. If an ASN.1 detail differs, attestation fails closed and blocks Venice use; it does not weaken security.
- **S9:** test the real SQLCipher `ATTACH … KEY` / `sqlcipher_export` migration, rekey in WAL mode, and a kill during migration.
- **S16:** check whether Venice's live `/tee/signature` covers `reasoning_content`.
- **TOFU UI:** read through the badge and "Accept new fingerprint" wording on a device.
