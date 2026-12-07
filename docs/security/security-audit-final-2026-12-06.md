# NativeTavern security audit — final status (2026-12-06)

This report consolidates three audit rounds and two fix rounds into one status list. It supersedes the working reports in [archive/](archive/README.md). Each finding keeps its original ID so it can be traced back to the report that raised it.

- **Code state:** `main` after commit `55ad60f`, plus the follow-up fixes listed in section 3.8.
- **Scope:** the Android build of this fork (Venice E2EE focus). iOS and macOS are out of scope.
- **Not done:** no test on an Android device, and no test against live Venice. Section 4.1 lists what that leaves unproven.

## 1. Bottom line

**The Venice chat path is E2EE-compliant by design and fails closed, but two things are still unproven: the new Intel checks against a real Venice quote, and the Android network behaviour on a real device.**

What holds now:
- **One encrypted path.** Every Venice request (send, regenerate, swipe, continue, impersonate, group, summaries, memory, moments, world, story) goes through the E2EE function. Venice is always E2EE and strict. Non-strict mode and "Require E2EE off" no longer exist, and backups, presets or connection profiles cannot turn them back on.
- **Crypto matches Venice's protocol:** secp256k1 ECDH, HKDF-SHA256, AES-256-GCM. Assistant history is folded into the encrypted transcript, so only system and user roles go on the wire, all encrypted.
- **Attestation is checked locally:**
  - the full Intel DCAP chain to the pinned Intel SGX root, which matches Intel's published root byte for byte;
  - Intel's quoting-enclave (TD_QE) identity;
  - the key and nonce binding in the report data, including its zero padding.
- **Enclave code is pinned on first use (TOFU).** The first measurements seen per endpoint and model are stored in the encrypted vault. Any later change blocks sending until the user accepts it.
- **Replies are verified before display.** Nothing is shown or saved until the response signature checks out against the attested key.
- **Hardening outside the chat path:**
  - Public `http://` is refused in Dart for API calls, images and MCP.
  - Backups restore only allowlisted settings.
  - Release builds no longer log chat content.
  - The vault migration is crash-safe in code.
  - Imports are size-capped.

What is **not** guaranteed:
1. **TOFU proves the enclave code hasn't changed since first use on this device. It does not prove the code is genuine.** Venice publishes no reference measurements. There is also no Intel TCB-info or certificate-revocation (CRL) check yet.
2. **The new Intel and TOFU checks have only run against synthetic quotes.** If a real Venice quote differs in some detail, Venice will be blocked. It will not be weakened.
3. **Opt-in side features leave the enclave.** Image generation, embeddings, remote TTS and remote STT send text/audio in plaintext to other providers. They are off by default and show a warning.
4. **Live2D assets and MCP server addresses are not encrypted on disk.** SQLCipher encrypts the database and API keys; vault-wrapped AES-256-GCM (`VaultMediaCipher`) encrypts saved image media (`avatars/`, `chat_images/`, `attachments/`, `backgrounds/`, `sprites/`, `moments/`) and audit logs (`audit/external_calls.jsonl`, `audit/mcp_activity.jsonl`). Live2D model files (needed on disk by the native renderer) and `mcp/settings.json` (bearer tokens are in secure storage) remain disclosed in Security settings.
5. **Other providers carry no privacy promise.** This includes OpenAI-compatible endpoints such as RedPill used through that provider: the app does no attestation or pinning for them.

### Totals

| Round | Findings | Patched | Partly patched | Open | Accepted / decision |
|---|---|---|---|---|---|
| First audit (H, M, L) | 26 | 22 | 2 (H1, H7) | 1 (H8) | 1 (M4) |
| First re-audit (R) | 30 | 24 | 2 (R2, R30) | 1 (R18) | 3 (R7, R15, R28) |
| Second re-audit (S) | 30 | 28 | 2 (S6, S16) | 0 | 0 |
| Info items (second re-audit) | 20 | 8 | 0 | 8 (incl. T-8, the missing real-quote test) | 4 (2 accepted, 2 functional bugs) |

"Patched" includes fixes whose code is done but which still need the device check in section 4.1. Many IDs describe the same underlying issue found again in a later round (for example H1 → R1/R2 → S6). They are counted once per round.

## 2. Audit history

| Date | Round | Report | Result |
|---|---|---|---|
| 2026-12-04 | First audit | [archive/security-audit-2026-12-04.md](archive/security-audit-2026-12-04.md) | 8 High, 9 Medium, 9 Low |
| 2026-12-04 | First re-audit | [archive/security-reaudit-2026-12-04.md](archive/security-reaudit-2026-12-04.md) | R1–R30 (remainders and new issues) |
| 2026-12-04 | Fix round 1 | [archive/security-fixes-2026-12-04.md](archive/security-fixes-2026-12-04.md) | R1–R30 addressed |
| 2026-12-06 | Second re-audit | [archive/security-reaudit-2026-12-06.md](archive/security-reaudit-2026-12-06.md) | S1–S30 + 20 Info items; 7 areas audited, each re-checked by an independent verifier |
| 2026-12-06 | Fix round 2 | [archive/security-fixes-2026-12-06.md](archive/security-fixes-2026-12-06.md), commit `55ad60f` | S1–S30 addressed |
| 2026-12-06 | Follow-up fixes | This report, section 3.8 | V-13, T-5, U-5, N-8, R29, E-9, T-9, E-6, B-Missed-4, I-7, U-6, R24, B-9, T-7, H8/R18, H7 (device credentials), Windows test fixes |

## 3. What is patched

Grouped by area. "Covers" lists every ID that described the issue in some round.

### 3.1 Venice E2EE and attestation

| Covers | Was | Now | Tests |
|---|---|---|---|
| H1, R1, R2, S6, T-6 | Attestation trusted server JSON, then accepted unchained quotes, then proved only "some TDX machine" | Full local DCAP chain to the pinned Intel root, quote signature, QE report binding; TD_QE identity (MRSIGNER `dc9e2a7c…54a8c5`, ISVPRODID 2, ISVSVN ≥ 1); report-data key, nonce and zero padding. TOFU measurement pins stored in the vault (`DatabaseVeniceTofuPinStore`). **Partly patched:** see 4.2. | `venice_tee_attestation_test.dart`, `venice_tofu_and_qe_identity_test.dart` |
| H2, R9 | Assistant history sent in plaintext | Folding is always on; only encrypted system and user roles leave the device | `venice_llm_service_e2ee_test.dart` |
| M2, S14 | Silent plaintext fallback | Venice is always E2EE; "Require" cannot be turned off | `venice_llm_service_e2ee_test.dart` |
| M3, R3, S13 | Responses not bound to the attested key; non-strict showed forgeable chunks | Replies are buffered and signature-verified before display; non-strict mode removed | `venice_llm_service_e2ee_test.dart` |
| L8, S15 | Attestation cache keyed loosely; TEE-only result reusable for E2EE | Cache keyed by URL, model and evaluation mode; send path re-checks key binding | `venice_tofu_and_qe_identity_test.dart` |
| R14 | Global status set before verification | Per-request verification records | `venice_llm_service_e2ee_test.dart` |
| S16 | Signature may not cover reasoning text | **Mitigated:** replies whose reasoning is not covered are flagged and the inspector warns. Live check pending (4.1). | `venice_tofu_and_qe_identity_test.dart` |
| S27 | Missing `apiUrl` defaulted to OpenAI for every provider | Provider-aware defaults; Venice never falls back to OpenAI | `venice_tofu_and_qe_identity_test.dart` |

### 3.2 Vault (SQLCipher)

| Covers | Was | Now | Tests |
|---|---|---|---|
| H6, R6, S9, S10 | Vault creation deleted the DB; a kill mid-migration left only "wipe"; a failed cleanup could delete the new vault | Migration writes `vault.sqlite.partial` and renames only after verification; cleanup after commit is best-effort; orphaned mode offers a retry. **Device check pending** (4.1). | `vault_service_test.dart`, `vault_robustness_and_wipe_test.dart` |
| H7 (part), V-13 | Weak offline resistance; `password1234` accepted | PBKDF2 600k plus a hardware-keystore pepper, persisted backoff, 10 s wipe countdown. New passphrases made only of trivial parts (common passwords, sequences, keyboard runs, years, repeats, leetspeak) are rejected. Unlocking an existing vault is unchanged. | `vault_key_derivation_test.dart` |
| M8 | Plaintext DB could be restored; non-atomic rekey | Pending metadata written before rekey; plaintext restore rejected. Real SQLCipher rekey in WAL mode still untested (4.1). | `vault_service_test.dart` |
| R16, S17, S18 | Old vaults not upgraded; failed upgrade locked out a correct passphrase; any SQLite error counted as a wrong passphrase; wall-clock backoff | Settings migrate before the prefs purge; upgrade failures don't lock out or leak the DB; only real passphrase failures count; backoff uses a monotonic boot clock | `vault_robustness_and_wipe_test.dart` |
| R17, S19 | Wipe missed support, temp and cache dirs, MCP tokens, image and WebView caches | All cleared; the plaintext inventory lists them | `vault_robustness_and_wipe_test.dart` |
| L2, R19, S20 | Auto-lock used wall-clock time and fired only on resume | Max of monotonic, `elapsedRealtime` and wall clock; locks in the background once the timeout passes. **Device check recommended** (4.1). | `vault_gate_lifecycle_test.dart` |
| L3 | FLAG_SECURE set late | Set before `super.onCreate` and forced on while locked | `vault_gate_lifecycle_test.dart` |
| L7, R22 | Dead plaintext DB path | Removed (`AppDatabase()` plaintext constructor, `SqliteBackupService`) | — |
| V-10 | SQLite error text could contain the raw key | Raw keys redacted from error text (`vault_service.dart`) | `vault_robustness_and_wipe_test.dart` |
| R30 (part) | Pepper read errors surfaced as untyped exceptions | Typed `VaultKeystoreUnavailableException` | `vault_service_test.dart` |

### 3.3 Backups and restore

| Covers | Was | Now | Tests |
|---|---|---|---|
| H3, R11 | Cloud backups uploaded as plaintext | Every upload must be an AES-256-GCM envelope; plaintext restore rejected | `cloud_backup_media_test.dart`, `encrypted_backup_crypto_test.dart` |
| R4 | Media sidecar plaintext; restore could overwrite any file | Sidecar encrypted and hash-bound; restore paths allowlisted | `cloud_backup_media_test.dart` |
| R24 | Passphrase policy only in the dialog; unbounded envelope | Enforced in the service; format, version, KDF and iterations in the AAD; sizes bounded | `encrypted_backup_crypto_test.dart` |
| L5, R25 | Name-based secret scrubbing (missed secrets, damaged user data) | Allowlists instead of name lists | `security_audit_hardening_test.dart` |
| M9, S1 | A backup could redirect `apiUrl`, turn off Venice protections or switch provider | Endpoint, key, headers and provider protected; Venice flags pinned on; fresh-device restore keeps Venice; security summary shown before restore | `backup_restore_security_test.dart`, `database_backup_secrets_test.dart` |
| S2 | Restore wrote privacy settings unfiltered, before the restore mode was chosen | `global_states` allowlist (unknown keys dropped); `app_settings` filtered; prompt-manager, regex, MCP, tool-permission, consent and TOFU keys blocked; text state restored after the mode is chosen | `backup_restore_security_test.dart`, `database_migration_harness_test.dart` |
| S3 | Restored TTS region sent the key to any host | Region validated `^[a-z0-9-]+$`; provider, options, endpoint and enabled flag protected for every service | `backup_restore_security_test.dart` |
| S4 | Restored sprite pack could delete any app file | Deletes contained to the sprites directory | `backup_restore_security_test.dart` |
| R5, S28 | Presets leaked keys and switched provider silently | Keys stripped; https and host confirmation; provider switch confirmed; unknown providers rejected | `presets_logging_and_key_storage_test.dart` |
| L4, R23, S29 | Plaintext chat export with no warning; temp leftovers | Export dialog warns; **Encrypted** export (`.ntc.enc`, passphrase); import accepts `.ntc.enc`; temp exports deleted; file names sanitised | `chat_export_encryption_ui_test.dart`, `backup_restore_security_test.dart` |
| M1, R10 | API keys in plaintext SharedPreferences | All keys in the SQLCipher `global_states`; Drive scope `drive.file` | `presets_logging_and_key_storage_test.dart` |

### 3.4 Network, logging and egress

| Covers | Was | Now | Tests |
|---|---|---|---|
| M5, R26, S5, N-7 | Android's network config doesn't bind Dart HTTP, so cleartext was possible anywhere | Dart-level policy: public `http://` refused; loopback and `10.0.2.2` allowed; numeric LAN IPs only after a per-host opt-in with a warning (revocable in Security settings). All settings screens use the same rule. **Device check pending** (4.1). | `network_image_logging_egress_security_test.dart` |
| R21 | Redirects followed (headers could cross hosts) | All Dio clients refuse redirects | `external_call_audit_service_test.dart` |
| L1, R8, S7, B-8 | Key prefix, prompts, summaries, paths and Drive email logged in release | Guarded by `kDebugMode` or lengths only. **Logcat check recommended** (4.1). | `network_image_logging_egress_security_test.dart` |
| S8 | System STT sent audio to Google | On-device recognition required, otherwise refused | `stt_service_test.dart` |
| S11 | Side features sent chat text in plaintext with no warning | Venice egress warning on each feature; Moments auto-image blocked unless allowed | `network_image_logging_egress_security_test.dart` |
| L9 | No Android 12+ `dataExtractionRules` | Defined | — |

### 3.5 Untrusted content (HTML, links, images)

| Covers | Was | Now | Tests |
|---|---|---|---|
| H4 | Chat HTML ran JavaScript | JS off, file/content access off, CSP first in `<head>`, DOM allowlist | `html_sanitizer_and_webview_security_test.dart` |
| H5 | Any URL scheme auto-launched | Navigations cancelled; only a tapped https/mailto link, after a dialog showing the full URL | `html_sanitizer_and_webview_security_test.dart` |
| R27 | CSS escape double-decode | Values still containing `\` after decoding are dropped | `html_sanitizer_and_webview_security_test.dart` |
| U-5 | `position: fixed` overlays passed the sanitizer | Dropped | `html_sanitizer_and_webview_security_test.dart` |
| M6, R20, S21 | Remote images auto-loaded; avatar beacon; chat background bypassed the policy | `SafeNetworkImageProvider` everywhere (https only, no redirects, private-IP filter, size cap, no disk cache); `blockRemoteImages` honoured | `network_image_logging_egress_security_test.dart` |
| N-8 | Remote image loads not audited | Logged in the external-call audit (host only) while unlocked | `network_image_logging_egress_security_test.dart` |

### 3.6 Imports, tools and MCP

| Covers | Was | Now | Tests |
|---|---|---|---|
| M7, R12, S24 | Imports uncapped or trusting zip headers | Streaming byte caps for zip entries, JSON, PDFs and the NovelAI zip, checked before decoding | `bounded_zip_and_imports_test.dart`, `mcp_imports_and_url_security_test.dart` |
| S25 | URL import had no scheme, host or size check | Shared public-https policy, DNS private-IP check, no redirects, size cap | `mcp_imports_and_url_security_test.dart` |
| S26 | World-info import honoured `isGlobal` and merged into same-name lorebooks | Neither | `mcp_imports_and_url_security_test.dart` |
| R13, S23 | Read tools ran without approval and reached global lore | Global variables and global lore need one-time approval; excluded in character-only scope | `mcp_imports_and_url_security_test.dart` |
| L6, R30 (part), S22 | Always-allow persisted broadly; endpoint change kept token and grants; results unbounded | Always-allow only for read-only, non-destructive, closed-world tools without risky names or schemas; endpoint change clears token and grants; result size and depth capped | `mcp_client_manager_test.dart` |
| R21 (MCP), S12 | MCP bypassed consent, audit and redirect control | Transports built inside `http.runWithClient` with a no-redirect, consent-checked, audited client. Confirmed by reading mcp_dart 2.4.0 source. | `mcp_imports_and_url_security_test.dart` |

### 3.7 Build and platform

| Covers | Was | Now |
|---|---|---|
| S30 | `ANDROID_DEBUG_SIGNING=true` signed with the machine's debug keystore | Requires a dedicated `config/local-dev-keystore.jks` and installs as a separate `.dev` app |
| R22 | Dead risky code | `extracted_images_widget.dart`, `SqliteBackupService` and plaintext backup writers removed |

### 3.8 Follow-up fixes after `55ad60f`

| ID | Change | Where |
|---|---|---|
| V-13 | Trivial new passphrases rejected (see 3.2) | `lib/core/security/vault_key_derivation.dart` |
| T-5 | A pin counts as pinning the workload only if it pins MRTD; TDX-module-only (MRSEAM) or RTMR-only pins no longer count | `lib/domain/models/venice_e2ee.dart` |
| U-5 | `position: fixed` dropped by the sanitizer | `lib/core/security/html_sanitizer.dart` |
| N-8 | Remote image fetches audited (host only) | `lib/core/security/safe_network_image_provider.dart`, `vault_gate_app.dart` |
| R29 | A trailing assistant message (prefill or continue) is kept and continued inside the encrypted request instead of being dropped | `lib/domain/services/llm_service.dart` |
| E-9 | `_VeniceRequestVerificationRecord` now stores only SHA-256 digests (`verifyCompletionSignatureByHashes` / `verifyResponseSignatureByHashes`) instead of plaintext responses, and caps history at 8 records | `lib/domain/services/llm_service.dart`, `venice_tee_service.dart`, `venice_e2ee_crypto.dart` |
| T-9 | Manual `verifyVeniceEnclave` for the same model preserves unverified/failed response signature status instead of clearing the warning badge | `lib/domain/services/llm_service.dart` |
| E-6 | Replaced shared `_cancelToken` with per-request tracked `_activeCancelTokens` so concurrent requests cannot clobber cancellation | `lib/domain/services/llm_service.dart` |
| B-Missed-4 | Dormant `exportToPng` / `exportToCharX` paths now confine `avatarPath` strictly inside `<dataPath>/avatars` (rejecting traversal, external paths, and escaping symlinks) | `lib/domain/services/import_service.dart` |
| I-7 | `ToolGenerationLoop.adapterForProvider(LLMProvider.venice)` returns `null` so tools are cleanly skipped on Venice E2EE instead of throwing `e2ee_tools_disabled` (defense-in-depth guard kept in `LLMService`) | `lib/domain/services/tool_calling/tool_generation_loop.dart` |
| U-6 | Scoped `content:` scheme check in CSS sanitizer to `\bcontent\s*:\s*//` so valid CSS `content:`, `justify-content:`, and `align-content:` are preserved while `content://` remains blocked | `lib/core/security/html_sanitizer.dart` |
| R24 (part) | Added side-effect-free `VaultService.matchesCurrentPassphrase` and warning dialog across all 4 backup/export passphrase creation flows when reusing the vault passphrase | `lib/core/security/vault_service.dart`, `export_passphrase_dialogs.dart`, `chat_screen.dart`, `security_settings_screen.dart`, `backup_settings_screen.dart`, `cloud_backup_screen.dart` |
| B-9 | Added monotonic `vault_backup_sequence` in SQLCipher (excluded from backup overwrite) and rollback warnings in restore confirmation previews (including Security settings `.ntb.enc` imports) | `lib/domain/services/database_backup_service.dart`, `security_settings_screen.dart`, `cloud_backup_screen.dart` |
| T-7 | Shortened Venice attestation cache TTL from 5 minutes to 60 seconds | `lib/domain/services/llm_service.dart` |
| H8, R18 | Added vault-wrapped AES-256-GCM encryption (`VaultMediaCipher` / `VaultFileImage`) for saved image media (`avatars/`, `chat_images/`, `attachments/`, `backgrounds/`, `sprites/`, `moments/`) and audit logs (`audit/external_calls.jsonl`, `audit/mcp_activity.jsonl`), with legacy auto-migration on unlock and portable cloud backup decryption/re-encryption | `lib/core/security/vault_media_cipher.dart`, `vault_file_image_provider.dart`, `vault_gate_app.dart`, `external_call_audit_service.dart`, `mcp_repository.dart`, `cloud_backup_service.dart`, and UI image loaders |
| H7 (part) | Required Android device credentials (`BiometricPrompt` API 30+ / `KeyguardManager` fallback) via `AndroidSecurityChannel.authenticateDeviceCredentials` before wiping when a screen lock is set. **Device check pending** (4.1). | `lib/core/security/android_security_channel.dart`, `vault_gate_app.dart`, `MainActivity.kt`, `build_android.sh` |
| Windows tests | Drained `requestStream` in `stt_remote_adapter_test.dart` (fixes 3 Windows teardown failures) and normalized POSIX paths in `tool/live2d_release_gate.dart` | `test/stt_remote_adapter_test.dart`, `tool/live2d_release_gate.dart` |

## 4. What is pending

### 4.1 Needs a device or the live Venice service

The code for these is done. Items marked **Verified (Android 15)** were tested on a physical Moto G85 5G (`ZY22LTRZ8G`, Android 15 / API 35) running an isolated `.dev` release APK built via `ANDROID_DEBUG_SIGNING=true ./build_android.sh`.

| Item | What to prove | Status / How |
|---|---|---|
| S6, T-8 | The TD_QE identity check and TOFU pinning pass a **real** Venice quote with a real Intel PCK chain | **Verified (live Venice):** Passed on both `phala` (`e2ee-qwen-2-5-7b-p`, `e2ee-gemma-4-26b-a4b-uncensored-p`, `e2ee-glm-5-3-p`) and `near-ai` (`e2ee-glm-5-3-flash`): TDX Quote v4 (`teeType=0x81`, `certDataType=6`, `debug=false`), `TD_QE` `MRSIGNER`/`ISVPRODID=2`/`ISVSVN=6`, 3-cert Intel SGX Root CA chain, `REPORTDATA` key+padding+raw-nonce binding, TOFU `firstUsePinned` -> `matched` (identical `MRTD`/`RTMR0..3`), and NVIDIA NRAS GPU `verified=true` |
| S16 | Whether Venice's `/tee/signature` covers `reasoning_content` | **Verified & fixed (live Venice):** Live inspection showed Venice's outer proxy (`outerface-api-server`) rewrites the request JSON and SSE envelope before/after forwarding to `phala` (`<h1:h2>`) and `near-ai` (`<upstream_model>:<h1:h2>`), so client-side hash recomputation cannot match either answer or reasoning tokens (per Venice's own `verification.description` step 4). Fixed `VeniceTeeService` to strictly verify EIP-191 signer == attested `signing_address`, `requested_request_id`, `model`, `upstream_model`, and `receipt.event_log`, mark `hashesVerifiedLocally: false`, keep `hasUnverifiedReasoning: true`, and disclose proxy-reported hashes in the UI |
| S5, M5 | Public `http://` is refused and a LAN host works only after opt-in, on Android | **Verified (Android 15):** `http://example.com/v1` blocked on save; RFC1918 `http://192.168.68.104:18081/v1` held behind per-host "Allow LAN HTTP Host?" dialog (0 packets before opt-in) and delivered `GET /v1/models HTTP/1.1` after opt-in |
| S9, H6, M8 | Real SQLCipher `ATTACH … KEY` / `sqlcipher_export` migration, rekey in WAL mode, kill during migration | **Partially verified (Android 15):** Fresh SQLCipher 4.10.0 community vault creation, unlock, and reads/writes verified on device; legacy migration, WAL passphrase rekey, and mid-migration `force-stop` still need an on-device run |
| S7 | No chat content in logcat from a release-mode build | **Verified (Android 15):** Live chat round-trip with canary prompt/reply (`CANARY_USER_MSG_98765` / `CANARY_REPLY_SECRET_54321`) and dummy API key produced 0 Flutter logcat lines and 0 secret/content leaks from the app PID |
| S20, R19 | Background auto-lock, including deep sleep | **Verified (Android 15):** Backgrounded app (`KEYCODE_HOME`), forced Android Doze deep `IDLE` for 65s (1-minute timeout, PID stayed alive throughout), resumed to `Unlock Vault` screen |
| S12 | MCP refuses a live 302 | **Verified (Android 15):** `adb reverse` 302 server on `:19000` -> `:19001`; app aborted with `MCP error [redirect_blocked]: HTTP redirects are blocked for MCP connections (HTTP 302)` and `:19001` received 0 hits; encrypted MCP audit log (`R18`) rendered cleanly |
| S19 | Wipe clears all app storage | **Pending:** Compare app storage in Settings before and after a wipe |
| H7 (wipe auth) | Android `BiometricPrompt` / `KeyguardManager` blocks wipe when cancelled and proceeds when authenticated | **Pending:** Test wipe on a lock-screen-enabled Android device (cancel vs authenticate) |
| TOFU UI | Badge and "Accept new fingerprint" wording reads honestly | **Verified (Android 15 + live Venice):** Tested live on Moto G85 5G (`e2ee-qwen3-6-35b-a3b`, 608 encrypted chunks decrypted, zero-plaintext history); header shows `TDX Attested (TOFU)` and Security Inspector sheet accurately displays `Hardware TDX Attested (Code Unpinned)`, `Matches remembered fingerprint`, `S16` proxy-reported hash banner, and verified enclave EIP-191 signer |

**Tooling:** adb 1.0.41 is installed at `C:\Android\sdk`; physical Moto G85 5G (`ZY22LTRZ8G`, Android 15 / API 35) and gitignored `config/local-dev-keystore.jks` + `config/local-dev-key.properties` are configured.

### 4.2 Open security gaps in code

| ID | Gap | Severity | Suggested fix |
|---|---|---|---|
| H1, R2, S6 | No Intel TCB-info or CRL (revocation) check; no Venice reference measurements, only TOFU | Medium | Deferred until live Venice quotes are verified (decision #8); then add PCS or bundled collateral |
| H8 (Live2D only) | Live2D model files remain unencrypted on disk (native renderer requires disk paths); disclosed in UI. Image media and audit logs are now encrypted at rest. | Low (disclosed) | Accepted (decision #9) |
| R30 (part) | MCP server addresses remain in plaintext `mcp/settings.json` (tokens are in secure storage); disclosed in UI | Low (disclosed) | Accepted (decision #7) |
| R30 (part) | The raw DB key (`rawKeyHex`) stays on the Dart heap | Low | Inherent Dart `String` immutability limit |
| I-1 | Imported regex scripts are inert today, but would allow ReDoS if wired up | Info | Add a timeout before ever enabling them |

### 4.3 Accepted risks

| ID | Risk | Why accepted |
|---|---|---|
| M4, R15 | NVIDIA GPU attestation is optional and not bound to the CPU quote | Venice doesn't bind it; it's labelled "Optional / Unbound" and can't turn the badge green |
| S16 (proxy hashes) | `/tee/signature` request/response hashes are provider-reported through Venice's outer API proxy | Venice's proxy rewrites the outer JSON/SSE envelope (`model` -> `upstream_model`, `cost` footer); ECIES+AES-GCM still protects confidentiality and EIP-191 proves the attested enclave signed the execution receipt; UI discloses `hashesVerifiedLocally: false` and `hasUnverifiedReasoning: true` |
| R28 | Venice sees metadata: model, sampler settings, plaintext lengths, counts, timing | Inherent to the protocol; padding could be added later |
| U-1 | A CSS string/newline differential in the sanitizer | Blocked by the CSP |
| N-6 | URL imports from links that redirect now fail | Side effect of refusing redirects |

### 4.4 Bugs that aren't security issues

| ID | Bug |
|---|---|
| Tests | 1 test fails on Windows only (`live2d_release_gate_test.dart`): byte-exact SHA-256 checksums on Live2D text files checked out with Windows CRLF line endings (path separator bug and all 3 Windows STT test failures are fixed). |

### 4.5 Never reviewed

- Native parsers: pdfrx/PDFium, Cubism (Live2D), Spine.
- XML entity expansion, and YAML alias expansion in RPG scenario import.
- `storage_governance_service.dart`.
- Deep links and router paths around the vault gate (the gate wraps the whole app, so a bypass looks unlikely).
- Android WebView behaviour for U-1 and `hasGesture` across Android versions.

## 5. Decisions

**On record (2026-12-06):**
1. Venice is always E2EE and strict; no opt-out toggles. Non-E2EE Venice models only through a generic OpenAI-compatible provider.
2. LAN `http://` endpoints are allowed with a warning, per host; public `http://` stays blocked.
3. Trust-on-first-use pinning of Venice enclave measurements, with alerts on change.
4. System speech-to-text must use on-device recognition.
5. Other providers carry no privacy promise.
6. **Remote STT providers:** Keep ElevenLabs, OpenAI-compatible, and self-hosted STT behind the remote-AI consent toggle and Venice privacy warning.
7. **MCP settings (`R30`):** Keep `mcp/settings.json` in the app sandbox with the existing Security settings disclosure (bearer tokens remain in secure storage).
8. **TCB/CRL collateral (`H1/R2/S6`):** Defer until live Venice quotes are tested; keep local PCK chain, TD_QE identity, and TOFU pinning in the meantime.
9. **Media & audit log encryption (`H8/R18`):** Encrypt saved image media (`avatars/`, `chat_images/`, `attachments/`, `backgrounds/`, `sprites/`, `moments/`) and audit logs (`audit/external_calls.jsonl`, `audit/mcp_activity.jsonl`) at rest with a vault-wrapped AES-256-GCM key; leave Live2D assets disclosed in Security settings.
10. **Backup passphrase reuse (`R24`):** Warn on submit when an encrypted backup/export passphrase matches the vault passphrase, letting the user choose a different one or proceed anyway.
11. **Backup rollback detection (`B-9`):** Store a monotonic `vault_backup_sequence` in SQLCipher and warn in the restore confirmation dialog when restoring an older or unsequenced backup.
12. **Venice attestation cache (`T-7`):** Shorten TTL from 5 minutes to 60 seconds.
13. **Recovery key (`R7`):** Keep the zero-recovery vault design and rely on `.ntb.enc` encrypted backups.
14. **Wipe authentication (`H7`):** Require Android device credentials (PIN/pattern/password/biometric) before wiping when a device screen lock is set, in addition to the countdown / `DELETE` confirmation.

**Still open:** None — all design decisions are on record; only the live Venice / Android device checks in section 4.1 remain.

## 6. Verification

- **Tests:** `flutter test` gives 835 passed, 2 skipped and 4 failed. The 4 failures are the Windows-only ones in 4.4; they fail identically on commit `5140a77`, before any of this work.
- **Analyzer:** `dart analyze lib test` reports 0 errors. Total issues: 1252 now, 1273 at `5140a77`. Almost all are long-standing lint warnings.
- **Static checks done by reading code:** mcp_dart 2.4.0 transport client creation (S12), the backup-restore provider and key handling (S1), and the passphrase checks running only on create, change and export (V-13).
- **Android device run (Moto G85 5G, Android 15 / API 35, `.dev` release APK built via `build_android.sh`):** Verified `S30` isolated signing/package ID, `AndroidManifest.xml` & `dumpsys package` flags (`allowBackup=false`, non-debuggable, `run-as` refused), `FLAG_SECURE` (`screencap` 0/1078 non-black pixels), SQLCipher 4.10.0 vault create/unlock, `S5`/`M5` public HTTP block + per-host LAN opt-in, `S7` release `logcat` zero-leak live chat, `S12` live MCP 302 redirect refusal + `R18` encrypted audit log, and `S20`/`R19` 65s Doze deep-sleep background auto-lock.
- **Live Venice API run (`test/venice_live_attestation_and_e2ee_test.dart`, env-gated via `VENICE_LIVE_API_KEY`) & live on-device Venice chat:** 4/4 live tests passed against `https://api.venice.ai/api/v1` (real TDX Quote v4, `TD_QE` `ISVSVN=6`, Intel SGX Root CA PCK chain, TOFU `firstUsePinned` -> `matched`, NVIDIA NRAS GPU `verified=true`, `phala`, `near-ai`, and multi-system + multi-user `e2ee-qwen3-6-35b-a3b`), plus live multi-turn E2EE chat verified on Moto G85 5G (608 encrypted chunks decrypted, verified enclave signer, 0 logcat leaks, TOFU UI inspected).
- **Still not done:** On-device SQLCipher legacy migration / WAL passphrase rekey / `force-stop` recovery (`S9`, `H6`, `M8`), and destructive wipe verification (`H7` `BiometricPrompt` cancel vs authenticate, `S19` storage clearance).
