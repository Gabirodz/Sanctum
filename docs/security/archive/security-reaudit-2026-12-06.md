# NativeTavern security re-audit #2 — 2026-12-06

Third pass over the security work. It checks which findings from
[security-audit-2026-12-04.md](security-audit-2026-12-04.md) (H/M/L) and
[security-reaudit-2026-12-04.md](security-reaudit-2026-12-04.md) (R1–R30) are really fixed, tests the claims in
[security-fixes-2026-12-04.md](security-fixes-2026-12-04.md), and looks for new issues.

- **Code audited:** `main` at `5140a77` plus the uncommitted working tree (diff fingerprint `1b867f41939e0282`, taken 2026-12-05 19:47). Line numbers refer to that tree.
- **Method:**
  1. Seven parallel audits, one per area: vault, Venice E2EE message path, TEE attestation, backups/secrets, untrusted content, imports/tools/MCP, and network/platform/logging. Each re-checked its prior items against the code, not against the fixes doc.
  2. Seven independent verifiers, one per area. Each tried to disprove every finding and every "Fixed" claim, and recorded what it found that the auditor had missed.
  3. Direct checks of the disputed or highest-impact claims: the network policy for Dart HTTP (by reading Flutter engine artifacts), the vault-creation catch path, MCP token handling, sprite deletion, and the `apiUrl` default.

  Severities below are the verified ones, not the auditors' first ratings.
- **External checks:** Intel's SGX Root CA PEM was fetched twice, independently. Venice's public E2EE docs were read. No repo content was sent anywhere.
- **Tests:** `flutter test` on the 21 security suites gave 222 passed, 0 failed (Windows host). Nothing was run on an Android device.
- **Status meanings:** *Verified* means traced in code and confirmed by the verifier. *Likely* means confirmed in code, but runtime behaviour was not observed. *Rejected* means disproved (see Part 3).

---

## Bottom line: is it Venice E2EE-compliant?

**Yes for the chat path under default settings, with real gaps around it.**

Defaults are: Venice provider, E2EE on, Require on, Strict on. Configs stored by older versions that lack these fields also default to on.

What holds (verified):
- **One encrypted path.** Every LLM-shaped request goes through `_streamVeniceE2eeWithReasoning`. That covers send, regenerate, swipe, continue, impersonate, group turns, summaries, long-term memory, moments, world runtime and story. No side call reaches Venice in plaintext. Tool calling is refused under E2EE, and the old `_streamOpenAI` path has no callers.
- **Crypto matches Venice's documented protocol.** It uses secp256k1 ECDH, HKDF-SHA256 (no salt, info `ecdsa_encryption`), AES-256-GCM, the `pub(65)||nonce(12)||ct+tag` layout and the `X-Venice-TEE-*` headers. Points are fully validated and ephemeral keys are zeroed. Assistant history is folded into the encrypted transcript. That goes beyond Venice's own requirement, which covers only user and system messages.
- **Attestation chains to Intel locally.** The full DCAP chain is checked: quote ECDSA, QE report binding and signature, and the PCK chain with validity, basicConstraints and keyUsage. **The pinned Intel SGX Root CA matches Intel's published root byte for byte** (DER SHA-256 `44a0196b…74d3`). REPORTDATA binds the key address and the client nonce in Venice's documented `[address(20) | zeros(12) | nonce(32)]` layout. Unsigned or unchained quotes are rejected in strict mode, and no catch block on the attestation path fails open.
- **Strict responses are verified before use.** Nothing is shown or saved until `/tee/signature` verifies against the attested address with request-hash binding. A 404, timeout, missing completion id or disabled auto-verify all fail closed.

What "E2EE" does **not** guarantee today:
1. **"Attested" means some genuine Intel TDX machine, not Venice's code.** There are no MRTD/RTMR pins, no TCB/CRL checks and no QE-identity check (S6). The UI is honest about this ("TDX Attested (Code Unpinned)").
2. **The protections can be switched off silently.** A restored backup or an applied connection profile can turn Require, Strict or E2EE itself off, or change the provider, with no prompt (S1).
3. **Opt-in side features send chat content in plaintext.** Image generation, embeddings/RAG, TTS and STT go to other providers with no E2EE-aware warning. System STT sends microphone audio to Google (S8, S11).
4. **Two platform leaks undercut the vault and the network policy.** Release builds write AI-generated text to logcat (S7). Android's `network_security_config` does not restrict the app's Dart HTTP traffic, so the "cleartext blocked" fix (M5) covers only the WebView (S5).
5. **The response-signature format is unproven against Venice.** Venice does not document the `/tee/signature` signed-text format or whether reasoning is covered. Only mocks test it (S16, Part 4).

---

## Part 1 — Status of prior findings

"Fixed (verified)" means the auditor and the independent verifier both confirmed it in code.

### First audit (H/M/L)

| ID | Finding | Status now | Evidence / what remains |
|---|---|---|---|---|
| H1 | Attestation trusts server JSON | **Partly fixed** | Real DCAP chain to the pinned Intel root (`venice_tee_service.dart:120-316, 1487-1954`). `server_verification` is informational only. No TCB, CRL, QE identity or measurement pins (S6). |
| H2 | Assistant history in plaintext | **Fixed under defaults** | Folding is forced in strict/require (`llm_service.dart` ~3641-3643). Plaintext needs Require, Strict and Fold all off. |
| H3 | Cloud backups in plaintext | **Fixed (verified)** | Every upload refuses non-envelopes. Plaintext restore is rejected (`cloud_backup_service.dart:445-466, 590-628`, `google_drive_service.dart:323-346`). |
| H4 | WebView runs untrusted JS | **Fixed (verified)** | JS off, file/content access off, CSP first in `<head>`, DOM allowlist. The CSS string differential (S-Info U-1) is stopped by the CSP. |
| H5 | Any URL scheme auto-launched | **Fixed (verified)** | All navigations cancelled. Only a gesture-initiated https/mailto link gets the confirm dialog, which shows the full URL. |
| H6 | Vault creation deletes the DB | **Partly fixed** | `ATTACH`/`sqlcipher_export` migration with row-count checks now exists. A kill mid-migration leaves wipe as the only option (S9). A failed cleanup can delete the new vault after the plaintext was zeroed (S10). |
| H7 | Weak offline resistance, wipe unauthenticated | **Partly fixed** | PBKDF2 600k, device pepper, persisted backoff, 10 s countdown before wipe. Wipe still needs no device credential, and `password1234` is accepted (Info). |
| H8 | Only the SQLite file is encrypted | **Not fixed (disclosed)** | Media and audit logs are still plaintext. The UI inventory is incomplete (S19). |
| M1 | API key mirrored to prefs | **Fixed (verified)** | No secret-named prefs keys anywhere in `lib/` (R10 check). |
| M2 | Silent plaintext fallback | **Mostly fixed** | Fails closed under the defaults. Still open: Require off plus a cold capability cache (S14), and a backup that turns Require off (S1). |
| M3 | Responses not bound to the attested key | **Fixed in strict only** | The signature gate closes it in strict mode. Non-strict mode shows forgeable chunks (S13). Reasoning is not covered (S16). |
| M4 | NVIDIA NRAS optional/unsigned | **Partly fixed (accepted)** | JWKS signature, `iss`, `exp` and nonce are now checked. It stays optional and is not bound to the CPU quote, and it cannot turn the status green. |
| M5 | Cleartext HTTP app-wide | **Fixed for WebView only** | The NSC allows cleartext only to localhost, 127.0.0.1 and 10.0.2.2, with no user CAs. **Dart/Dio and `Image.network` traffic ignores it** (S5). |
| M6 | Markdown links / remote images | **Fixed in chat (verified)** | The chat background `Image.network` bypasses the policy (S21). |
| M7 | No size limits on imports | **Partly fixed** | Zip and PNG are bounded. JSON, PDF, URL import and the NovelAI zip are uncapped (S24, S25). |
| M8 | Plaintext restore, non-atomic rekey | **Fixed (logic)** | Pending metadata is written before rekey. Real SQLCipher rekey in WAL mode is untested (Part 4). |
| M9 | Malicious backup redirects `apiUrl` | **Fixed for endpoints** | `apiUrl`, `apiKey`, `customHeaders` and `openRouterProvider` are stripped. Other security fields still pass through (S1–S4). |
| L1 | API key prefix logged | **Fixed** | — |
| L2 | Auto-lock uses wall clock | **Fixed with gaps** | Max of monotonic, elapsedRealtime and wall clock. It only fires on resume (S20). |
| L3 | FLAG_SECURE set late | **Fixed (verified)** | Set before `super.onCreate` and forced on while locked. |
| L4 | Plaintext temp files / clipboard | **Fixed** | Clipboard copy removed; temp chat export deleted. Other export leftovers are in S29. |
| L5 | Name-based secret scrubbing | **Fixed** | Allowlists replace the name blocklist (R25). |
| L6 | MCP always-allow persists | **Partly fixed** | Scoped per `server::tool`. The heuristic is a blocklist, and grants survive an endpoint change (S22). |
| L7 | Dead plaintext DB path | **Fixed (verified)** | No production plaintext DB path remains. |
| L8 | Attestation cache / badge | **Partly fixed** | Keyed by url, model and strict, but not by evaluation mode (S15). |
| L9 | No `dataExtractionRules` | **Fixed (verified)** | — |

### Re-audit (R1–R30)

| ID | Finding | Status now | Evidence / what remains |
|---|---|---|---|---|
| R1 | Strict accepts unchained quote | **Fixed (verified)** | `requireVerifiedChain = veniceStrictE2ee`, enforced on every send path. Strict can be turned off by a backup (S1). |
| R2 | Code identity unverified | **Partly fixed** | UI wording is honest. `VeniceAttestationPinPolicy` has no production entry point (`vault_gate_app.dart:283`) (S6). |
| R3 | Signature not enforced on streaming | **Fixed in strict (verified)** | Non-strict mode still yields before verifying and ignores failures (S13). |
| R4 | `.ntm` sidecar plaintext / restore anywhere | **Fixed (verified)** | Sidecar is encrypted, its hash is bound in the `.ntb` and checked before decrypt, and restore paths are allowlisted. `.json` under `sprites/` enables S4. |
| R5 | Presets leak or redirect keys | **Mostly fixed** | Keys stripped, https and host confirmation required. A preset can still switch the provider silently (S28). |
| R6 | Vault creation deletes DB | **Partly fixed** | See H6 (S9, S10, S18). |
| R7 | No pepper recovery | **Partly fixed** | Pepper read back after creation and fails closed. No recovery key (open decision). |
| R8 | Prompts logged in release | **Partly fixed** | LLMService logs are guarded. `world_runtime` and `chat_providers` debugPrints still leak content (S7). |
| R9 | Fold off in strict | **Fixed (verified)** | — |
| R10 | Non-LLM keys in prefs | **Fixed (verified)** | Keys live in SQLCipher `global_states`. Drive scope is `drive.file`. |
| R11 | Plaintext backup paths | **Fixed (verified)** | — |
| R12 | Zip caps trust headers | **Fixed (verified)** | Real streaming byte count (archive 4.7.1 `decodeLimited`). Residual: whole archive held in RAM (S24). |
| R13 | Tool-calling gaps | **Mostly fixed** | Full arguments shown. Read tools run without approval and reach global lore (S23, Low). |
| R14 | Global Venice state | **Fixed (verified)** | Per-request records. The cancel token is still shared (Info). |
| R15 | NRAS not in policy | **Accepted** | Labelled "Optional / Unbound". |
| R16 | Vault not upgraded / iterations unbounded | **Partly fixed** | Clamping works. A failed upgrade blocks a correct unlock (S18). |
| R17 | Wipe doesn't wipe | **Partly fixed** | Path-safe, but support, temp and cache dirs, MCP tokens and image caches survive (S19). |
| R18 | Media / audit plaintext | **Partly fixed (disclosed)** | Inventory incomplete (S19). |
| R19 | Auto-lock during sleep | **Partly fixed** | See L2 (S20). |
| R20 | Moments avatar beacon | **Fixed (verified)** | — |
| R21 | Redirects | **Partly fixed** | All Dio clients refuse redirects. The MCP client doesn't (S12). |
| R22 | Dead risky code | **Fixed (verified)** | — |
| R23 | Chat export plaintext | **Partly fixed** | Filename is sanitised. No warning and no encrypted option (S29). |
| R24 | Backup passphrase / envelope bounds | **Fixed (verified)** | Format, version, kdf and iterations are in the AAD; the salt is a key input. |
| R25 | Lossy scrubbing | **Fixed** | — |
| R26 | NSC blocks LAN endpoints | **Premise likely wrong** | NSC doesn't bind Dart HTTP, so LAN `http://` probably works for API clients (S5). Needs a device test. |
| R27 | CSS escape double-decode | **Fixed (verified)** | Separate quote/newline differential found (U-1, Info). |
| R28 | Metadata leakage | **Accepted** | Model, sampler params, lengths and timing are visible to Venice. |
| R29 | Fold-mode prefill bug | **Not fixed** | Functional only. |
| R30 | Misc | **Partly / accepted** | `rawKeyHex` can't be zeroed (Dart String). MCP endpoints are in plaintext `mcp/settings.json`. |

---

## Part 2 — Open issues (new and remaining)

Each finding now has a **Status (2026-12-06)** line describing the implementation that followed this audit. Device-only checks still open are listed in Part 5.

Original audit IDs are in brackets: V vault, E E2EE path, T attestation, B backups, U content, I imports/tools, N platform. "Missed" items were found by a verifier, and "X" items in direct checks.

**Backup threat model (S1–S4).** Backups are AES-GCM envelopes under a user passphrase. A malicious backup therefore needs one of two things:
- (a) the victim restores a file someone else built, using a passphrase that person gave them (for example a shared "setup" or character pack backup); or
- (b) someone with Drive write access replays one of the victim's own older backups.

### Medium

**S1. Restoring a backup or applying a connection profile can silently turn off Venice E2EE protections.** [B-1, T-Missed-1, E-Missed-1] Verified.
- **Files:** `database_backup_service.dart:105-110` (`_protectedLlmGlobalStateFields` lists only `apiKey`, `apiUrl`, `customHeaders`, `openRouterProvider`) and `:1156-1177` (`_sanitizeLlmConfigMap` copies every other field). Connection profiles go `ConnectionProfile.fromJson` (`settings_providers.dart` ~810-815) → `applyConfig`.
- **Issue:** `veniceE2eeEnabled`, `veniceRequireE2ee`, `veniceStrictE2ee`, `veniceAutoVerifySignatures`, `veniceFoldAssistantHistory` and `provider` are all imported as-is from the `llm_config`, `llm_provider_config_*` and `connection_profiles` rows. The user gets no notice.
- **Scenario:** precondition (a). After the next cold start, Venice prompts go out as plaintext (Require/E2EE off), or in non-strict mode (forgeable chunks, S13; unchained attestation accepted). The key stays bound to the local `apiUrl`, so this is a silent downgrade, not exfiltration to a third party. The badge changes, but nothing explains why.
- **Fix:** add the Venice flags and `provider` to the protected set. On import, keep the stricter of the local and backup values. Show a diff before applying any change that lowers security.
- **Status (2026-12-06):** **Fixed.** Venice flags and `provider` are protected on restore and in connection profiles; Venice flags are pinned to `true`; a fresh-device restore keeps Venice with the official URL; the restore UI shows a security summary first. Tests: `backup_restore_security_test.dart`, M9 in `database_backup_secrets_test.dart`.

**S2. Restore writes privacy-relevant settings without filtering, before the user picks a restore mode.** [B-3, B-4, U-4] Verified.
- **Files:** `database_backup_service.dart:1017-1019` (`app_settings` passes through); `cloud_backup_service.dart:1076-1137` (`restoreTextState` runs at download time, before the add-new/merge/replace choice).
- **What a backup can set:**
  - `chatAppearance.blockRemoteImages=false`, which turns tracking pixels back on everywhere
  - `enableDebugLog`, and the memory, semantic-search and moments toggles
  - prompt-manager config, which can rewrite outgoing prompts
  - regex scripts (inert today, see Part 3)
  - a remote-URL chat background (S21)
- **What it cannot set:** MCP servers, tool always-allow grants, `ai_data_sharing_choice`.
- **Fix:** allowlist the restorable settings, pin the security booleans to their local values, honour the restore mode, and preview the changes.
- **Status (2026-12-06):** **Fixed.** `global_states` restore uses an explicit allowlist (unknown keys dropped); `app_settings` is filtered and privacy toggles keep local values; prompt-manager, regex, MCP, tool-permission, consent and TOFU-pin keys are blocked; `restoreTextState` now runs after the restore mode is chosen.

**S3. A restored TTS `providerOptions.region` sends the TTS key and spoken text to any host.** [B-2] Verified.
- **Files:** `tts_service.dart:1262-1264, 1389-1391`. The Azure endpoint is built as `https://$region.tts.speech.microsoft.com` with no validation. `database_backup_service.dart:1015-1070` does not protect `provider` or `providerOptions`.
- **Scenario:** precondition (a), plus the user has a TTS key and an empty `apiEndpoint`. The backup sets `provider=azure` and `region="evil.example/x?"`. The next spoken reply sends `Ocp-Apim-Subscription-Key` and the text to `evil.example`. Switching the provider in the STT or vector-storage rows sends a key to another vendor's default host (Low).
- **Fix:** validate the region against `^[a-z0-9-]+$`, and protect `provider`, `providerOptions` and `enabled` on import.
- **Status (2026-12-06):** **Fixed.** Azure region validated against `^[a-z0-9-]+$`; `provider`, `providerOptions`, `apiEndpoint` and `enabled` are protected for TTS, STT, image, translation and vector settings.

**S4. A restored sprite pack can make "Delete sprite" delete any app file, including the vault.** [B-Missed-1] Verified.
- **Files:** `sprite_service.dart:106-115` (`removeSprite` deletes `File(sprite.imagePath)` with no containment check). `sprite_pack.json` is restorable under `sprites/` (R4 allowlist). The `storageRoots` rewrite (`cloud_backup_service.dart:1160-1179`) turns attacker-chosen roots into this device's real paths.
- **Scenario:** precondition (a). The user then deletes that sprite. `vault_meta.json` or `vault.sqlite` is deleted, which locks the user out or loses the data (combined with S9, the only option left is wipe).
- **Fix:** resolve `imagePath` and require `p.isWithin(spritesDir, …)` before deleting. Ignore absolute paths in restored packs.
- **Status (2026-12-06):** **Fixed.** Sprite deletes require the resolved path to be inside the sprites directory; absolute paths in restored packs are ignored.

**S5. Android's network security config does not restrict the app's Dart HTTP traffic, so cleartext is possible to any host.** [X-1, corroborated by U-Missed-3] Verified from engine artifacts (Likely at runtime; not run on a device).
- **Evidence:**
  - Flutter's engine hook `_getHttpConnectionHookClosure` (`sky_engine/lib/ui/hooks.dart:547`) blocks non-loopback `http://` only when the engine is started with `--disallow-insecure-connections`.
  - The Android embedding for this engine (`flutter_embedding_release` 4d35714800, `FlutterLoader`) never passes that flag. It passes only `--domain-network-policy`, and only when `io.flutter.network-policy` meta-data is set, which this app doesn't do.
  - The app uses Dio's default `dart:io` adapter. Native sockets are not subject to Android's cleartext policy.
- **Consequences:**
  - The M5 fix protects only the WebView and Java networking.
  - TTS, STT, embedding and image-gen endpoints accept `http://` with no warning; only the LLM screen warns (`ai_config_screen.dart:546-607`).
  - Remote images, including the S21 background and image redirects, can load in cleartext.
  - R26's "LAN http is blocked" premise is probably false for API clients.
- **Fix:**
  - Enforce the policy in Dart: in `ExternalCallAuditInterceptor.onRequest`, reject `http://` unless the host is loopback or the emulator address, with an explicit per-host LAN opt-in if wanted.
  - Use a no-redirect, https-only `HttpClient` for image providers.
  - Use one shared endpoint validator for every settings screen.
  - Confirm on a device.
- **Status (2026-12-06):** **Fixed in Dart, device check pending.** `ExternalCallAuditInterceptor` rejects public `http://`; loopback and `10.0.2.2` are allowed; numeric private-LAN IPs need a per-host opt-in with a warning (`LanHttpAllowlistStore`, revocable in Security settings). Remote images use `SafeNetworkImageProvider` (https-only, no redirects, private-IP filter). Not yet confirmed on a device.

**S6. "Attested" proves genuine TDX hardware, not Venice's enclave code.** [T-2, T-3, E-4] Verified (QE-identity impact Likely).
- **Files:** `vault_gate_app.dart:283` (LLMService built with `VeniceAttestationPinPolicy.unpinned`; no settings path sets a pin); `venice_tee_service.dart:745-850, 1559-1569`.
- **Issue:**
  - No MRTD/RTMR pins, no TCB-info or CRL check.
  - The QE report's MRSIGNER and ISVPRODID are extracted but compared only under a pin policy, so the step Intel's verifier treats as mandatory is skipped.
  - The endpoint host is unrestricted (user-set only; backups can't change it).
- **Scenario:** anyone running modified workload code in a real non-debug TD (including the operator) produces a quote that passes as "TDX Attested". The UI says code is unpinned, but nothing enforces it.
- **Fix:**
  - Now: hard-code the Intel QE3 identity check (it is cheap).
  - Next: trust-on-first-use pinning of the measurement set with an alert on change, and a bundled TCB-info/CRL snapshot.
  - Later: real pins once Venice publishes reference values.
- **Status (2026-12-06):** **Partly fixed (accepted design).** Intel TD_QE identity (MRSIGNER, ISVPRODID 2, ISVSVN ≥ 1) is now enforced by default. Enclave measurements are pinned trust-on-first-use per `(apiUrl, model)` and persisted in the vault (`DatabaseVeniceTofuPinStore`); a change fails closed until the user accepts it. No TCB-info/CRL check and no vendor reference values yet. Not yet tested against a real Intel quote or live Venice.

**S7. Release builds write AI-generated content and summaries to logcat.** [N-1, N-Missed-1] Verified.
- **Content leaks:** `world_runtime.dart:377-386` (full moment post and comment bodies, with character names); `chat_providers.dart:1791, 2389, 2709` (first 100 characters of the chat summary).
- **Other leaks:** `chat_screen.dart:2840` (attachment names and paths), `google_drive_service.dart:158, 188` (Google account email), and unguarded `$e\n$stackTrace` dumps at `chat_providers.dart:617, 636, 1045, 1164`. `debugPrint` is not stripped in release builds.
- **Scenario:** `adb logcat` or a bug report exposes roleplay content regardless of the vault.
- **Fix:** guard with `kDebugMode` or log lengths only. Add a test or lint against unguarded content logging.
- **Status (2026-12-06):** **Fixed.** Content, summary, path, email and stack-trace logs are behind `kDebugMode` or log lengths only.

**S8. System speech-to-text sends microphone audio to Google with no consent.** [N-3] Verified.
- **Files:** `stt_service.dart:29, 339-380`. `speech_to_text` is used without `onDevice: true`, and `STTProvider.system.isRemote == false`, so the consent gate and the audit log are skipped.
- **Impact:** STT is opt-in, but `system` is the default provider once it is on. The transcript becomes an "E2EE" prompt after a plaintext detour through Google.
- **Fix:** request on-device recognition and fail if it is unavailable, or treat system STT as remote with consent and a disclosure.
- **Status (2026-12-06):** **Fixed (user decision).** System STT requires on-device recognition and refuses to listen otherwise. Remote STT providers stay available behind remote-AI consent.

**S9. Killing the app during vault migration leaves an "orphaned vault" with wipe as the only option.** [V-1, V-Missed-3] Verified.
- **Files:** `vault_service.dart:741, 770-794`; orphaned mode in `vault_gate_app.dart` and `vault_lock_screen.dart`.
- **Issue:** a partial `vault.sqlite` with no meta file is treated as an orphan. The screen offers only "Wipe & Reset" and tells the user to restore a backup. It never mentions that the plaintext `database.sqlite` is still intact.
- **Impact:** no data is lost until the user wipes, but the UI steers them toward wiping.
- **Fix:** export to `vault.sqlite.partial` and rename only after verification, or write a migration marker. Offer a retry in orphaned mode when the legacy DB exists.
- **Status (2026-12-06):** **Fixed in code, device check pending.** Migration writes `vault.sqlite.partial` and renames only after verification; orphaned mode offers a retry when the legacy DB exists. The real SQLCipher `ATTACH … KEY` / `sqlcipher_export` path and a mid-migration kill are untested on a device.

### Low-Medium

**S10. `createVault`'s catch block can delete the newly verified vault after the plaintext was already zeroed.** [V-Missed-1] Verified.
- **Files:** `vault_service.dart:799-815`. The plaintext delete and the prefs purge run inside the `try`. `zeroOverwriteFile` swallows its own errors (`:1415`), but `file.delete()` or `prefs.remove()` can still throw after the overwrite. The catch then deletes the vault and the pepper.
- **Impact:** the trigger is rare on Android, but the result is total data loss.
- **Fix:** commit first. Move post-commit cleanup out of the rollback scope and make it best-effort.
- **Status (2026-12-06):** **Fixed.** Post-commit cleanup is outside the rollback scope and best-effort.

**S11. Opt-in side features send chat-derived content in plaintext with no E2EE-aware warning.** [E-5, E-Missed-2] Verified.
- **Paths:**
  - image generation: `/imagine` and Moments auto-image (`moment_providers.dart:62-80`); the image dialog falls back to raw scene text (`image_generation_dialog.dart:368-390`)
  - embeddings: RAG (`vector_storage_providers.dart:374-440`), semantic memory (`memory_context_providers.dart:243`), data-bank rerank (`data_bank_context_service.dart:176-190`)
  - remote TTS and remote STT
- **Impact:** all are off by default. Consent is one generic "remote AI" switch.
- **Fix:** when the active LLM is Venice E2EE, show a per-feature disclosure ("this sends text outside the TEE") or block these features in Require mode.
- **Status (2026-12-06):** **Fixed.** Side features show a Venice egress warning banner when Venice is active; automatic background egress (Moments auto-image) is blocked unless the user explicitly allows it.

**S12. MCP traffic bypasses the consent gate, the external-call audit and redirect control.** [N-2] Partly verified.
- **Files:** `mcp_protocol_client.dart:91-102`. mcp_dart 2.4.0 builds its own HTTP client, and Streamable-HTTP follows redirects. Whether the bearer token is stripped on a cross-host redirect was not confirmed.
- **Fix:** route MCP through the consent check, record audit entries, and refuse redirects.
- **Status (2026-12-06):** **Fixed, statically verified.** MCP transports are built inside `http.runWithClient` with a no-redirect, endpoint-validated, consent-checked, audited client. Confirmed against mcp_dart 2.4.0: both transports create their `http.Client()` once in the constructor and mcp_dart has no other HTTP call sites. No live-server test.

**S13. Non-strict mode shows and saves unauthenticated response chunks and ignores signature failure.** [E-1, E-Missed-3, E-7, T-4] Verified.
- **Files:** `llm_service.dart:3832-3851, 3946-3967`.
- **Issue:**
  - Any party on the post-TLS path (for example Venice's gateway) can encrypt text to the client key, because that key is sent in a header.
  - A failed signature only updates the global badge. No per-message flag is stored.
  - Non-strict mode also accepts an unchained, unsigned quote.
  - Strict can be turned off with no warning, or silently via S1.
- **Fix:** buffer and verify in every E2EE mode, or at least mark or discard the message on failure. Confirm before Strict is turned off.
- **Status (2026-12-06):** **Closed by removal.** Non-strict mode no longer exists for Venice (user decision); responses are buffered and signature-verified before display.

### Low

| ID | Issue | Source | Evidence | Status (2026-12-06) |
|---|---|---|---|---|
| S14 | With Require off and a cold capability cache, an E2EE model whose id lacks "e2ee" is sent plaintext even with Strict on. Strict is checked only inside the E2EE function. | E-2, T-Missed-2 | `llm_service.dart:1018-1035, 3531` | Closed by removal: Require can no longer be turned off for Venice. |
| S15 | The attestation cache key omits the evaluation mode. A TEE-policy result can be reused for E2EE, and the send path never re-checks `keyBoundLocally`. Needs Require off plus a hostile endpoint. | T-1 | `llm_service.dart:646-652, 743-801, 3570-3622` | Fixed: cache key includes the evaluation mode; the send path re-checks `keyBoundLocally`. |
| S16 | The strict signature covers content only, not `reasoning_content`. Forged reasoning needs a post-TLS attacker position. | E-3 | `llm_service.dart:3797-3819` | Mitigated: messages whose reasoning is not covered by the signature are flagged `hasUnverifiedReasoning` and the inspector shows a warning. Venice's live signature format still needs a device check. |
| S17 | Vault robustness, part 1: the prefs purge runs before the lazy migration, so TTS, STT, image, translation and vector settings and keys, themes and presets are lost on upgrade (V-3). A failed post-unlock upgrade throws, locks out a correct passphrase and leaks the open DB (V-5). A retry after a post-create error deletes the migrated vault (V-12). | V-3, V-5, V-12 | `vault_service.dart:679-689, 797-805, 873-918, 723-741` | Fixed: prefs purge runs after a successful migration; upgrade failures no longer lock out a correct passphrase or leak the DB; retries keep the vault. |
| S18 | Vault robustness, part 2: a kill after the meta write leaves plaintext `database.sqlite`, which is never cleaned on later unlocks (V-2). Any `SqliteException` (corruption, disk full, a lock from the V-5 handle) is reported as a wrong passphrase and counted as a failed attempt (V-11). The backoff deadline is wall-clock based (V-Missed-2). | V-2, V-11, V-Missed-2 | `vault_service.dart:794-805, 1468-1477, 1542-1555` | Fixed: leftover plaintext DB is cleaned on unlock; only real passphrase failures count as attempts; backoff uses elapsed time. |
| S19 | Wipe misses the support dir (RPG draft), temp and cache dirs (exports, TTS/STT audio), MCP tokens in secure storage, and the `CachedNetworkImage` and WebView caches. The plaintext inventory omits `mcp/settings.json`, `backups/`, drafts and temp exports. | V-6, V-7, N-4, U-Missed-2 | `vault_service.dart:1120-1174`; `security_settings_screen.dart:692-706` | Fixed: wipe clears support, temp and cache dirs, MCP tokens and image/WebView caches; the plaintext inventory lists the extra locations. |
| S20 | Auto-lock fires only on resume (DB and key stay open while backgrounded). The elapsedRealtime baseline is captured asynchronously. | V-8 | `vault_gate_app.dart:78-212` | Fixed: the vault locks in the background once the timeout expires; the elapsedRealtime baseline is captured at unlock. |
| S21 | The chat background `Image.network(imageUrl)` ignores `blockRemoteImages` and the scheme; only the user or a restored backup sets it. Remote images follow redirects, and there is no private-IP filter on remote image fetches. | U-2, U-3, U-Missed-1 | `chat_background_widget.dart:175-196, 303-309`; `message_content_widget.dart:741` | Fixed: chat backgrounds and message images use `SafeNetworkImageProvider` and honour `blockRemoteImages`. |
| S22 | Editing an MCP server's endpoint keeps both the **bearer token** and the always-allow grants, so the old secret goes to the new host. The always-allow heuristic is a name/schema blocklist. The "Always allow" button is silently downgraded for risky tools. MCP results have no size or depth limit. | I-11, I-Missed-2, I-5, I-6, I-9 | `mcp_client_manager.dart:96-239, 311-333, 692-706`; `tool_calling.dart:559` | Fixed: an endpoint change clears the bearer token and grants; persistent always-allow only for read-only, non-destructive, closed-world tools without risky names or schemas (the UI says so); result size and depth are capped. |
| S23 | Prompt-injection chain: no-approval read tools (global variables, global lore) feed an always-allowed MCP tool. Needs tool calling on, a non-E2EE provider and a user grant. | I-4 | `built_in_tool_service.dart:707-987` | Fixed: global-variable and global-lore tools need one-time approval and are excluded in character-only scope. |
| S24 | Import memory DoS: every zip entry is held in RAM (Live2D up to 512 MiB); character, world-info, regex and preset JSON are read uncapped; PDFs have no size or page cap; the NovelAI zip is decoded unbounded; envelope size caps are checked after the whole file is read. | I-2, I-8, B-Missed-5 | `bounded_zip.dart:270`; `import_screen.dart:205`; `data_bank_ingestion_service.dart:390`; `image_generation_service.dart:1450` | Fixed: zip entries, JSON imports, PDFs and the NovelAI zip are read with byte caps before decoding. |
| S25 | URL import has no scheme, host or size check (redirects *are* blocked). Combined with S5, a pasted `http://192.168.x.x/...` gets a blind GET. | I-3 | `url_import_service.dart:148-709` | Fixed: URL import goes through the shared endpoint policy (https, host and size checks). |
| S26 | World-info JSON import honours `isGlobal` and merges into an existing lorebook with the same name. | I-10, I-Missed-1 | `world_info_screen.dart:276, 288` | Fixed: imported world info no longer honours `isGlobal` and never merges into an existing lorebook. |
| S27 | A fresh-device restore strips `apiUrl`, and `LLMConfig.fromJson` defaults it to `https://api.openai.com/v1` whatever the provider. A Venice key entered afterwards (including on the attestation request) goes to OpenAI. | B-Missed-2 | `llm_service.dart:523` | Fixed: `LLMConfig.fromJson` defaults `apiUrl` per provider (Venice never falls back to OpenAI). |
| S28 | Applying an AI preset switches the provider with no confirmation, and an unknown provider falls back to OpenAI. No key moves to a new host. | B-6 | `ai_preset_providers.dart:400-413` | Fixed: applying a preset that switches provider asks for confirmation; unknown providers are rejected. |
| S29 | Chat export is plaintext with no warning or encrypted option. World-info and prompt-preset exports are left in the cache dir. | B-7, R23, B-Missed-3 | `chat_export_service.dart:154-234` | Fixed: the export dialog shows a plaintext warning and offers an Encrypted (`.ntc.enc`, AES-256-GCM, passphrase) export; import accepts `.ntc.enc`; world-info and prompt-preset temp exports are deleted. |
| S30 | `ANDROID_DEBUG_SIGNING=true` signs the release APK with this machine's `~/.android/debug.keystore`. Anyone holding that file can sign an "update" that installs over the app and inherits its data directory. The build is not debuggable. | N-5 | `build_android.sh:70-96, 131-134` | Fixed: `ANDROID_DEBUG_SIGNING=true` now requires a dedicated `config/local-dev-keystore.jks` and applies `applicationIdSuffix = ".dev"`. |

### Info

- **T-5:** "pinned" could be reached by pinning only MRSEAM. Dormant.
- **T-6:** REPORTDATA bytes 20–32 are not checked to be zero, and the model name is not attested.
- **T-7:** one nonce per 5-minute cache window.
- **T-8:** tests never exercise the default Intel root.
- **T-9:** manual re-verify clears the "Unverified Response" badge.
- **U-1:** CSS string/newline differential in the sanitizer. Stopped by the CSP.
- **U-5:** `position:fixed` link overlays pass the sanitizer.
- **U-6:** the bare word `content:` is stripped from stylesheets (functional).
- **I-7:** tools enabled on a Venice E2EE model error out instead of being skipped.
- **V-10:** `SqliteException` text can include the `x'…'` key, but only for keys that are not live.
- **V-13:** 12-character passphrases with two character classes are accepted.
- **B-8:** Drive email is logged (folded into S7).
- **B-9:** no backup rollback detection.
- **N-6:** URL-import 30x redirects now fail (functional).
- **N-7:** cleartext-warning logic mismatches the NSC (fold into the S5 fix).
- **N-8:** opt-in remote image loads are not in the audit log.
- **E-6:** shared cancel token.
- **E-9:** decrypted text for 32 completions is kept on the heap.
- **B-Missed-4:** a dormant export path reads an unsanitised `avatarPath`.
- **Untracked artifact:** the leftover `CLAUDE-SECURITY-20261205-061448/` folder (an earlier unfinished scan, git-ignored) can be deleted.

---

## Part 3 — Claims checked and rejected or downgraded

- **`zeroOverwriteFile` appends instead of overwriting (V-4): rejected, for the second time.** Dart's POSIX `File::Open` (also used on Android) maps `FileMode.append` to `O_RDWR|O_CREAT` plus a single `lseek` to the end. It never sets `O_APPEND`, so `setPosition(0)` overwrites from the start. The sub-claim that the test passes only on Windows is also wrong. Overwriting flash storage is best-effort regardless.
- **A card's regex scripts can ReDoS-freeze the app (I-1): rejected.** `RegexService.getRegexedString` has no callers, and `combinedRegexScriptsProvider` is never consumed. Scripts are imported but inert, so this is Info, and a timeout is needed before they are ever wired up.
- **URL import follows redirects to LAN or metadata hosts (I-3): rejected.** `ExternalCallAuditInterceptor.onRequest` forces `followRedirects=false` over the per-call `true`. The missing scheme, host and size checks remain (S25).
- **Plain `http://` images or URL imports are refused by the NSC (in U-2 and I-3): rejected.** See S5.
- **A backup sends the LLM key to an attacker host (B-1 as High): downgraded to S1 (Medium).** The key stays bound to the local `apiUrl`. The harm is an E2EE downgrade.
- **Imported profiles set an arbitrary `apiUrl` (T-4): rejected.** Backup import strips it, and `allowEndpointImport` is never true.
- **Per-chunk UTF-8 decode can fail a whole response (E-8): rejected.** Each chunk is a complete JSON string delta.
- **Cards make their lorebook global (I-10 sub-claim): rejected.** Embedded lorebooks are created with `isGlobal: false`. Only a user-picked world-info file can set it.
- **`image_generation_service.dart:244` posts to chat/completions outside E2EE: rejected.** That line is a path-suffix list, not a request.
- **Severity reductions after verification:**
  - Medium to Low: T-1 (needs Require off plus a hostile endpoint), E-2 (old configs default to Require on), and I-2, I-4, I-5 (user-added servers or user-picked files).
  - Low to Info: T-9 and E-6.

---

## Part 4 — Tests

`flutter test` on the 21 security suites ran 222 tests: 222 passed, 0 failed. Re-checked across the reports: no test locks in insecure behaviour, and the tests behind H4, H5, R1, R3 (strict), R4, R11, R12, R13, R20, R24 and R27 assert the secure outcome. Gaps:
- **Vault:** tests use a fake cipher with in-memory Drift. The real `ATTACH … KEY`/`sqlcipher_export` migration, rekey in WAL mode, a mid-migration kill and the post-commit failure (S9, S10) are never exercised.
- **Attestation:** tests are synthetic only. No test uses `defaultTrustedIntelRootFingerprints`, a real Intel PCK chain or a recorded Venice quote. An ASN.1 mismatch would fail closed (an availability problem, not a safety one).
- **`/tee/signature`:** the signed-text format and reasoning coverage are tested only against mocks.
- **No tests for:**
  - S1–S4: that restore keeps the Venice flags, `blockRemoteImages`, the TTS region and sprite paths local
  - E-1 (forged chunk in non-strict mode), S14 (cold cache with Require off), S15 (cache-mode confusion)
  - S7: unguarded content logging
  - S5: cleartext behaviour of Dart clients
  - S22: an MCP endpoint edit clearing the token

## Part 5 — Not covered / needs a device

- Whether `http://` really connects from Dio and `Image.network` on a device (S5). The evidence points to yes.
- SQLCipher rekey in WAL mode, and migration on a large real DB.
- Venice's live `/tee/signature` format, and whether reasoning is signed. Real Intel quote parsing against a live Venice attestation.
- Android WebView behaviour for U-1, and `hasGesture` across Android versions.
- Native parsers (pdfrx/PDFium, Cubism, Spine), mcp_dart internals (whether the bearer token survives a redirect), and YAML alias expansion in RPG scenario import.

---

## Suggested fix order

1. **Backup restore hardening (S1, S2, S3, S4).** These share one root cause: restore copies fields instead of allowlisting them. Protect the Venice flags and `provider`, allowlist `app_settings` and prefs, honour the restore mode, validate the TTS region, and contain sprite deletes.
2. **Dart-level https enforcement (S5).** Add it in the audit interceptor and the image providers, plus one shared endpoint validator. Then decide the LAN policy (it replaces R26).
3. **Logcat (S7).** Quick.
4. **Vault creation robustness (S10, S9, S17).** Rollback only before commit, a partial-file migration, and a best-effort upgrade.
5. **STT on-device or consent (S8), and the E2EE-aware egress warning for side features (S11).**
6. **MCP (S12, S22).** Consent and audit, refuse redirects, and clear the token and grants when the endpoint changes.
7. **Attestation (S6, S15).** Default QE3 identity check, mode-aware cache, `keyBoundLocally` re-check, then TOFU measurement pinning.
8. **Non-strict and Require-off paths (S13, S14, S16).** Verify in every E2EE mode, make Strict imply Require for routing, and confirm before downgrading.
9. The remaining Low items.

## Decisions for the user

- **Non-strict and Require-off modes.** Should they exist at all for Venice? Removing them closes S13, S14 and S15 and most of S1's impact.
- **LAN `http://` endpoints.** They probably work today for API clients despite the NSC (S5). Block them, allow them per host, or allow them with a warning?
- **Measurement pinning.** Venice publishes no reference values. Is trust-on-first-use with change alerts acceptable?
- **System STT.** Require on-device recognition, or allow cloud recognition with explicit consent?
- **Signing.** For the personal fork, use a dedicated keystore (and ideally an applicationId suffix) instead of the machine's debug key (S30).
