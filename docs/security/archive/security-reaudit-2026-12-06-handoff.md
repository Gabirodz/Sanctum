# Handoff: finishing the 2026-12-06 security re-audit implementation

Written 2026-12-06 12:33 (local). Nothing here has been committed. All work is in the uncommitted working tree on `main` (branch is ahead 1 / behind 1 of `origin/main`).

Read first: [security-reaudit-2026-12-06.md](security-reaudit-2026-12-06.md) (findings S1–S30). Repo rules are in `AGENTS.md`. They matter only for release work, so do not package, upload or tag anything for this task.

Shell is Windows PowerShell 5.1. Use `;` not `&&`.

## 1. Decisions the user made after the re-audit (already applied unless noted)

| Decision | Status |
|---|---|
| Remove non-strict mode and "Require E2EE off" for Venice | Done earlier. Venice flags are fixed `true` getters in `LLMConfig` (`llm_service.dart` ~L356). |
| Venice code fingerprints: trust-on-first-use (remember first, alert on change) | Implemented this session (S6). Not yet persisted across restarts, see task A. |
| Speech-to-text on-device only | Done earlier for System STT (`stt_service.dart`, `MainActivity.kt` template in `build_android.sh`). Remote STT providers (ElevenLabs, OpenAI-compatible, self-hosted) are still selectable behind remote-AI consent. The user was told this and has not asked to remove them. |

LAN `http://` policy was not decided by the user. The implemented default is: block public `http://`, allow loopback and `10.0.2.2`, allow numeric private-LAN IPs only after a per-host opt-in. The opt-in is stored in `LanHttpAllowlistStore` and can be revoked in Security settings. Confirm this with the user.

## 2. What is already implemented (do not redo)

Five subagents worked in parallel on disjoint files. Each ran its own test files and reported them passing. No full-suite run has happened.

1. **Shared policy**: [endpoint_security_policy.dart](../../../lib/core/security/endpoint_security_policy.dart) has `EndpointSecurityPolicy`, `LanHttpAllowlistStore`, `CleartextHttpBlockedException`, `UnsafeRemoteUrlException` and `fetchPublicHttpsBytes`. Written by the coordinator.
2. **Backup / restore** (S1, S2, S3, S4, S28, S29): `database_backup_service.dart`, `cloud_backup_service.dart`, `sprite_service.dart`, `tts_service.dart`, `ai_preset_providers.dart`, `ai_presets_screen.dart`, `settings_providers.dart`, `chat_export_service.dart`, `prompt_manager_screen.dart` and the three backup UI files. New test: `test/backup_restore_security_test.dart`.
3. **Venice attestation** (S6, S15, S16, S27, T-6): `venice_e2ee.dart`, new `venice_tofu_pin_store.dart`, `venice_tee_service.dart`, `llm_service.dart`, `venice_security_providers.dart`, `venice_security_inspector_sheet.dart`. New test: `test/venice_tofu_and_qe_identity_test.dart`.
   - Intel TD_QE identity was fetched from Intel PCS on 2026-12-06: mrsigner `dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5`, isvprodid 2, minimum isvsvn enforced = 1 (latest published is 4).
   - It is applied automatically only when `trustedRootFingerprints == null` (production default).
   - A changed enclave fingerprint fails closed and the user can explicitly accept the new one.
4. **Network / logging / egress** (S5, S7, S11, S21, plus the S1 profile-switch confirmation): `external_call_audit_service.dart`, new `safe_network_image_provider.dart`, new `venice_egress_guard.dart`, `chat_background_widget.dart`, `message_content_widget.dart`, `world_runtime.dart`, `chat_providers.dart`, `chat_screen.dart` (logging only), `google_drive_service.dart`, `image_generation_dialog.dart`, `moment_providers.dart`, `ai_config_screen.dart` and four settings screens. New test: `test/network_image_logging_egress_security_test.dart`.
5. **Vault** (S9, S10, S17, S18, S19, S20): `vault_service.dart`, `vault_gate_app.dart`, `vault_lock_screen.dart`, `security_settings_screen.dart`. New test: `test/vault_robustness_and_wipe_test.dart`. `vault_gate_app.dart` already hydrates and clears `LanHttpAllowlistStore`.
6. **MCP / imports / build** (S12, S22, S23, S24, S25, S26, S29 world-info part, S30): `mcp_protocol_client.dart`, `mcp_client_manager.dart`, `mcp_providers.dart`, `tool_calling.dart`, `tool_activity_panel.dart`, `built_in_tool_service.dart`, `bounded_zip.dart`, `import_service.dart`, `import_screen.dart`, `data_bank_ingestion_service.dart`, `image_generation_service.dart`, `encrypted_backup_crypto.dart`, `backup_service.dart`, `url_import_service.dart`, `world_info_screen.dart`, `build_android.sh`. New test: `test/mcp_imports_and_url_security_test.dart`.
   - `build_android.sh` with `ANDROID_DEBUG_SIGNING=true` now requires `config/local-dev-keystore.jks` and `config/local-dev-key.properties`, and applies `applicationIdSuffix = ".dev"`. The AGENTS.md rule says release packages must come from the repo scripts, so any build check should use `build_android.sh`, not direct Gradle.

## 3. What is missing, in priority order

### A. Wire the TOFU pin store (small, required)
`lib/presentation/screens/security/vault_gate_app.dart` ~L490 builds `LLMService(auditRepository: ..., consentRepository: ...)` with no pin store. It falls back to `MemoryVeniceTofuPinStore`, so the remembered Venice fingerprint is lost at every restart. Pass `veniceTofuPinStore: DatabaseVeniceTofuPinStore(database)`. Check that `llmServiceProvider` and any other place that constructs `LLMService` get the same store. Search for `LLMService(`. Add or extend a test showing a pin survives constructing a new `LLMService` over the same database. The store is already unit-tested against an in-memory Drift DB.

### B. Fix two stale tests (will fail today)
- `test/html_sanitizer_and_webview_security_test.dart`: 7 references to `CachedNetworkImage` (~L618, 628, 648, 690, 701, 721). `MessageContentWidget` now renders remote images as `Image(key: Key('safe-remote-network-image'), image: SafeNetworkImageProvider(...))`. Update the finders. The "blocked" assertions should check the key is absent.
- `test/mcp_client_manager_test.dart` ~L392–401: the `_tool` fixture is `externalSideEffect`, destructive and open-world, and the tests at ~L281 and ~L337 expect `alwaysAllow` to stick. The new rule only allows persistent always-allow for `ToolAccessLevel.readOnly`, non-destructive, non-open-world tools without risky names or schemas. Split the fixture into a safe read-only tool and an unsafe one, and assert that always-allow is refused for the unsafe tool.

### C. Connect the chat-export UI (S29 is only half done)
`ChatExportService` now has `plaintextExportWarning`, `plaintextExportWarningFor`, `exportToEncryptedJson`, `exportEncryptedToFile`, `exportAndShareEncrypted` and `importFromEncryptedString`. `lib/presentation/screens/chat/chat_screen.dart` (export dialog ~L3022–3066, `_exportChat` ~L3068, import ~L3142) calls none of them. The subagent that owned the service was not allowed to edit `chat_screen.dart`. To do: show the plaintext warning in the export dialog, add an "Encrypted export" action that asks for a passphrase, and have the import path accept `.ntc.enc`. Add l10n strings if the file uses them (`lib/l10n/app_en.arb`, then regenerate). Add a widget test.

### D. Run everything and fix the fallout
1. `flutter test` (the whole suite). The agents never ran it. Likely trouble spots are tests the agents did not own, because of changed behavior:
   - Venice flags are fixed.
   - The audit interceptor now rejects public `http://`.
   - Several providers now use `kDebugMode` guards.
   - `restoreTextState` now takes a mode and is no longer called at download time.
   - Vault creation now goes through `vault.sqlite.partial`.
2. `dart analyze lib test` currently reports 0 errors, 804 warnings and 445 infos. Most of that is project-wide lint noise that existed before. Split new from old by running the same command against `git stash` or the starting commit `5140a77`. At minimum fix the one warning known to be new: `lib/core/security/endpoint_security_policy.dart:539` imports `BytesBuilder` indirectly. Import `dart:typed_data` directly.
3. Confirm the localization files regenerate cleanly if any `.arb` changed.

### E. Update the docs
- Add a status line to each of S1–S30 in `docs/security-reaudit-2026-12-06.md` (fixed, partial, or accepted risk).
- `docs/security-fixes-2026-12-04.md` is still the previous round's summary. Add a 2026-12-06 section or a new file. State what the TOFU model actually proves. It pins the enclave measurements seen first. It does not prove they match what Venice runs, and it needs an explicit "Accept" after a legitimate update.

### F. Review gaps worth checking before calling it done
- **MCP redirects (S12):** the new client wraps `mcp_dart` with `http.runWithClient` and blocks 3xx. It was never confirmed that the transports actually pick up that client in the shipped `mcp_dart` version. The agent reports both constructors build `http.Client()`, so there is a unit test, but it has no live test. Re-verify against `mcp_dart` 2.4.0 in the pub cache.
- **Backup restore (S1):** the agent said a fresh-device restore keeps `provider: venice` with the official Venice URL. Review `_sanitizeLlmConfigMap` and `_importLlmConfigs` in `database_backup_service.dart` once more for an existing-config restore. Confirm both that the provider cannot flip away from Venice and that the key and URL are preserved. Also confirm the existing M9 test still asserts that a backup cannot inject `apiUrl`.
- **Vault migration (S9):** tests use a fake cipher or an in-memory DB. The real `ATTACH ... KEY` / `sqlcipher_export` path, rekey in WAL mode and a mid-migration kill are still untested. This needs a device or a real SQLCipher test.
- **S5 on device:** the evidence that Dart `dart:io` sockets ignore Android's network security config is from engine artifacts, not a device run. Test that `http://` really connects (or is now refused) on a real device.
- **TOFU UI:** badge states are green `E2EE Verified` (vendor allowlist pins only), cyan `TDX Attested (TOFU)`, and red `Code Changed`. The R2 test invariant (green only with pinned measurements) was kept. Check the copy still reads honestly.
- **Remote STT providers** and the LAN `http://` default are product decisions to confirm with the user.
- **Real Intel quote:** no test has used a real Intel PCK chain or a recorded Venice quote. If an ASN.1 detail differs, attestation fails closed, which blocks use rather than weakens security. A device smoke test against live Venice is the only way to know the new TD_QE check passes for real quotes. Verify before shipping, since this check now runs on every production attestation.

## 4. Suggested order
A → B → C → D (full test run, fix failures) → F review items → E docs. After that, tell the user what remains device-only.

## 5. Useful commands

```powershell
flutter test test/venice_tofu_and_qe_identity_test.dart test/backup_restore_security_test.dart test/network_image_logging_egress_security_test.dart test/vault_robustness_and_wipe_test.dart test/mcp_imports_and_url_security_test.dart
flutter test
dart analyze lib test > analyze.txt 2>&1
git status --short
```
