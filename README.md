# Sanctum

**Sanctum** is a privacy-hardened, SillyTavern-compatible native mobile chat & roleplay client (currently **Android-focused**) built with Flutter — **a fork of [NativeTavern](https://nativetavern.com/)**.

Sanctum stores all of your data locally inside an encrypted vault on your device with no Sanctum cloud servers, while offering **greater chat customization** than standard mobile clients. It does not bundle an on-device LLM engine; instead, you connect directly to **End-to-End Encrypted TEE providers (Venice AI and Chutes AI)**, other remote LLM providers you configure, or self-hosted servers on `localhost` / your local network (such as Ollama or KoboldCpp).

> **Project Scope & Security Disclaimer:** Sanctum is an **individual-scale, independent project** maintained for Android (iOS and macOS are not actively tested in this fork). Although the codebase has undergone multiple internal security review rounds and on-device Android 15 verification (see [docs/security/security-audit-final-2026-12-06.md](docs/security/security-audit-final-2026-12-06.md)), it has **not** undergone an independent third-party security or cryptographic audit. If you plan to use Sanctum for high-stakes or sensitive use cases, an independent review of the source code and threat model is strongly recommended.

Download signed Android APKs from [GitHub Releases](https://github.com/Gabirodz/Sanctum/releases).

---

## Security & Privacy Highlights

### 1. Local Encrypted Vault (Zero-Recovery)
- **SQLCipher 4.10.0 (`vault.sqlite`):** Encrypts chats, messages, reasoning, character cards, personas, world info / lorebooks, memory records, AI & Prompt Manager presets, global variables, quick replies, regex scripts, per-chat stats, custom themes/backgrounds, TOFU pins, cached Intel CRLs, and **all API keys** (LLM, TTS, STT, image generation, translation, embeddings). Passphrases are never stored on disk; on Android, key derivation is additionally bound to a non-extractable hardware Keystore pepper.
- **Vault-Wrapped Media & Audit Encryption (`AES-256-GCM`):** Saved media and files (`avatars/`, `chat_images/`, all `attachments/`, `backgrounds/`, `sprites/`, `moments/`, `worlds/`, Data Bank sources, `vector_collections.json`, `world_runtime.json`) and rotated audit logs (`audit/external_calls.jsonl`, `audit/tool_executions.jsonl`, `audit/mcp_activity.jsonl`) are encrypted at rest with a 32-byte key stored inside SQLCipher and zero-filled in memory on lock.
- **Auto-Lock & Screen Protection:** Background auto-lock tracks Android's monotonic `SystemClock.elapsedRealtime()` across Doze deep sleep. `FLAG_SECURE` blocks screenshots and app-switcher previews from the first frame.
- **Protected Vault Wipe:** Wiping the vault requires countdown + `DELETE` confirmation plus Android device-credential authentication (`BiometricPrompt` / `KeyguardManager`) when a screen lock is set.
- **Encrypted Backups & Exports (`.ntb.enc`, `.ntm.enc`, `.ntc.enc`):** Authenticated `AES-256-GCM` with passphrase reuse warnings, SHA-256 media sidecar binding, rollback sequence warnings, and strict refusal of plaintext cloud backup restores.
- **Disclosed Unencrypted Sandbox Files:** Live2D model assets (required on disk by the native renderer), `mcp/settings.json` server addresses (bearer tokens stay in secure storage), non-secret UI preferences, drafts, and transient temp files stay unencrypted inside the app's private sandbox (`allowBackup="false"`, `dataExtractionRules` excluding all cloud/device transfers).

### 2. End-to-End Encrypted Providers & Intel TDX Attestation
Sanctum supports multiple confidential-compute E2EE providers with strict fail-closed verification and no silent fallback to plaintext:

#### Supported E2EE Providers
- **Venice AI (E2EE — `e2ee-*` models):**
  - **Wire Encryption (ECIES):** Encrypts system prompts, folded conversation history, and user messages with `secp256k1` ECDH + HKDF-SHA256 + `AES-256-GCM` to the TDX-attested enclave key, and decrypts streaming responses (`content` and `reasoning_content`) using a fresh per-request ephemeral keypair zeroed after each stream.
  - **Measurement Pinning & Receipts:** Pins `MRTD` and `RTMR0..3` per model (TOFU) and verifies `/tee/signature` EIP-191 ECDSA signatures against the attested `signing_address`, `requested_request_id`, `model`, and `upstream_model` / `receipt.event_log`, with a replay guard.
- **Chutes AI (E2EE — confidential `*-TEE` models):**
  - **Post-Quantum Wire Encryption:** Encrypts requests and streaming/non-streaming responses end-to-end using **ML-KEM-768** key encapsulation + HKDF-SHA256 + **ChaCha20-Poly1305** (over gzip-compressed payloads) with single-use per-invocation nonces and strict SSE frame authentication.
  - **Measurement Pinning & Instance Binding:** Verifies `REPORTDATA` binds both the fresh client challenge nonce and the instance's ML-KEM-768 public key, and pins workload measurements (`MRTD` + `RTMR1`) per model (TOFU).

#### Shared Attestation & Privacy Controls
- **Local Intel TDX Quote & Live CRL Verification:** Generates a fresh 32-byte client nonce, parses Intel TDX Quote v4/v5 locally, verifies the ECDSA P-256 quote signature, QE report binding & signature, Intel `TD_QE` identity (`MRSIGNER`, `ISVPRODID`, `ISVSVN`, non-debug), and the X.509 PCK certificate chain to the pinned official Intel SGX Root CA. Fetches, verifies, and SQLCipher-caches live Intel PCS PCK CRL and Root CA CRL revocation lists (with rollback guards), and rejects TDX debug mode.
- **Trust-on-First-Use (TOFU) Change Alerts:** Persists enclave measurement pins in SQLCipher and blocks sending if measurements change until you explicitly review and accept the new fingerprint in the Enclave Security inspector.
- **Automatic Plaintext Egress Guard:** When an E2EE provider (Venice AI or Chutes AI) is active, automatic background calls to third-party plaintext services and MCP tools are blocked; manual actions require explicit confirmation.
- **Honest Scope Disclosures & Caveats:** Sanctum explicitly discloses in the Enclave Security inspector and Security settings that:
  - Local TDX + CRL + TOFU proves genuine, unrevoked Intel TDX hardware and detects enclave image changes, not reproducible open-source code identity (until vendor reference pins are published).
  - Online Intel **TCB-info** collateral is not yet fetched (PCK CRL & Root CA CRL revocation checks are active).
  - On **Venice AI**, because Venice's API proxy rewrites the outer JSON/SSE envelope, `/tee/signature` request/response hashes are provider-reported rather than locally recomputed (including for `reasoning_content`); replies show an amber **Signed (Unbound)** indicator.
  - Optional NVIDIA GPU NRAS attestation is available in the security inspector for inspection and is not a substitute for CPU TDX verification.
  - Routing metadata (API key, IP, model ID, timing, token counts, ciphertext sizes) remains visible to the selected provider.
  - Opt-in third-party features (Image Generation, remote TTS/STT, remote RAG embeddings) send data in plaintext to those providers when explicitly invoked.
  - Non-E2EE LLM providers (OpenAI-compatible, Anthropic, Gemini, etc.) carry no E2EE or attestation guarantees.
  - There is **no vault recovery key by design**: forgetting your passphrase or losing the device Keystore without an `.ntb.enc` backup makes local data unrecoverable.

### 3. Network & Content Hardening
- **Strict HTTPS & Per-Host LAN Opt-In:** Public `http://` endpoints are refused; RFC1918 LAN `http://` hosts require explicit per-host user confirmation with a warning.
- **No Silent Redirects:** LLM, TEE (Venice & Chutes), URL import, and MCP HTTP clients refuse HTTP redirects (`302`, etc.) to prevent credential or SSRF hijacking.
- **HTML/WebView & Archive Safety:** Strict HTML/CSS sanitization, CSP enforcement, external-link confirmation, and bounded ZIP/CharX/PNG/EPUB extraction with path-traversal confinement.
- **On-Device System STT:** Refuses cloud fallback for system speech recognition; remote STT providers stay behind the explicit remote-AI consent toggle.

See [docs/security/security-audit-final-2026-12-06.md](docs/security/security-audit-final-2026-12-06.md) for the full security audit report, recorded design decisions, and device/live verification results.

---

## Core Features

- **SillyTavern Compatibility:** Import/export Character Cards (PNG V2/V3, CharX V3, JSON), SillyTavern AI Presets, Prompt Manager ordering, and World Info / Lorebooks.
- **Multi-Provider LLM Support:**
  - **E2EE Providers:** Venice AI (E2EE), Chutes AI (E2EE)
  - **Standard & Self-Hosted Providers:** Anthropic Claude, OpenAI-compatible endpoints, OpenRouter, Google Gemini, DeepSeek, Qwen, SiliconFlow, Moonshot (Kimi), Z.AI (GLM), MiniMax, plus self-hosted Ollama and KoboldCpp servers.
- **Greater Chat Customization:** Tailor both look-and-feel and prompt behavior with custom themes, per-chat backgrounds, message layout and typography controls, Prompt Manager section ordering, per-provider sampler toggles & AI presets, Quick Replies, regex post-processing scripts, per-chat Author's Note, assistant prefill ("Start Reply With"), personas, and Live2D / character expression sprites.
- **Rich Chat & Roleplay:** Streaming responses, chain-of-thought / reasoning blocks (`reasoning_content`, `<think>` tags), swipes, bookmarks, group chats, memory records, and MCP tool servers (automatically disabled when an E2EE provider is active).

---

## Building & Testing

### Prerequisites
- Flutter SDK (matching `pubspec.lock`)
- JDK 17+ / 21 and Android SDK (for Android builds)
- Xcode & CocoaPods (for iOS builds)

### Android Local Dev Build (Isolated `.dev` Package)
Android builds **must** be produced through `./build_android.sh` (which generates the Android host, enforces `network_security_config.xml`, `data_extraction_rules.xml`, `FLAG_SECURE`, and `BiometricPrompt`, and strips dev-only plugins).

1. Generate a gitignored local dev keystore under `config/`:
   ```bash
   keytool -genkeypair -v -keystore config/local-dev-keystore.jks \
     -storetype PKCS12 -keyalg RSA -keysize 2048 -validity 3650 -alias localdev
   ```
2. Create `config/local-dev-key.properties`:
   ```properties
   storePassword=<your-store-password>
   keyPassword=<your-key-password>
   keyAlias=localdev
   storeFile=local-dev-keystore.jks
   ```
3. Build the isolated `.dev` release APK (`com.gabirodz.sanctum.dev`):
   ```bash
   ANDROID_DEBUG_SIGNING=true ./build_android.sh
   ```

For signed release APKs (`com.gabirodz.sanctum`), place your release keystore at `config/upload-keystore.jks` and `config/key.properties` (both gitignored) and run `SKIP_AAB=true ./build_android.sh` (or `./build_android.sh` for both APK and AAB). See [docs/release-runbook.md](docs/release-runbook.md) for details.

### Running Tests
```bash
dart analyze lib test
flutter test
```

To run the optional live TEE + E2EE verification suites (skipped automatically when no key is set):
```bash
# Venice AI (E2EE)
VENICE_LIVE_API_KEY=<your-venice-api-key> flutter test -r expanded test/venice_live_attestation_and_e2ee_test.dart

# Chutes AI (E2EE)
CHUTES_E2EE_LIVE=1 CHUTES_API_KEY=<your-chutes-api-key> flutter test -r expanded test/chutes_e2ee_test.dart
```

---

## Attribution & License

Sanctum is a privacy-hardened fork of **[NativeTavern](https://nativetavern.com/)**, inspired by [SillyTavern](https://github.com/SillyTavern/SillyTavern).

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE) for full terms. Third-party open-source license notices are also available in-app under **Settings → About → Licenses**.
