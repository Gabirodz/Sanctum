# Sanctum

**Sanctum** is a private, SillyTavern-compatible AI chat and roleplay app for **Android** — a privacy-hardened fork of [NativeTavern](https://nativetavern.com/) with encrypted local storage, end-to-end encrypted AI providers, and deep chat customization.

Download signed Android APKs from [GitHub Releases](https://github.com/Gabirodz/Sanctum/releases).

<p align="center">
  <img src="assets/sanctum_asset1.png" alt="Sanctum AI Configuration and Enclave Security Inspector" width="800" />
</p>

---

## What Sanctum Does

- **Private by Default:** Everything stays on your device inside a passphrase-encrypted vault—chats, characters, lorebooks, media, and API keys—with no Sanctum accounts or cloud servers.
- **End-to-End Encrypted AI Providers:** Connect directly to hardware-attested confidential AI models with no silent fallback to plaintext:
  - **Venice AI (E2EE)** — `e2ee-*` confidential models
  - **Chutes AI (E2EE)** — `*-TEE` confidential models with post-quantum encryption
- **Greater Chat Customization:** Make every chat look and behave the way you want with custom themes, per-chat backgrounds, message layout & typography controls, Prompt Manager ordering, per-provider sampler toggles & AI presets, Quick Replies, regex scripts, Author's Note, assistant prefill, personas, and Live2D / character sprites.
- **SillyTavern-Compatible & Multi-Provider:** Import/export Character Cards (PNG V2/V3, CharX V3, JSON), World Info / Lorebooks, and presets. Also supports Claude, OpenAI-compatible APIs, OpenRouter, Gemini, DeepSeek, Qwen, SiliconFlow, Moonshot (Kimi), Z.AI (GLM), MiniMax, and self-hosted Ollama / KoboldCpp servers.
- **Rich Roleplay Tools:** Streaming replies, chain-of-thought / reasoning blocks, swipes, bookmarks, group chats, memory records, and encrypted backups (`.ntb.enc`).

---

## Security & Building

For full details on the encrypted vault, Intel TDX attestation, E2EE encryption protocols, security caveats/disclaimers, and building or testing from source, see **[SECURITY.md](SECURITY.md)** and the internal audit report in [docs/security/security-audit-final-2026-12-06.md](docs/security/security-audit-final-2026-12-06.md).

---

## Attribution & License

Sanctum is an independent, privacy-hardened fork of **[NativeTavern](https://nativetavern.com/)**, inspired by [SillyTavern](https://github.com/SillyTavern/SillyTavern).

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE).
