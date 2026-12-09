# ChutesAI E2EE Support — Architecture & Interface Specification

### Locked-In Design Decisions

| Decision | Selected Approach |
| :--- | :--- |
| **1. ML-KEM-768 & AEAD Dependencies** | **Pure Dart ML-KEM-768** (verified against NIST FIPS 203 KATs) + **`cryptography`** package (for RFC 8439 ChaCha20-Poly1305) — keeps iOS/Android/macOS build scripts unchanged. |
| **2. Multimodal & Tool Calling** | **Text-only first, matching Venice** — reject non-standard roles (e.g., `tool`) and multimodal/non-string content fail-closed before attestation/encryption; keep `tool_generation_loop.dart` disabled for `LLMProvider.chutes` in v1. |
| **3. Code Organization** | **Extract a shared TEE core** (`lib/domain/services/tee/`) + **unified E2EE UI & egress guard** (`e2ee_egress_guard.dart`, `E2eeSecurityBadge`, `E2eeSecurityInspectorSheet`) serving both Venice and Chutes. |
| **4. NVIDIA GPU (NRAS) Strictness** | **On-demand in Security Inspector, matching Venice** — Intel TDX + PCK chain + Intel CRL + `REPORTDATA` binding + TOFU pinning fail-closed automatically on every session; NVIDIA NRAS v3 GPU check is 1-tap on-demand in the inspector. |

---

## 1. Executive Summary

NativeTavern verifies an Intel TDX quote and the instance encryption-key binding before sending an encrypted Chutes prompt. Chutes uses ML-KEM-768 and ChaCha20-Poly1305 with binary request envelopes and per-instance routing. The [security audit](security/security-audit-final-2026-12-06.md#9-remaining-venice-and-chutes-e2ee-issues) tracks the remaining limits on attestation, reply integrity, and live verification.

### Architectural Strategy: Extract Shared TEE Core + Add Chutes E2EE Adapter

Roughly **70% of the local hardware attestation engine** already exists in NativeTavern under `lib/domain/services/venice/`:
- Intel TDX Quote v4/v5 binary parser & local ECDSA P-256 signature verification
- QE Report binding, QE Report signature, non-debug checks, and `TD_QE` identity pinning (`MRSIGNER`, `ISVPRODID`, `ISVSVN`)
- X.509 PCK certificate chain verification to the pinned Intel SGX Root CA
- Online Intel PCS PCK CRL & Root CA CRL revocation checking (SQLCipher-cached, fail-closed)
- Trust-On-First-Use (TOFU) measurement pinning (SQLCipher-backed)
- NVIDIA NRAS v3 JWKS-verified GPU attestation
- Plaintext Egress Guard (suppressing/warning on TTS, STT, RAG, Moments, and Image Gen plaintext leaks)

Rather than duplicating ~4,000 lines of TDX/X.509/CRL/NRAS verification code, this design extracts a **provider-agnostic TEE Attestation Core** (`lib/domain/services/tee/`) and builds a focused **Chutes E2EE Transport & Crypto layer** (`lib/domain/services/chutes/`) on top of it.

---

## 2. Venice AI E2EE vs. Chutes AI E2EE Comparison

| Dimension | Venice AI E2EE (Existing) | Chutes AI E2EE (Target) |
| :--- | :--- | :--- |
| **Provider Enum** | `LLMProvider.venice` | `LLMProvider.chutes` |
| **Default Base URL(s)** | `https://api.venice.ai/api/v1` | Catalog: `https://llm.chutes.ai/v1`<br>Control/E2E: `https://api.chutes.ai` |
| **Auth Header** | `Authorization: Bearer <key>` | `Authorization: Bearer cpk_<key>` |
| **Model Discovery** | `GET /models` -> `model_spec.capabilities.supportsE2EE == true` | `GET https://llm.chutes.ai/v1/models` -> `confidential_compute == true` + `chute_id` |
| **Instance Routing** | Single logical model endpoint | **Multi-instance**: `GET /e2e/instances/{chute_id}` returns `instance_id`, `e2e_pubkey`, and single-use `nonces` |
| **Attestation Endpoint** | `GET /tee/attestation?model=<id>&nonce=<64-hex>` | Single-instance: `GET /instances/{instance_id}/evidence?nonce=<64-hex>`<br>All-instances: `GET /chutes/{chute_id}/evidence?nonce=<64-hex>` |
| **Hardware TEE** | Intel TDX + NVIDIA Confidential Compute (H100/H200) | Intel TDX (`sek8s` confidential VM) + NVIDIA Confidential Compute (H100/H200/Blackwell, Protected PCIe) |
| **TDX `REPORTDATA` Binding** | `[eth_addr(20) \|\| zeros(12) \|\| nonce(32)]` | `SHA-256(utf8(nonce_hex + e2e_pubkey_base64))` in `REPORTDATA[0..32]` (first 64 hex chars); GPU NRAS nonce uses the same 64-hex digest |
| **Key Exchange** | Classical `secp256k1` ECDH (per-message ephemeral keypair) | **Post-Quantum ML-KEM-768** (FIPS 203) |
| **KDF** | `HKDF-SHA256(ikm=ecdh_x, salt=null, info="ecdsa_encryption")` | `HKDF-SHA256(ikm=mlkem_ss, salt=ct[0..16], info=...)`<br>• Request: `"e2e-req-v1"`<br>• Non-stream response: `"e2e-resp-v1"`<br>• Stream response: `"e2e-stream-v1"` |
| **Symmetric Cipher** | AES-256-GCM (12-byte nonce, 16-byte tag) | **ChaCha20-Poly1305** (12-byte nonce, 16-byte tag) + **gzip** compression |
| **What Is Encrypted** | Per-message `content` string fields (hex-encoded) inside standard JSON `/chat/completions` | **Entire JSON request body** compressed & encrypted into an `application/octet-stream` binary blob posted to `POST /e2e/invoke` |
| **Response Key Delivery** | `X-Venice-Client-Pubkey` HTTP header | `e2e_response_pk` (base64 ephemeral ML-KEM-768 public key) injected **inside** the encrypted request JSON |
| **Streaming Format** | Standard SSE `data: {...}` with hex-encrypted `delta.content` chunks | Standard SSE `data: <json>` lines: `{"e2e_init": "<b64-ct>"}` -> `{"e2e": "<b64-(nonce\|\|ct\|\|tag)>"}` (decrypts to a full SSE `data: {...}` line), plus plaintext `{"usage": ...}`, `{"e2e_error": ...}`, and `data: [DONE]` |
| **Reply Integrity** | Separate `GET /tee/signature` (EIP-191 secp256k1 signature). **Signed (Unbound)** means the signature does not authenticate the displayed reply. | AEAD authenticates each encrypted response frame. Stream order and completeness lack a cryptographic commitment. |
| **Replay Protection** | Client-generated attestation nonce | Client attestation nonce **plus** server-issued single-use `X-E2E-Nonce` (atomically consumed via Redis/Lua) |

---

## 3. Chutes AI E2EE & Attestation Protocol Specification

### 3.1 End-to-End Request Lifecycle

```mermaid
sequenceDiagram
    participant App as NativeTavern Client
    participant LLM as llm.chutes.ai
    participant API as api.chutes.ai
    participant PCS as Intel PCS / NVIDIA NRAS

    App->>LLM: GET /v1/models
    LLM-->>App: models[] (id, chute_id, confidential_compute: true)

    App->>API: GET /e2e/instances/{chute_id}
    API-->>App: instances[{instance_id, e2e_pubkey, nonces[]}], nonce_expires_at

    Note over App: Pick instance + generate 32-byte random attestation nonce
    App->>API: GET /instances/{instance_id}/evidence?nonce=<64-hex>
    API-->>App: {tee_type, quote, gpu_evidence[], certificate, signature, attested_body}

    Note over App: Local Fail-Closed Verification:<br/>1. Parse TDX Quote v4/v5 (non-debug)<br/>2. Verify ECDSA P-256 + QE Report + Intel SGX Root CA<br/>3. Verify Intel PCS PCK & Root CA CRLs<br/>4. Verify REPORTDATA[0..32] == SHA256(utf8(nonce + e2e_pubkey))<br/>5. Verify TOFU (MRTD, RTMR1) Pin
    App->>PCS: (Cached) Fetch Intel CRLs / On-demand NVIDIA NRAS v3
    PCS-->>App: Signed DER CRLs / Signed NRAS EAT JWT

    Note over App: Generate ephemeral ML-KEM-768 keypair (e2e_response_pk, sk)<br/>Inject e2e_response_pk into flat JSON -> gzip -> ML-KEM-768 Encap(e2e_pubkey)<br/>HKDF-SHA256("e2e-req-v1") -> ChaCha20-Poly1305
    App->>API: POST /e2e/invoke (application/octet-stream)<br/>Headers: X-Chute-Id, X-Instance-Id, X-E2E-Nonce, X-E2E-Stream, X-E2E-Path
    API-->>App: data: {"e2e_init": "<base64 ML-KEM-768 ct>"}
    Note over App: ML-KEM-768 Decap(sk, ct) -> HKDF-SHA256("e2e-stream-v1") -> stream_key
    loop Token Stream
        API-->>App: data: {"e2e": "<base64(nonce || ChaCha20-Poly1305 ct+tag)>"}
        Note over App: Decrypt chunk -> standard OpenAI SSE line ("data: {...}")
    end
    Note over App: Zero-fill ephemeral sk, shared secrets, and stream_key
```

### 3.2 Endpoints & Payloads

#### 1. Model Catalog Discovery
- **Request:** `GET https://llm.chutes.ai/v1/models`
- **Response:**
```json
{
  "object": "list",
  "data": [
    {
      "id": "google/gemma-4-26B-A4B-it-TEE",
      "object": "model",
      "created": 1796799153,
      "owned_by": "sglang",
      "chute_id": "b7b1b4f3-284f-52f6-99c1-65097fab1ad5",
      "context_length": 262144,
      "confidential_compute": true
    }
  ]
}
```
- **Fail-Closed Rule:** Only models with `confidential_compute == true` and a non-empty `chute_id` are eligible. If a selected model does not advertise `confidential_compute: true` (or lacks `chute_id`), refuse to send in plaintext.

#### 2. E2E Instance & Nonce Pool Discovery
- **Request:** `GET https://api.chutes.ai/e2e/instances/{chute_id}`
- **Headers:** `Authorization: Bearer <cpk_api_key>`
- **Response:**
```json
{
  "instances": [
    {
      "instance_id": "21882b42-6796-4756-b085-7bc0a316c574",
      "e2e_pubkey": "<base64-encoded 1184-byte ML-KEM-768 public key>",
      "nonces": ["<single-use-nonce-1>", "<single-use-nonce-2>"]
    }
  ],
  "nonce_expires_in": 60,
  "nonce_expires_at": 1796799514
}
```
- **Nonce Pool Behavior:** Each nonce is single-use and short-lived (~60s). Pop one nonce per `POST /e2e/invoke`; re-fetch when the pool is empty or within a safety margin (e.g., 10s) of `nonce_expires_at`.

#### 3. Remote Attestation Evidence (Verified Live)
- **Preferred Single-Instance Request:** `GET https://api.chutes.ai/instances/{instance_id}/evidence?nonce={64-lowercase-hex-chars}`
  *(Note: `GET /chutes/{chute_id}/evidence?nonce=...` also exists and returns an `evidence[]` array for all replicas, which can be >1 MB for 20+ replicas. Always use the single-instance endpoint for low latency.)*
- **Headers:** `Authorization: Bearer <cpk_api_key>`
- **Verified JSON Response Shape:**
  ```json
  {
    "tee_type": "tdx",
    "quote": "<base64 Intel TDX v4 quote (~5.2 KB raw)>",
    "gpu_evidence": [
      {
        "certificate": "<base64 PEM GPU cert chain>",
        "evidence": "<base64 SPDM attestation report>",
        "arch": "BLACKWELL"
      }
    ],
    "workload": null,
    "gpu_evidence_raw": "<JSON string of gpu_evidence>",
    "nvswitch_evidence_raw": null,
    "instance_id": null,
    "certificate": "<base64 DER host TLS cert>",
    "signature": "<base64 RSA-PKCS1v15-SHA256 signature of attested_body>",
    "attested_body": "<base64 JSON {evidence: {tdx_quote, nvtrust_evidence}, nonce}>"
  }
  ```
  *(Note: On `GET /instances/{instance_id}/evidence`, `instance_id` in the body may be `null`/empty, and `e2e_pubkey` is NOT repeated in the evidence JSON — the client uses the `e2e_pubkey` from `/e2e/instances/{chute_id}` and proves ownership via `REPORTDATA`.)*
- **Verified Cryptographic Binding (`REPORTDATA` & NVIDIA NRAS Nonce):**
  `expected_report_data = SHA-256(UTF-8(nonce_hex + e2e_pubkey_base64))`
  - `parsedTdxQuote.reportData[0..32]` (first 64 lowercase hex chars) **must** equal `expected_report_data` in constant time.
  - `parsedTdxQuote.reportData[32..64]` is non-zero (populated by the Chutes VM/attestation stack) — **do not** require zero padding on bytes 32..64.
  - For NVIDIA NRAS v3 GPU verification, pass `nonce = expected_report_data` (NOT raw `clientNonce`), `arch = gpu_evidence[0].arch`, and `evidence_list = gpu_evidence`.

#### 4. Encrypted Invocation (`POST /e2e/invoke`) (Verified against `chutes-e2ee-transport`)
- **URL:** `POST https://api.chutes.ai/e2e/invoke`
- **Headers (all required):**
  - `Authorization: Bearer <cpk_api_key>`
  - `Content-Type: application/octet-stream`
  - `X-Chute-Id: <chute_id>`
  - `X-Instance-Id: <instance_id>`
  - `X-E2E-Nonce: <single_use_nonce>`
  - `X-E2E-Stream: "true"` or `"false"`
  - `X-E2E-Path: "/v1/chat/completions"`
- **Inner Request JSON (before gzip + encryption):**
  **Flat** OpenAI chat completion payload (`model`, `messages`, `temperature`, `max_tokens`, `stream`, etc.) with `"e2e_response_pk": "<base64 1184-byte ephemeral ML-KEM-768 pk>"` merged at the top level.
- **Outbound Binary Wire Format (`application/octet-stream`):**
  ```
  [ ML-KEM-768 Ciphertext (1088 bytes) ]
  [ ChaCha20-Poly1305 Nonce (12 bytes) ]
  [ ChaCha20-Poly1305 Ciphertext + 16-byte Poly1305 Tag ]
  ```
  - Plaintext input to AEAD = `gzip(utf8(jsonEncode(requestPayloadWithPk)))`
  - Shared secret `ss` (32 bytes) and ciphertext `ct` (1088 bytes) from `ML-KEM-768.Encaps(instance_e2e_pubkey)`
  - Symmetric key = `HKDF-SHA256(ikm: ss, salt: ct[0..16], info: utf8("e2e-req-v1"), length: 32)`

#### 5. Encrypted Streaming Response (SSE) (Verified against `chutes-e2ee-transport`)
Every SSE event arrives as a standard `data: ...` line (no custom `event:` header):
- **Initial Handshake Line:**
  `data: {"e2e_init": "<base64 1088-byte ML-KEM-768 ciphertext>"}`
  - Client runs `ss_resp = ML-KEM-768.Decaps(ephemeral_sk, ct_resp)` and derives `stream_key = HKDF-SHA256(ikm: ss_resp, salt: ct_resp[0..16], info: utf8("e2e-stream-v1"), length: 32)`.
- **Encrypted Token Chunk Lines:**
  `data: {"e2e": "<base64(nonce(12) || ciphertext || tag(16))>"}`
  - Client decrypts with `ChaCha20-Poly1305(key: stream_key, nonce: nonce)` (NOT gzipped!) to obtain a complete UTF-8 SSE line (e.g., `data: {"id": ..., "choices": [{"delta": {"content": "..."}}]}`).
- **Other Allowed SSE Lines:**
  - `data: {"usage": ...}` — plaintext usage metadata (safe to pass through / ignore for text).
  - `data: {"e2e_error": ...}` — enclave error payload; surface as error and abort.
  - `data: [DONE]` — normal stream termination.
- **Fail-Closed Rule:** Any `{"e2e": ...}` received before `{"e2e_init": ...}`, any unexpected plaintext `choices` delta frame, or any Poly1305 tag authentication failure immediately aborts the stream and throws `ChutesE2eeSecurityException`.

#### 6. Encrypted Non-Streaming Response
- Binary body: `ct_resp(1088) || nonce(12) || ciphertext_and_tag`
- Client decapsulates `ct_resp` with `ephemeral_sk`, derives `resp_key = HKDF-SHA256(ikm: ss_resp, salt: ct_resp[0..16], info: utf8("e2e-resp-v1"), length: 32)`, decrypts with ChaCha20-Poly1305, and gunzips (with a strict maximum decompressed byte cap to mitigate zip-bomb DoS).

---

## 4. Cryptographic & Dependency Requirements

Current `pubspec.yaml` includes `crypto: ^3.0.7` and `pointycastle: ^4.0.0`, which provide SHA-256, HKDF-SHA256, ECDSA P-256/P-384, RSA, X.509 ASN.1, and AES-GCM—but **do not** include **ML-KEM-768 (FIPS 203)** or **ChaCha20-Poly1305 (RFC 8439)**.

### 4.1 Selected Packages

| Primitive | Standard | Selected Approach | Notes |
| :--- | :--- | :--- | :--- |
| **ML-KEM-768** | NIST FIPS 203 (`ek=1184B`, `dk=2400B`, `ct=1088B`, `ss=32B`) | **Pure Dart** (`pqcrypto` or `cipherlib`, verified against official NIST FIPS 203 KAT vectors) | Keeps `./build_ios.sh`, `./build_android.sh`, and `./build_macos.sh` free of native C/Rust cross-compilation changes; runs once per chat turn. |
| **ChaCha20-Poly1305** | RFC 8439 (32B key, 12B nonce, 16B tag) | **`cryptography`** (+ optional `cryptography_flutter`) | Battle-tested RFC 8439 AEAD implementation. |
| **HKDF-SHA256** | RFC 5869 | Existing `pointycastle` (`HKDFKeyDerivator(SHA256Digest())`) or `cryptography` | Already used in `VeniceE2eeCrypto`. |
| **Gzip** | RFC 1952 | Built-in `dart:io` `gzip` | Zero new dependencies. Enforce a max decompressed size cap (e.g., 16 MiB) on responses. |

---

## 5. Fail-Closed Attestation & Security Policy

Every Chutes E2EE request must pass the following fail-closed gates **before** any plaintext prompt is encrypted or sent:

1. **Endpoint Security Policy:**
   - Validate both catalog URL (`llm.chutes.ai`) and control/E2E URL (`api.chutes.ai`) via `EndpointSecurityPolicy`. Block cleartext `http://` on public hosts.
2. **Confidential Compute Model Gate:**
   - Fetch/check `GET /v1/models` (scoped to endpoint).
   - Fail closed (`chutes_model_not_tee`) if `confidential_compute != true` or `chute_id` is missing/empty.
3. **Text-Only Payload Gate (v1 parity with Venice):**
   - Reject non-standard roles (anything other than `user`, `system`, `assistant`) and multimodal/non-string content fail-closed before attestation or encryption.
4. **Instance & Nonce Availability:**
   - Fetch `GET /e2e/instances/{chute_id}`.
   - Fail closed (`no_e2e_instances`) if no active instance has a valid 1184-byte base64 `e2e_pubkey` and at least one unexpired single-use nonce.
5. **Fresh Local Hardware Attestation (`< 60s` TTL, keyed by `(apiUrl, chuteId, instanceId)`):**
   - Generate a fresh 32-byte cryptographically random `clientNonce` (`64` lowercase hex chars).
   - Fetch `GET /instances/{instance_id}/evidence?nonce=<clientNonce>`.
   - **Intel TDX Quote Parse & Crypto Chain (reused from `IntelTdxQuoteVerifier`):**
     - Valid TDX Quote v4 or v5, `teeType == 0x81`.
     - `isDebugMode == false` (TD attributes bit 0 must be `0`).
     - Valid ECDSA P-256 signature over quote header + TD report body.
     - `certDataType == 6` (QE Report Certification Data): valid QE report binding (`SHA-256(attPubKey || qeAuthData)`), valid QE report signature by Leaf PCK cert, non-debug QE (`SGX_DEBUG == 0`), and `TD_QE` identity enforcement (`MRSIGNER`, `ISVPRODID == 2`, `ISVSVN >= 1`).
     - Valid X.509 PCK certificate chain (validity dates, `basicConstraints`, `keyUsage`) terminating at the pinned **Intel SGX Root CA** (`44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`).
   - **Intel PCS CRL Revocation Check (reused from `IntelCrlService`):**
     - Verify Leaf PCK cert against Intel PCS PCK CRL (`processor` or `platform`) and Intermediate CA against Intel SGX Root CA CRL.
     - SQLCipher-cached until `nextUpdate`; fails closed on revoked, expired, or unverifiable CRLs.
   - **Local `REPORTDATA` Key & Nonce Binding (Chutes-specific):**
     - Verify `parsedQuote.reportData[0..32]` equals `SHA-256(utf8(clientNonce + e2e_pubkey_base64))` in constant time.
   - **TOFU Enclave Code Measurement Pinning (`MRTD` + `RTMR1`):**
     - Reuses `TeeTofuPinStore` keyed by `(apiUrl, modelId)`.
     - Pins `(MRTD, RTMR1)` (verified identical across all 22 live replicas, whereas `RTMR0`/`RTMR2`/`RTMR3` vary by host hardware profile).
     - First verified run pins observed measurements (`firstUsePinned`); subsequent runs must match (`matched`); any drift fails closed (`changed`) until the user inspects the register diff and explicitly approves.
   - **NVIDIA GPU Attestation (NRAS v3 — On-Demand):**
     - Parse `gpu_evidence` from the evidence bundle and support 1-tap JWKS-verified NVIDIA NRAS v3 verification in the Security Inspector Sheet using `clientNonce = expected_report_data`.
6. **Memory Hygiene & Egress Protection:**
   - Wipe `ephemeralResponseKeyPair.secretKey`, ML-KEM shared secrets, request ChaCha20 key, and stream ChaCha20 key with `zeroFill(...)` in `finally` blocks.
   - Generalize `venice_egress_guard.dart` to `e2ee_egress_guard.dart` so active `LLMProvider.chutes` automatically suppresses background plaintext egress (RAG, Moments auto-image, TTS auto-play) and warns/confirms before opt-in plaintext side features (Voice STT, Image Gen, manual TTS).

---

## 6. Proposed Architecture & Dart Interfaces

### 6.1 Directory Layout

```text
lib/
  core/security/
    e2ee_egress_guard.dart              # Generalized from venice_egress_guard.dart (Venice + Chutes)
  domain/models/
    tee_attestation.dart                # Shared: ParsedTdxQuote, IntelPckChainCrlInfo, EnclaveMeasurements,
                                        #   TofuPinStatus, TofuMeasurementPin, AttestationPinPolicy,
                                        #   NvidiaPayload, NvidiaNrasVerificationResult, E2eeSecurityStatus
    venice_e2ee.dart                    # Re-exports shared types + Venice-specific models (capabilities, EIP-191 sig)
    chutes_e2ee.dart                    # ChutesModelCapabilities, ChutesE2eeInstance, ChutesAttestationResult,
                                        #   ChutesE2eeSecurityException
  domain/services/
    tee/
      intel_tdx_quote_verifier.dart     # Extracted from VeniceTeeService.parseTdxQuote + X.509/QE checks
      intel_crl_service.dart            # Generalized from VeniceIntelCrlService (shared SQLCipher CRL cache)
      tee_tofu_pin_store.dart           # Generalized from VeniceTofuPinStore (provider-scoped keys & profiles)
      nvidia_nras_service.dart          # Extracted from VeniceTeeService.verifyNvidiaNras + JWKS verifier
    venice/
      venice_e2ee_crypto.dart           # Unchanged (secp256k1 + AES-GCM + EIP-191)
      venice_tee_service.dart           # Delegates TDX/CRL/NRAS to domain/services/tee/
    chutes/
      chutes_e2ee_crypto.dart           # ML-KEM-768 + HKDF-SHA256 + ChaCha20-Poly1305 + gzip + report_data check
      chutes_instance_pool.dart         # Per-chute instance cache & atomic single-use nonce consumption
      chutes_tee_service.dart           # /v1/models, /e2e/instances, /instances/{id}/evidence, fail-closed policy
  presentation/
    providers/
      e2ee_security_providers.dart      # Unified provider facade for Venice & Chutes
    widgets/chat/
      e2ee_security_inspector_sheet.dart # Generalized badge + bottom sheet for both Venice & Chutes
```

### 6.2 Core Interfaces & Data Models

#### A. `LLMProvider` & `LLMConfig` (`lib/domain/services/llm_service.dart`)

```dart
enum LLMProvider {
  // ... existing providers ...
  venice,
  chutes, // NEW: Chutes AI (E2EE-only, always strict & fail-closed)
}
```
- Default `apiUrl` for `LLMProvider.chutes`: `'https://api.chutes.ai'` (with catalog URL derived as `'https://llm.chutes.ai/v1'` unless overridden for testing/custom gateway).
- Just like Venice, `LLMProvider.chutes` is **E2EE-only and always strict** (no toggle to downgrade to plaintext; non-TEE Chutes models should use `LLMProvider.openAICompatible`).

#### B. Chutes Models (`lib/domain/models/chutes_e2ee.dart`)

```dart
/// Model metadata from `GET https://llm.chutes.ai/v1/models`.
class ChutesModelCapabilities {
  final String id;
  final String? chuteId;
  final bool confidentialCompute;
  final int? contextLength;

  const ChutesModelCapabilities({
    required this.id,
    this.chuteId,
    this.confidentialCompute = false,
    this.contextLength,
  });

  bool get supportsE2ee =>
      confidentialCompute && chuteId != null && chuteId!.isNotEmpty;

  factory ChutesModelCapabilities.fromModelsApiJson(Map<String, dynamic> json);
}

/// Active E2EE-capable GPU instance returned by `GET /e2e/instances/{chute_id}`.
class ChutesE2eeInstance {
  final String instanceId;
  final String e2ePubkeyBase64;
  final Uint8List e2ePubkeyBytes; // Validated 1184-byte ML-KEM-768 encapsulation key
  final List<String> nonces;
  final DateTime nonceExpiresAt;

  const ChutesE2eeInstance({
    required this.instanceId,
    required this.e2ePubkeyBase64,
    required this.e2ePubkeyBytes,
    required this.nonces,
    required this.nonceExpiresAt,
  });
}

/// Full local attestation result for a specific Chutes `(chuteId, instanceId)`.
class ChutesAttestationResult {
  final String chuteId;
  final String instanceId;
  final String attestedModelId;
  final String clientNonce;
  final String expectedReportData; // SHA-256(utf8(clientNonce + e2ePubkeyBase64))
  final String e2ePubkeyBase64;
  final String? intelQuote;
  final ParsedTdxQuote? parsedTdxQuote;
  final NvidiaPayload? nvidiaPayload;
  final bool nvidiaPayloadInvalid;

  // Local verification flags
  final bool reportDataBoundLocally;
  final bool tdxQuoteSignatureVerified;
  final bool qeReportBindingVerified;
  final bool pckCertChainVerified;
  final bool qeIdentityVerified;
  final bool measurementsPinnedAndVerified;
  final bool? intelCrlChecked;
  final bool intelCrlFromCache;
  final DateTime? intelCrlNextUpdate;
  final String? intelCrlCaType;
  final TeeTofuPinStatus tofuStatus;
  final EnclaveMeasurements? tofuPinnedMeasurements;
  final EnclaveMeasurements? tofuObservedMeasurements;

  final TeeAttestationTrustLevel trustLevel;
  final bool policyPassed;
  final List<String> policyFailures;
  final DateTime fetchedAt;
}

/// Fail-closed exception thrown when Chutes E2EE / TEE checks fail.
class ChutesE2eeSecurityException implements Exception {
  final String code;
  final String message;

  const ChutesE2eeSecurityException(this.code, this.message);
}
```

#### C. Chutes Cryptography (`lib/domain/services/chutes/chutes_e2ee_crypto.dart`)

```dart
/// Ephemeral ML-KEM-768 keypair for decrypting a single Chutes E2EE response.
class ChutesEphemeralMlKemKeyPair {
  final Uint8List publicKey;       // 1184 bytes (encapsulation key)
  final Uint8List secretKey;       // 2400 bytes (decapsulation key)
  final String publicKeyBase64;
  bool get isDisposed;

  /// Overwrites [secretKey] with zeros.
  void dispose();
}

/// Decrypted streaming session key derived from SSE `data: {"e2e_init": ...}`.
class ChutesStreamDecryptor {
  /// Initializes the stream cipher from the `e2e_init` ML-KEM-768 ciphertext
  /// using the client's ephemeral [secretKey] and `info = "e2e-stream-v1"`.
  factory ChutesStreamDecryptor.fromInitPayload({
    required Uint8List mlKemCiphertext,
    required Uint8List clientSecretKey,
  });

  /// Decrypts a single `data: {"e2e": ...}` chunk (`nonce(12) || ct || tag(16)`).
  /// Throws [ChutesE2eeSecurityException] on tag mismatch or malformed frame.
  Future<String> decryptChunk(Uint8List encryptedFrame);

  /// Overwrites the derived 32-byte ChaCha20-Poly1305 stream key with zeros.
  void dispose();
}

class ChutesE2eeCrypto {
  static const int mlKem768PublicKeyBytes = 1184;
  static const int mlKem768SecretKeyBytes = 2400;
  static const int mlKem768CiphertextBytes = 1088;
  static const int chachaNonceBytes = 12;
  static const int poly1305TagBytes = 16;

  static const String hkdfInfoRequest = 'e2e-req-v1';
  static const String hkdfInfoResponse = 'e2e-resp-v1';
  static const String hkdfInfoStream = 'e2e-stream-v1';

  /// Generates a fresh ephemeral ML-KEM-768 keypair.
  static ChutesEphemeralMlKemKeyPair generateEphemeralKeyPair();

  /// Encrypts a flat JSON request map (injecting `e2e_response_pk`), gzips it,
  /// encapsulates against [instancePublicKey], derives the request key via
  /// HKDF-SHA256 (`salt = ct[0..16]`, `info = "e2e-req-v1"`), and encrypts
  /// with ChaCha20-Poly1305.
  ///
  /// Returns `mlKemCt(1088) || nonce(12) || ciphertextWithTag`.
  static Future<Uint8List> encryptRequestPayload({
    required Map<String, dynamic> requestBody,
    required Uint8List instancePublicKey,
    required String clientResponsePubkeyBase64,
  });

  /// Decrypts a non-streaming binary response (`ct(1088) || nonce(12) || ct+tag`)
  /// using `info = "e2e-resp-v1"` and gunzips with a [maxDecompressedBytes] cap.
  static Future<String> decryptNonStreamingResponse({
    required Uint8List encryptedResponse,
    required Uint8List clientSecretKey,
    int maxDecompressedBytes = 16 * 1024 * 1024,
  });

  /// Computes `SHA-256(utf8(clientNonceHex + e2ePubkeyBase64))` lowercase hex.
  static String computeExpectedReportData({
    required String clientNonceHex,
    required String e2ePubkeyBase64,
  });

  /// Verifies that `reportDataHex[0..32]` equals [computeExpectedReportData]
  /// in constant time.
  static bool verifyReportDataBinding({
    required String clientNonceHex,
    required String e2ePubkeyBase64,
    required String reportDataHex,
  });
}
```

#### D. Instance & Nonce Pool (`lib/domain/services/chutes/chutes_instance_pool.dart`)

```dart
class ChutesInstanceLease {
  final String chuteId;
  final String instanceId;
  final String e2ePubkeyBase64;
  final Uint8List e2ePubkeyBytes;
  final String singleUseNonce;

  const ChutesInstanceLease({
    required this.chuteId,
    required this.instanceId,
    required this.e2ePubkeyBase64,
    required this.e2ePubkeyBytes,
    required this.singleUseNonce,
  });
}

/// Manages per-chute instance discovery and atomic single-use nonce popping.
class ChutesInstancePool {
  /// Acquires an instance + fresh single-use nonce for [chuteId],
  /// automatically refreshing `GET /e2e/instances/{chute_id}` if empty or
  /// within [refreshSkew] (default 10s) of `nonce_expires_at`.
  Future<ChutesInstanceLease> acquireLease(
    Dio dio, {
    required String controlApiUrl,
    required String apiKey,
    required String chuteId,
    String? preferredInstanceId,
  });

  /// Invalidates cached instances/nonces (e.g., on 401/409 nonce error or config change).
  void clear({String? chuteId});
}
```

#### E. Chutes TEE Service (`lib/domain/services/chutes/chutes_tee_service.dart`)

```dart
class ChutesTeeService {
  /// Fetches `GET https://llm.chutes.ai/v1/models` and parses capabilities.
  static Future<List<ChutesModelCapabilities>> fetchModelCapabilities(
    Dio dio, {
    required String catalogApiUrl,
    required String apiKey,
  });

  /// Fetches `GET /instances/{instanceId}/evidence?nonce={clientNonce}` and
  /// evaluates the strict local fail-closed TDX + report_data attestation policy.
  static Future<ChutesAttestationResult> fetchAndVerifyAttestation(
    Dio dio, {
    required String controlApiUrl,
    required String apiKey,
    required String chuteId,
    required String expectedInstanceId,
    required String expectedE2ePubkeyBase64,
    required String modelId,
    Set<String>? trustedRootFingerprints,
    DateTime? verificationTime,
    TeeAttestationPinPolicy pinPolicy = TeeAttestationPinPolicy.defaultIntelQe,
  });

  /// Pure local policy evaluator (unit-testable without network).
  static TeeAttestationPolicyEvaluation evaluateAttestationPolicy(
    ChutesAttestationResult attestation, {
    required String expectedInstanceId,
    required String expectedE2ePubkeyBase64,
    Set<String>? trustedRootFingerprints,
    DateTime? verificationTime,
    TeeAttestationPinPolicy pinPolicy = TeeAttestationPinPolicy.defaultIntelQe,
  });
}
```

#### F. Unified Security State & `LLMService` Hooks

Generalize `VeniceConnectionSecurityState` into a shared `E2eeConnectionSecurityState` (with a `provider` field: `LLMProvider.venice` or `LLMProvider.chutes`):

- **Shared fields:** `provider`, `status` (`inactive`, `verifying`, `e2eeVerified`, `failed`), `modelId`, `trustLevel`, `parsedTdxQuote`, `intelCrlChecked`, `tofuStatus`, `tofuPinnedMeasurements`, `tofuObservedMeasurements`, `nrasResult`, `encryptedChunksDecrypted`, `errorMessage`, `updatedAt`.
- **Provider-specific metadata:**
  - Venice: `lastRequestId`, `signatureStatus`, `lastSignatureVerification`, `hasUnverifiedReasoning`, `hasPlaintextAssistantHistory`.
  - Chutes: `chuteId`, `instanceId`, `cipherSuite` (`ML-KEM-768 + ChaCha20-Poly1305`), `reportDataBoundLocally`, `remainingNonces`.
- **`LLMService` methods to add:**
  - `fetchChutesModelCapabilities(LLMConfig config)`
  - `verifyChutesEnclave(LLMConfig config, {bool updateSharedState = true})`
  - `acceptChangedChutesEnclaveFingerprint(LLMConfig config)`
  - `verifyChutesNvidiaNras()`
  - `clearChutesAttestationCache({bool resetSecurityState = false})`
  - `_streamChutesE2eeWithReasoning(List<Map<String, dynamic>> messages, LLMConfig config)`
  - `_generateChutesE2ee(List<Map<String, dynamic>> messages, LLMConfig config)`

---

## 7. Codebase Integration Touchpoints

Every place where `LLMProvider.venice` or `isVeniceE2eeActive` currently enforces E2EE UX/security invariants must be updated to include `LLMProvider.chutes`:

| File | Current Venice Behavior | Required Update for Chutes |
| :--- | :--- | :--- |
| `lib/core/security/venice_egress_guard.dart` | `isVeniceE2eeActive(config)` checks `provider == LLMProvider.venice` | Generalize to `isE2eeProviderActive(config)` (`venice \|\| chutes`) and dynamic provider label (`'Venice'` / `'Chutes'`) in banners & confirm dialogs. |
| `lib/domain/services/llm_service.dart` | `LLMProvider.venice` enum, default URL, model fetch, attestation cache, `_streamVeniceE2eeWithReasoning`, non-streaming dispatch | Add `LLMProvider.chutes`, default URLs, Chutes attestation/instance cache, `_streamChutesE2eeWithReasoning`, non-streaming `/e2e/invoke` path, and `getModels` filtering (`confidential_compute == true`). |
| `lib/domain/services/tool_calling/tool_generation_loop.dart` | Disables tool-calling adapter for `LLMProvider.venice` | Also disable tool-calling adapter for `LLMProvider.chutes` (Decision #2: text-only v1 parity with Venice). |
| `lib/presentation/providers/settings_providers.dart` & `ai_preset_providers.dart` | Provider defaults, API key handling, and downgrade confirmation when switching away from `LLMProvider.venice` | Add `LLMProvider.chutes` defaults (`cpk_` API key placeholder) and trigger downgrade warning when leaving **any** E2EE provider (`venice` or `chutes`) for a non-E2EE provider. |
| `lib/presentation/screens/ai_config/ai_config_screen.dart` & `ai_presets_screen.dart` | Provider dropdown (`Venice AI`), `_VeniceE2eeSection`, model capability badges | Add `'Chutes AI (E2EE)'`, show `_E2eeSecuritySection` for both Venice and Chutes, filter/badge `confidential_compute: true` models. |
| `lib/presentation/screens/chat/chat_screen.dart` | Shows `VeniceSecurityBadge` in AppBar; suppresses TTS auto-play & RAG; confirms plaintext egress | Show unified `E2eeSecurityBadge` when `provider == venice \|\| provider == chutes`; egress guards automatically apply once `isE2eeProviderActive` is updated. |
| `lib/presentation/widgets/chat/venice_security_inspector_sheet.dart` | Displays TDX chain, CRL, TOFU, EIP-191 response signature, NVIDIA NRAS | Generalize to `E2eeSecurityInspectorSheet`: show Chutes-specific rows (Post-Quantum ML-KEM-768 + ChaCha20-Poly1305, `chute_id`, `instance_id`, `REPORTDATA` binding) and hide Venice-only EIP-191 `/tee/signature` card when on Chutes. |
| Side-feature screens/providers (`moment_providers.dart`, `tts_providers.dart`, `vector_storage_providers.dart`, `image_gen_settings_screen.dart`, `stt_settings_screen.dart`, `tts_settings_screen.dart`, `vector_storage_settings_screen.dart`, `chat_voice_input_button.dart`, `image_generation_dialog.dart`, `tts_playback_controls.dart`) | Call `isVeniceE2eeActive` / `shouldBlockAutomaticPlaintextEgress` | Automatically protected once `isVeniceE2eeActive` is aliased/updated to `isE2eeProviderActive` and banner copy uses the active provider name. |

---

## 8. Live Verification Results (All 5 Checkpoints Resolved)

All 5 wire-level checkpoints were verified directly against `chutesai/chutes-e2ee-transport`, `chutesai/chutes-api/docs/tee-verification.md`, and live production Chutes endpoints (`google/gemma-4-26B-A4B-it-TEE`, 22 active TEE instances):

1. **`REPORTDATA` Exact Hash Input Encoding — VERIFIED:**
   `REPORTDATA[0..32]` == `SHA-256(utf8(nonce_hex + e2e_pubkey_base64))` (exact match across all tested instances). Bytes `32..64` are non-zero; do not assert zero padding.
2. **Evidence Endpoint & Multi-Instance Mapping — VERIFIED:**
   Use single-instance `GET /instances/{instance_id}/evidence?nonce={64-hex}` (fast, ~25 KB instead of ~1.3 MB for `/chutes/{chute_id}/evidence`). Its `gpu_evidence` items already match NativeTavern's `NvidiaEvidence` (`{certificate, evidence, arch}`), and the NVIDIA NRAS v3 nonce is `expected_report_data` (`SHA-256(utf8(nonce_hex + e2e_pubkey_base64))`).
3. **Inner `/e2e/invoke` JSON & Headers — VERIFIED:**
   Inner JSON is a **flat** OpenAI request payload with `"e2e_response_pk"` merged at top level. Routing path and streaming flag are sent as HTTP headers: `X-E2E-Path: /v1/chat/completions` and `X-E2E-Stream: true|false`.
4. **SSE `e2e_init` & `e2e` Framing — VERIFIED:**
   All lines use standard `data: <json>` (not `event:` headers): `data: {"e2e_init": "<b64-ct>"}`, `data: {"e2e": "<b64-(nonce||ct||tag)>"}` (uncompressed UTF-8 SSE line), `data: {"usage": ...}`, `data: {"e2e_error": ...}`, and `data: [DONE]`.
5. **Multi-Instance `MRTD` / `RTMR0..3` Stability for TOFU Pinning — VERIFIED (Critical Finding):**
   Across **22 live instances** of the same `-TEE` model:
   - `MRTD`: **1 unique value** (100% identical across all 22 replicas)
   - `RTMR1`: **1 unique value** (100% identical across all 22 replicas)
   - `RTMR0`: **2 unique values** (varies by host firmware/hardware profile)
   - `RTMR2` & `RTMR3`: **2 unique values** (4 unique 5-tuples total across replicas)
   - **Design Requirement:** For Chutes TOFU pinning, pinning a single 5-tuple `(MRTD, RTMR0..3)` per model will cause false-positive fail-closed blocks whenever load balancing routes to another legitimate replica. Chutes TOFU should pin **`(MRTD, RTMR1)`** as the model's immutable image identity (while still displaying all 5 registers in the Security Inspector).

### NativeTavern Existing Verifier Compatibility (Live Test Passed)

Running NativeTavern's **unmodified** `VeniceTeeService.parseTdxQuote`, `VeniceIntelCrlService.verifyPckChainRevocation`, and `VeniceTeeService.verifyNvidiaNras` against a live Chutes TEE quote (`google/gemma-4-26B-A4B-it-TEE`, Blackwell GPU) passed every check out of the box:
- **Intel TDX Quote v4 (`teeType=0x81`, `isDebug=false`):** `tdxQuoteSignatureVerified=true`, `qeReportBindingVerified=true`, `qeReportSignatureVerified=true`, `pckCertChainVerified=true`, `qeDebugMode=false`
- **Pinned Intel `TD_QE` Identity:** `qeMrSigner=dc9e2a7c...4a8c5`, `qeIsvProdId=2`, `qeIsvSvn=8` (matches existing policy)
- **Pinned Intel SGX Root CA:** `44a0196b...674d3` (matches existing pin)
- **Intel PCS CRL (`platform`):** `passed=true`, `revoked=false`
- **NVIDIA NRAS v3 (`BLACKWELL`):** `verified=true`, `overall=true`, `sigVerified=true`, `nonceMatched=true` (using `clientNonce = expected_report_data`)

---

## 9. Testing & Verification Plan

Mirror the existing Venice test suite (`test/venice_*_test.dart`):

1. **`test/chutes_e2ee_crypto_test.dart`:**
   - NIST FIPS 203 ML-KEM-768 Known Answer Tests (key sizes, encap/decap round-trip, implicit rejection on tampered ciphertext).
   - Request binary wire-format layout (`ct(1088) || nonce(12) || ct_and_tag`), HKDF-SHA256 domain separation (`e2e-req-v1`, `e2e-resp-v1`, `e2e-stream-v1`), gzip round-trip, and zip-bomb decompression cap.
   - `ChutesStreamDecryptor` tests: `e2e_init` + multiple `e2e` chunks, tampered Poly1305 tag rejection, key zero-fill on `dispose()`.
   - `verifyReportDataBinding` positive/negative constant-time tests.
2. **`test/chutes_tee_attestation_test.dart`:**
   - Reuse synthetic TDX Quote v4/v5 fixtures to verify fail-closed rejection on: debug TD, invalid ECDSA signature, bad QE binding/identity, untrusted PCK root, revoked CRL, mismatched `e2e_pubkey`, mismatched `clientNonce`, and `(MRTD, RTMR1)` TOFU drift.
3. **`test/chutes_instance_pool_test.dart`:**
   - Nonce exhaustion refresh, expiry skew refresh, concurrent request single-use nonce isolation, and cache invalidation on 409/401.
4. **`test/chutes_llm_service_e2ee_test.dart`:**
   - Mock `Dio` interceptor end-to-end streaming & non-streaming tests: fails closed if `confidential_compute != true`, fails closed if attestation fails, fails closed if server returns plaintext SSE instead of `{"e2e_init": ...}` + `{"e2e": ...}`, and verifies `isE2eeProviderActive` blocks background plaintext egress.
5. **`test/chutes_live_attestation_and_e2ee_test.dart` (opt-in live integration test):**
   - Gated by `CHUTES_API_KEY` env var; runs real `GET /v1/models`, `GET /e2e/instances/{chute_id}`, `GET /instances/{instance_id}/evidence`, full local Intel TDX + CRL + NVIDIA NRAS verification, and a live encrypted streaming chat completion.

### Host checks

[`test/chutes_e2ee_test.dart`](../test/chutes_e2ee_test.dart) covers the NIST ML-KEM-768 vectors, request and response interoperability, exact `REPORTDATA` binding, nonce leasing, and failure handling for unsafe models, changed pins, plaintext, tampering, replay, and truncation. The existing Venice suite covers the shared TDX verifier, Intel CRLs, and NVIDIA JWT verification.

Run `flutter test test/chutes_e2ee_test.dart` for offline regressions. To run the opt-in live checks, load a fresh temporary Chutes key into the test process environment, set `CHUTES_E2EE_LIVE=1`, and run the same command. Set `CHUTES_E2EE_MODEL` to use the same confidential model as the Android run. The live cases check non-streaming chat, streaming chat, and the signed and nonce-bound NVIDIA GPU verdict. The GPU case uses attestation endpoints and sends no prompt.

### Android live verification

Use a supported Android device with USB debugging and internet access. Use a fresh temporary Chutes key with access to confidential inference. Follow the [Android local-dev build instructions](../README.md#android-local-dev-build-isolated-dev-package) and the repository release runbook for the build prerequisites. Use the isolated `com.gabirodz.sanctum.dev` APK produced by `ANDROID_DEBUG_SIGNING=true ./build_android.sh`. Identify the device with `adb devices -l`, then install the script's local-dev APK with `adb -s <serial> install -r <local-dev-apk>`.

Enter the key in the app's AI configuration. Keep it out of the APK, command-line arguments, logs, and test records. Use a disposable dev vault and the synthetic prompt “Reply with the word hello.”

| Check | Expected Android result |
| --- | --- |
| Configure Chutes | Select **Chutes AI (E2EE)**. Fetch models, choose a confidential model, and run **Test Connection**. A successful check verifies Intel TDX, the PCK chain, CRLs, and instance-key binding. |
| Streaming chat | Enable streaming and send the synthetic prompt. Text arrives and the badge reads **Encrypted reply**. |
| Non-streaming chat | Disable streaming and send the same prompt. The reply arrives and the badge reads **Encrypted reply**. |
| NVIDIA GPU | Immediately after a successful reply, open **Chutes enclave security** from the chat shield and record the instance ID. Select **Verify NVIDIA GPU** for that instance. Leave **Verify enclave** untouched during this check because it may select a different replica. Expect **NVIDIA GPU verified**. Record a failure if the instance returns no GPU evidence or verification fails. |
| Pin persistence | Note the fingerprint, fully close the dev app, reopen and unlock it, then verify the same model. The remembered workload fingerprint matches even if the replica changes. If Chutes reports a real fingerprint change during testing, confirm sending stays blocked pending review. The offline changed-pin case covers this branch when there is no live drift. |
| Fail-closed model selection | Enter a model ID that is absent from the confidential catalog and try Test Connection. Expect a confidential-model error. A synthetic chat attempt should fail without an assistant reply. Restore the confirmed confidential model afterward. |
| Automatic retrieval | Configure a remote embedding endpoint. Test vector RAG, Data Bank semantic reranking, and Story memory semantic search in separate runs with synthetic text. For each run, check the external-call audit or the embedding endpoint's request log and confirm there was no embedding request. Seed Data Bank and Story with matching local text and confirm it still appears in the assembled context. |
| Manual side-feature egress | Open a configured remote TTS, STT, or image-generation action, including `/imagine`, with Chutes active. Confirm the warning appears and cancelling stops the request. |

Record the code revision, APK SHA-256, Android version and device model, chosen Chutes model, and pass/fail status per row. Record hardware and stream outcomes as text. Clear the key from the dev app after testing. Desktop live results can help diagnose transport issues. The Android rows record device verification.
