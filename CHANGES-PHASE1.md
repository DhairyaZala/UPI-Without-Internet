# Phase 1 - backend hardening

Findings from the design review, and what changed.

| # | Finding | Fix |
|---|---------|-----|
| 1 | Dedup hashed the base64 *text*; Java's decoder accepts several strings for the same bytes, so a relay could mint a second "different" copy that still settled | `HybridCryptoService.decodeCanonical` rejects non-canonical base64; the idempotency hash is over the decoded bytes |
| 2 | No sender authentication - anyone with the public key could forge a payment from any account | Device registration (`Device`, `DeviceService`) + ECDSA P-256 signature verified in `PaymentValidationService` |
| 3 | Nonce was never checked; replay protection depended on an in-memory cache | `(sender_vpa, nonce)` unique constraint, `existsByPacketHash` / `existsBySenderVpaAndNonce` checks inside `SettlementService`; DB is the authority |
| 4 | A failure after the idempotency claim permanently dropped a valid payment; concurrent payments from one sender could lose the optimistic-lock race | Claim released on temporary failure (`RETRY_LATER`), up to 3 settle attempts on optimistic-lock conflict |
| 5 | `REJECTED` ledger rows were reported to callers as `SETTLED` | Outcome now mirrors the ledger status |
| 6 | RSA key regenerated on every start, stranding in-flight packets | Persistent key store with `keyId` on each packet and `rotate()`; old keys keep decrypting |
| 7 | No limits / guardrails | Self-transfer, amount cap (`upi.mesh.max-amount`), precision and exponent checks, per-IP rate limit, demo endpoints switchable, H2 console off, `hopCount` fixed |
| - | PIN hash in payload | Removed. A UPI PIN is verified by the bank, never sent to a backend like this |
| - | H2 in-memory DB | H2 file DB by default, `postgres` profile available |

## Signing format (for the React / mobile client)

Algorithm: **ECDSA, curve P-256, SHA-256**, signature in **IEEE P1363 (raw r||s, 64 bytes)**, base64-encoded.
WebCrypto: `crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, bytes)` already produces r||s.
Public key sent at registration: base64 of the **SPKI** export (`crypto.subtle.exportKey("spki", key)`).

The signed bytes are the UTF-8 encoding of these lines joined with `\n` (no trailing newline):

```
UPIMESH-v1
<senderVpa>
<receiverVpa>
<amount>        // numeric value with trailing zeros stripped, plain notation: "100.5", "100", never "1E+2"
<nonce>
<signedAt>      // epoch millis, decimal integer
<deviceId>
```

Encryption (unchanged): `RSA-OAEP(SHA-256, MGF1-SHA-256)` wraps a fresh AES-256-GCM key; wire format
`[256 B wrapped key][12 B IV][ciphertext+16 B tag]`, standard base64 **with padding**. Put the server's `keyId` (from `GET /api/server-key`) in the packet.

## Not verified here

The sandbox this was written in cannot download Maven dependencies, so the Spring Boot project was **not** built or
run end to end. What was verified: the crypto/signature/key-store classes were compiled and exercised directly
(22 checks: signing, canonical base64, tamper, rotation, restart reload), and the rest of the main sources were
compile-checked with the Spring/JPA types unresolved (no errors in project code). Please run `./mvnw test` locally.
`SecurityHardeningTest` is the first thing to run.
