# UPI Mesh: mesh-routed deferred settlement

A demo of paying someone when **neither of you has internet**. The sender's phone signs and encrypts a
payment, nearby phones pass it along like gossip, and the first phone that reaches the internet uploads it.
The server verifies it and settles it **exactly once**.

> **Read this first: what this is and is not**
>
> - It is **deferred settlement**, not real-time offline UPI. Nothing is paid at the moment the packet is created.
>   The receiver holds an IOU until a phone with internet uploads it.
> - **The receiver cannot know the sender has the money.** If the sender's balance is too low when the packet
>   finally arrives, the payment is `REJECTED` and the receiver has no recourse. A sender can also
>   double-spend offline: both packets get created, and only the first one to reach the server settles.
>   Real offline schemes (such as UPI Lite) use a pre-funded, hardware-backed wallet to close this gap. This demo does not.
> - **The mesh is simulated** in the browser. There is no Bluetooth code here. Real background BLE on phones is hard.
> - **Not connected to UPI, NPCI or any bank.** Accounts are demo data, and device enrolment uses a fake
>   one-time code in place of a bank login. A real UPI PIN never reaches a service like this, so this one has no PIN.
> - Not security-audited. See [what would change for production](#what-would-change-for-production).

What the demo *does* show, with working code and tests:

1. Relays carry packets they **cannot read or alter** (RSA-OAEP + AES-256-GCM).
2. A payment can only come from a **registered device key**. Forgeries and tampered amounts are rejected (ECDSA P-256).
3. The same payment **settles once**, even if 20 phones upload it at the same moment, re-encrypt it, or
   edit the base64 text. The database enforces this, not just a cache.

---

## Architecture

```mermaid
flowchart LR
    subgraph Offline["Offline: no internet"]
        A["Sender phone<br/>(browser plays the phone)<br/>sign + encrypt"] -->|"BLE gossip<br/>TTL decreases per hop"| S1[Stranger]
        S1 --> S2[Stranger]
        S2 --> B["Bridge phone<br/>walks outside, gets 4G"]
    end
    B -->|"HTTPS POST /api/bridge/ingest"| API
    subgraph Server["Spring Boot server"]
        API["1. decode canonical base64<br/>2. hash decoded bytes<br/>3. idempotency claim"] --> D["4. RSA unwrap + AES-GCM decrypt<br/>(keyId picks the key)"]
        D --> V["5. verify device signature<br/>6. freshness, limits, self-transfer"]
        V --> T["7. settle in one DB transaction<br/>unique packet_hash and (sender, nonce)"]
    end
    T --> DB[("Database<br/>accounts, devices, ledger")]
```

More detail, including the sequence of a payment and where each attack is stopped, is in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Run it (about 5 minutes)

Needs JDK 17+ and Node 20+.

```bash
# terminal 1: backend on :8080 (the first run downloads dependencies)
./mvnw spring-boot:run

# terminal 2: web app on :5173 (Vite proxies /api to :8080)
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>. The three-minute walkthrough is in [`docs/DEMO-SCRIPT.md`](docs/DEMO-SCRIPT.md).
The older server-rendered dashboard at <http://localhost:8080> still works, but the React app is the main demo.

## The web app

| Tab | What you do |
|---|---|
| **Phone** | Pick Alice, Bob, Carol or Dave. The browser makes a non-extractable ECDSA key (kept in IndexedDB), registers it, then signs and encrypts payments itself. An inspector shows what a relay can and can't read. |
| **Mesh** | Six phones. Gossip hop by hop and watch each packet's TTL drop. Click a phone to give it internet and it uploads what it holds. |
| **Server** | Balances, an upload log with `SETTLED` / `REJECTED` / `DUPLICATE` / `INVALID` badges, the ledger, and the **attack panel**. |

The attack panel fires 10 attacks, each showing the outcome it expects and whether the server matched it:
replay, re-encrypt, flip trailing bits, tamper, change the amount, forge, impersonate, stale, over the cap, and a duplicate storm ×20.

## How the pieces stop each attack

| Attack | Stopped by | Result |
|---|---|---|
| Replay the same packet | Idempotency claim on the hash of the decoded bytes, then `packet_hash` unique constraint | `DUPLICATE_DROPPED` |
| Re-encrypt the same signed payment | `(sender_vpa, nonce)` unique constraint, checked inside settlement | `DUPLICATE_DROPPED` |
| Edit the base64 so the bytes stay the same | Only canonical base64 is accepted | `INVALID` (`malformed_ciphertext`) |
| Flip bits in the ciphertext | AES-GCM tag fails | `INVALID` (`decryption_failed`) |
| Change the amount | Signature no longer matches | `INVALID` (`bad_signature`) |
| Sign with an unregistered key | Device lookup fails | `INVALID` (`unknown_device`) |
| Use the victim's device id with another key | Signature check against the registered key fails | `INVALID` (`bad_signature`) |
| Resend an old payment | Freshness window (24 h) | `INVALID` (`stale_packet`) |
| Pay more than the cap | `upi.mesh.max-amount` (2000.00) | `INVALID` (`amount_exceeds_limit`) |
| 20 uploads at once | Atomic claim, then DB constraints as the final authority | 1 `SETTLED`, 19 `DUPLICATE` |

## Wire format

Signed text (UTF-8, lines joined by `\n`, no trailing newline):
`UPIMESH-v1`, sender VPA, receiver VPA, amount (plain notation, trailing zeros stripped), nonce, `signedAt` (epoch ms), `deviceId`.

Signature: ECDSA P-256 / SHA-256 in raw `r‖s` form (WebCrypto's native output, Java's `SHA256withECDSAinP1363Format`).
Encryption: `[256 B RSA-OAEP-wrapped AES key][12 B IV][ciphertext ‖ 16 B GCM tag]`, standard base64 with padding. The packet carries the server's `keyId`.

```json
POST /api/bridge/ingest
{ "packetId": "…", "ttl": 2, "initialTtl": 5, "createdAt": 1730000000000,
  "keyId": "3f9a1c2b7d4e8a10", "ciphertext": "<base64>" }
→ { "outcome": "SETTLED | REJECTED | DUPLICATE_DROPPED | INVALID | RETRY_LATER",
    "packetHash": "…", "reason": null, "transactionId": 42 }
```

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/server-key` | Server RSA public key and `keyId` |
| POST | `/api/devices/register` | Register a phone's public key (needs an enrolment code) |
| POST | `/api/bridge/ingest` | Upload a packet (rate limited per IP) |
| GET | `/api/accounts`, `/api/transactions` | Balances and recent ledger |
| POST | `/api/demo/enrollment-code?vpa=` | Demo stand-in for the bank's login/OTP |
| `/api/demo/*`, `/api/mesh/*` | | Old server-side simulator. Only active when `upi.mesh.demo-endpoints-enabled=true`. The React app doesn't use it. |

## Tests

See [`docs/TEST-RESULTS.md`](docs/TEST-RESULTS.md) for the proof and an exact mapping from each attack to its test.

```bash
./scripts/run-all-tests.sh     # backend + frontend, writes docs/TEST-RESULTS.generated.md
# or separately:
./mvnw test                    # SecurityHardeningTest + IdempotencyConcurrencyTest
cd frontend && npm test        # smoke (gossip/TTL, attack builders) + browser<->Java crypto interop
```

## What would change for production

| Demo | Production |
|---|---|
| H2 file database (`--spring.profiles.active=postgres` switches to PostgreSQL) | Managed PostgreSQL with replicas |
| In-memory idempotency cache (DB constraints are the real authority) | Redis `SET NX EX` as a fast path in front of the same constraints |
| RSA private keys as files in `./data/keys` | HSM or KMS, with key rotation |
| Browser WebCrypto key in IndexedDB | Android Keystore / iOS Secure Enclave with attestation |
| Fake enrolment code | Real KYC'd users, bank-verified device binding |
| Simulated mesh | Real BLE or Wi-Fi Direct, with background limits solved |
| Per-IP rate limit, flat 2000 cap | Gateway limits, per-sender velocity and daily caps |
| No bridge authentication (payments are authenticated by device signature) | mTLS or signed bridge certificates |
| Console logs | Structured logs with alerts on `INVALID` spikes |
| IOU semantics for the receiver | A pre-funded offline wallet so the receiver has proof of funds |

## Project layout

```
src/main/java/com/demo/upimesh/
  crypto/        HybridCryptoService, DeviceSignatureService, ServerKeyHolder (persistent keys, keyId, rotation)
  service/       BridgeIngestionService (the pipeline), SettlementService, PaymentValidationService,
                 IdempotencyService, DeviceService, RateLimiter, DemoService + MeshSimulatorService (legacy demo)
  model/         Account, Device, Transaction, MeshPacket, PaymentInstruction + repositories
  controller/    ApiController, DashboardController
frontend/        Vite + React + TypeScript app (src/lib has the browser crypto, gossip and attacks)
docs/            ARCHITECTURE.md, DEMO-SCRIPT.md, TEST-RESULTS.md
CHANGES-PHASE1.md, CHANGES-PHASE2.md   what changed and why
```

## Troubleshooting

- **Registration fails after you deleted `data/`:** the server forgot the device. On the Phone tab click *Forget this key*, then register again.
- **`429` during the storm:** the ingest limit is 120 requests a minute per IP, and the Vite proxy makes every request share one IP. Wait a minute.
- **Port 8080 or 5173 in use:** change `server.port` in `application.properties`, or the dev-server port in `frontend/vite.config.ts` (and its proxy target if you moved 8080).

Demo code, no licence. Use it for learning.
