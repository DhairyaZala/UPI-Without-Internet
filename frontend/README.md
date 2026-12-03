# UPI Mesh web app

The browser plays the phone. It creates its own signing key, registers it, signs and encrypts payments
itself, and carries them through a simulated Bluetooth mesh to the Spring Boot server.

## Run it

```bash
# terminal 1 (project root)
./mvnw spring-boot:run

# terminal 2
cd frontend
npm install
npm run dev        # http://localhost:5173  (Vite proxies /api to localhost:8080)
```

## The three views

| View | What it does |
|---|---|
| **Phone** | Pick Alice, Bob, Carol or Dave. Generate an ECDSA P-256 key (non-extractable, kept in IndexedDB), register it, then sign and encrypt a payment in the browser. The inspector shows what relays can and can't read. |
| **Mesh** | Six phones in Bluetooth range. "Gossip one hop" copies packets to neighbours and lowers TTL. Click a phone to give it internet; it uploads what it holds. "Everyone gets internet" causes a duplicate storm. |
| **Server** | Account balances, an upload log with `SETTLED` / `REJECTED` / `DUPLICATE` / `INVALID` badges, the database ledger, and the attack panel. |

## Demo path (about 3 minutes)

1. **Normal payment.** Phone tab: Alice → generate key → register → pay Bob 250 → send into the mesh.
   Mesh tab: gossip until Stranger 4 holds it, give Stranger 4 internet. Server tab: `SETTLED`, balances move.
2. **Duplicate storm.** Send another payment, gossip until everyone holds it, click "Everyone gets internet".
   Several phones upload the same packet at once: one `SETTLED`, the rest `DUPLICATE`. Or use "Duplicate storm ×20".
3. **Forged payment rejected.** Attack panel: "Forge with an unregistered key" and "Change the amount" → `INVALID`.
4. **Replay rejected.** Attack panel: "Replay packet", "Re-encrypt the same payment" and "Flip trailing bits".

Try TTL 2 on the Phone tab to see a packet run out of hops before it reaches anyone with internet.

## How it talks to the server

| Call | Used for |
|---|---|
| `GET /api/server-key` | RSA public key + `keyId`, cached so signing works offline |
| `POST /api/demo/enrollment-code` | Demo stand-in for the bank's login/OTP step |
| `POST /api/devices/register` | Enrol the phone's public key |
| `POST /api/bridge/ingest` | The upload a phone with internet makes |
| `GET /api/accounts`, `GET /api/transactions` | Server view |

The server's own `/api/demo/send` and `/api/mesh/*` endpoints are **not used** any more. The mesh lives in the
browser and `DemoService.createPacket` is no longer needed by this app.

## Browser ↔ Java compatibility

- Signing text: `UPIMESH-v1`, sender, receiver, amount, nonce, signedAt, deviceId joined by `\n`. The amount is
  normalised like Java's `stripTrailingZeros().toPlainString()` (`100.50` → `100.5`).
- ECDSA: WebCrypto's raw `r‖s` matches Java's `SHA256withECDSAinP1363Format`. No DER conversion.
- Encryption: RSA-OAEP with SHA-256 (and MGF1-SHA-256) wraps an AES-256-GCM key. The wire layout is
  `[256 B wrapped key][12 B IV][ciphertext ‖ 16 B tag]`.
- Demo packets are padded with trailing JSON whitespace so the base64 always ends in `==`. That guarantees the
  "flip trailing bits" attack has bits to flip. The signature does not cover that whitespace.

## Tests

```bash
npm run test:smoke     # gossip/TTL logic + every attack builder (no server needed)
npm run test:interop   # browser crypto code vs real Java JCA decrypt + signature verify (needs JDK 17+)
npm run typecheck
```

## Limits

- The upload log is kept in this browser. The server only stores settled and rejected payments, so
  `DUPLICATE` and `INVALID` outcomes appear in the log but not in the database table.
- The rate limiter allows 120 ingest requests a minute per client IP. Behind the Vite proxy every request
  shares one IP, so avoid running the ×20 storm many times in a row.
- Mesh gossip is simulated in the browser. Nothing here uses Bluetooth.
