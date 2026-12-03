# Architecture

Three actors: a **sender phone** (offline), **relay phones** (offline, untrusted), and the **server**.
Only the first one has secrets worth protecting from the second.

## 1. One payment, end to end

```mermaid
sequenceDiagram
    autonumber
    participant P as Sender phone (browser)
    participant R as Relay phones
    participant B as Bridge phone (has internet)
    participant S as Server

    Note over P,S: Online, once
    P->>S: GET /api/server-key
    S-->>P: RSA public key + keyId
    P->>S: POST /api/devices/register (public key + enrolment code)
    S-->>P: deviceId registered to the VPA

    Note over P,R: Offline
    P->>P: sign (ECDSA P-256), then encrypt (RSA-OAEP wraps AES-256-GCM key)
    P->>R: MeshPacket {packetId, ttl, keyId, ciphertext}
    R->>R: gossip, ttl-1 per hop (relays see only ciphertext)
    R->>B: packet copy

    Note over B,S: Bridge reaches internet
    B->>S: POST /api/bridge/ingest
    S->>S: canonical base64, hash of decoded bytes, claim
    S->>S: decrypt with key named by keyId, verify signature, check freshness and limits
    S->>S: one transaction: unique packet_hash and (sender, nonce), debit, credit, ledger row
    S-->>B: SETTLED / REJECTED / DUPLICATE_DROPPED / INVALID / RETRY_LATER
```

## 2. The server pipeline and where each defence sits

```mermaid
flowchart TD
    In["packet arrives"] --> RL{"rate limit<br/>per IP"}
    RL -- over --> R429["HTTP 429"]
    RL -- ok --> Dec["decode base64"]
    Dec -- "non-canonical" --> I1["INVALID<br/>malformed_ciphertext"]
    Dec --> H["SHA-256 of decoded bytes"]
    H --> C{"claim hash<br/>(atomic)"}
    C -- "already claimed" --> D1["DUPLICATE_DROPPED"]
    C -- first --> X["RSA-OAEP unwrap + AES-GCM decrypt<br/>key chosen by keyId"]
    X -- "unknown keyId" --> I2["INVALID<br/>unknown_key"]
    X -- "tag mismatch" --> I3["INVALID<br/>decryption_failed"]
    X --> F{"fresh?<br/>within 24 h, not future"}
    F -- no --> I4["INVALID<br/>stale_packet"]
    F -- yes --> V{"valid?<br/>cap, precision, no self-transfer,<br/>device registered, signature OK"}
    V -- no --> I5["INVALID<br/>amount_exceeds_limit / unknown_device / bad_signature"]
    V -- yes --> T["settle()<br/>one DB transaction"]
    T --> U{"packet_hash or (sender, nonce)<br/>already in ledger?"}
    U -- yes --> D2["DUPLICATE_DROPPED"]
    U -- no --> Bal{"enough balance?"}
    Bal -- no --> RJ["REJECTED (ledger row, never auto-retried)"]
    Bal -- yes --> OK["SETTLED"]
    T -. "temporary failure" .-> RT["release claim, RETRY_LATER<br/>(optimistic-lock conflicts retried up to 3 times)"]
```

Three things to point out to a reviewer:

- **The cache is a speed-up, not the authority.** The step labelled "claim" is in memory. Clear it, restart the
  server, or run two servers, and the unique constraints in step `settle()` still stop a second settlement.
- **Duplicates are cheap.** They are dropped at the claim, before any RSA work.
- **A failed attempt can be retried.** If settlement throws a temporary error, the claim is released and the bridge gets
  `RETRY_LATER`, so a valid payment is not lost just because the first attempt failed.

## 3. Trust boundaries

| Party | Can see | Cannot do |
|---|---|---|
| Relay phone | `packetId`, `ttl`, `createdAt`, `keyId`, ciphertext size | Read sender, receiver or amount; change anything without breaking the AES-GCM tag |
| Anyone with the server public key | Can encrypt a packet | Make it settle: they have no registered device key to sign it |
| Bridge phone | Same as a relay | Settle twice, or settle a payment it made up |
| Server | Everything after decryption | Forge a payment: it never holds a device private key |
| Sender device | Its own private key (non-extractable in the browser) | Spend more than its account holds: that is checked only when the packet arrives |

The last row is the concept's core limit: the sender's balance is checked at settlement time, not at payment time.

## 4. Component map

```
frontend (browser)                         backend (Spring Boot)
  keystore.ts   ECDSA key in IndexedDB       DeviceService            register / revoke keys
  packet.ts     sign + encrypt               DeviceSignatureService   verify P1363 signatures
  webcrypto.ts  WebCrypto helpers            HybridCryptoService      decrypt, canonical base64, hash
  mesh.ts       gossip + TTL rules           ServerKeyHolder          persistent RSA keys, keyId, rotation
  attacks.ts    the 9 packet mutations       BridgeIngestionService   the pipeline above
  actions.ts    upload + attack runners      PaymentValidationService limits + signature checks
                                             SettlementService        transaction, constraints, retries
                                             IdempotencyService       in-memory fast path
                                             RateLimiter              per-IP limit on ingest
```
