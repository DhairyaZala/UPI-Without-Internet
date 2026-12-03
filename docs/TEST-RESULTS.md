# Test results

This page separates **what was actually run and passed** from **what is written but not yet run**,
so you can show a reviewer the truth.

## Status at a glance

| Suite | What it covers | Status |
|---|---|---|
| `npm run test:interop` | Browser crypto vs real Java JCA | **Ran, passed** (8/8 cases, output below) |
| `npm run test:smoke` | Gossip/TTL rules and all 9 attack builders | **Ran, passed** (13/13 checks, output below) |
| Crypto classes (canonical base64, signing, tamper, rotation, key reload) | The Java crypto layer, run against stand-in annotations | **Ran, passed** (22 checks, in the Phase 1 session; not repeatable from this repo) |
| `./mvnw test` → `SecurityHardeningTest` (11 tests) | Attacks and failure cases against the real Spring app | **Written, not yet run**: the build sandbox could not download Maven dependencies |
| `./mvnw test` → `IdempotencyConcurrencyTest` (3 tests) | 3 bridges at once, tampering, round trip | **Existing tests, not run after the Phase 1 changes** |

Before you present, run `./scripts/run-all-tests.sh` and paste or commit the generated report
(`docs/TEST-RESULTS.generated.md`). That replaces the two "not yet run" rows with real output.
If a Spring test fails, fix it before showing this to anyone.

## Which test proves which attack

The attack panel and the Java tests cover the same ground. The panel proves it live; the tests prove it in CI.

| Attack panel button | Expected outcome | Java test that proves it |
|---|---|---|
| Replay packet | `DUPLICATE_DROPPED` | `replayAfterCacheLossIsStillADuplicate`, `singlePacketDeliveredByThreeBridgesSettlesExactlyOnce` |
| Re-encrypt the same payment | `DUPLICATE_DROPPED` | `sameSignedPaymentReEncryptedIsADuplicate` |
| Flip trailing bits | `INVALID` `malformed_ciphertext` | `trailingBase64BitVariantNeverSettlesTwice` (also checks the two strings decode to identical bytes, and that balances moved only once) |
| Tamper with ciphertext | `INVALID` `decryption_failed` | `tamperedCiphertextIsRejected` |
| Change the amount | `INVALID` `bad_signature` | `forgedPaymentsAreRejected` |
| Forge with an unregistered key | `INVALID` `unknown_device` | `forgedPaymentsAreRejected` |
| Impersonate the victim's device | `INVALID` `bad_signature` | `forgedPaymentsAreRejected` |
| Stale payment | `INVALID` `stale_packet` | `staleAndFutureDatedPacketsAreRejected` |
| Over the per-payment cap | `INVALID` `amount_exceeds_limit` | `limitsAndSelfTransfersAreRejected` |
| Duplicate storm ×20 | 1 `SETTLED`, rest `DUPLICATE` | `singlePacketDeliveredByThreeBridgesSettlesExactlyOnce` (3 threads), `concurrentDifferentPaymentsFromOneSenderAreNeverLost` |

Backend tests with no panel button:

| Test | Proves |
|---|---|
| `releasedClaimAllowsRetry` | A released idempotency claim lets the same packet be processed again |
| `insufficientFundsIsRejectedAndNeverRetriedAutomatically` | Low balance gives `REJECTED`, with a ledger row, and no automatic retry |
| `packetEncryptedBeforeRotationStillSettlesAfterIt` | Old keys keep working after `rotate()` |
| `unknownKeyIdIsRejected` | A packet naming a key the server doesn't hold is `INVALID` |
| `encryptDecryptRoundTrip` | Hybrid encryption is symmetric |

The `trailingBase64BitVariantNeverSettlesTwice` test is the one to show a reviewer. Its preconditions assert that the two
strings differ **and** decode to identical bytes, so the test cannot pass by accident.

## Browser ↔ Java interop (ran in the sandbox, JDK 21 / Node 22)

The real browser code in `frontend/src/lib` signs and encrypts. A separate Java program then decrypts with the
same JCA transformations the server uses (`RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, `AES/GCM/NoPadding`) and verifies the
signature with `SHA256withECDSAinP1363Format`.

```
PASS case-01-amount-100.b64  amount=100 -> canonical "100"  signature=true  strict-base64=true
PASS case-02-amount-100.50.b64  amount=100.5 -> canonical "100.5"  signature=true  strict-base64=true
PASS case-03-amount-2000.00.b64  amount=2000 -> canonical "2000"  signature=true  strict-base64=true
PASS case-04-amount-0.10.b64  amount=0.1 -> canonical "0.1"  signature=true  strict-base64=true
PASS case-05-amount-7.05.b64  amount=7.05 -> canonical "7.05"  signature=true  strict-base64=true
PASS case-06-amount-1999.99.b64  amount=1999.99 -> canonical "1999.99"  signature=true  strict-base64=true
PASS case-07-amount-007.b64  amount=7 -> canonical "7"  signature=true  strict-base64=true
PASS case-99-flipped-trailing-bits.b64  amount=100 -> canonical "100"  signature=true  strict-base64=false

Interop OK: Java decrypted and verified everything the browser code produced.
```

The last case is the flipped-trailing-bits variant: signature and decryption still succeed, and only the strict
base64 check fails, which is why the server must (and does) require canonical base64.

## Frontend smoke test (ran in the sandbox, Node 22)

```
PASS  TTL 2 stops at stranger 3 (never reaches the far phones)  alice,s1,s2,s3
PASS  TTL 5 reaches every phone  3 rounds
PASS  TTL 0 copy is never forwarded
PASS  original ciphertext ends with == (spare bits exist)
PASS  attack "Replay packet" builds  553 bytes
PASS  attack "Re-encrypt the same payment" builds  553 bytes
PASS  attack "Flip trailing bits" builds  553 bytes, decodes to the original bytes but the text differs
PASS  attack "Tamper with ciphertext" builds  553 bytes
PASS  attack "Change the amount" builds  553 bytes
PASS  attack "Forge with an unregistered key" builds  556 bytes
PASS  attack "Impersonate the victim's device" builds  556 bytes
PASS  attack "Stale payment (3 days old)" builds  553 bytes
PASS  attack "Over the per-payment cap" builds  553 bytes
```

TTL behaviour: at TTL 2 a packet reaches Stranger 3 and stops, and at TTL 5 it reaches all six phones in 3 rounds.

## What these results do not prove

- The Spring application has not been run end to end by the author of this repo's last two phases.
  Treat `SecurityHardeningTest` as unverified until `./scripts/run-all-tests.sh` passes on your machine.
- The React UI has not been exercised in a real browser by automated tests. The attack panel's own
  expected-vs-actual column is the live check.
- Nothing here tests real Bluetooth, real banks, or load beyond the 3-thread and 20-upload cases.
