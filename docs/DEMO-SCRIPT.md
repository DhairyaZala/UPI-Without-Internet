# Demo script (about 3 minutes)

**Set up before you start (not part of the 3 minutes)**

1. Start the backend and the web app (see the README). Open <http://localhost:5173>.
2. For a clean run, stop the backend, delete the `data/` folder, and start it again. Balances then start at
   Alice 5000, Bob 1000, Carol 2500, Dave 500. If you delete `data/`, click *Forget this key* on the Phone tab first.
3. Have the Server tab visible on a second window or tab. Practise once, because the first key generation takes a moment.

**One sentence to say up front:** "This is mesh-routed deferred settlement. Nothing is paid until a phone with
internet uploads the packet, and the receiver can't know the sender has the money. What I'm showing is that the
transport is untrusted and the server still settles each payment exactly once."

---

## 0:00 – 0:50  Normal payment

| Do | Say |
|---|---|
| **Phone** tab, Alice. Click *Generate key pair*, then *Register device*. | "The browser is the phone. It makes its own signing key, which can't be exported, and registers the public half once while online." |
| Pay **Bob 250**, TTL 5. Send into the mesh. Open the inspector. | "Offline now. The payment is signed, then encrypted for the server. A relay sees only this: no sender, no amount." |
| **Mesh** tab. Click *Gossip one hop* a few times until Stranger 4 holds the packet. | "It hops phone to phone and the TTL drops each time. With TTL 2 it would run out before reaching anyone with internet." |
| Click **Stranger 4** to give it internet. | "Stranger 4 walks outside and uploads automatically." |
| **Server** tab. | "`SETTLED`. Alice 4750, Bob 1250. The relays never knew what they were carrying." |

## 0:50 – 1:35  Duplicate storm

| Do | Say |
|---|---|
| **Phone** tab: Alice pays **Carol 100**. On **Mesh**, gossip until all six phones hold it. | "Now everyone has a copy." |
| Click **Everyone gets internet**. | "All six phones walk outside at once and upload the same payment." |
| **Server** tab, upload log. | "One `SETTLED`, the rest `DUPLICATE`. Alice is debited once: 4650. The first check is an atomic claim, and the database constraints are the final backstop." |
| *(Optional, 15 s)* Attack panel: **Duplicate storm ×20**. | "Twenty concurrent uploads: still one settlement." |

## 1:35 – 2:20  Forged and tampered payments rejected

In the attack panel, choose the Carol payment as the target.

| Click | Expect | Say |
|---|---|---|
| **Forge with an unregistered key** | `INVALID` `unknown_device` | "Anyone can encrypt to our public key. Without a registered device key the payment is refused." |
| **Change the amount** | `INVALID` `bad_signature` | "Alter even the amount and the signature no longer verifies." |
| **Impersonate the victim's device** | `INVALID` `bad_signature` | "Claiming Alice's device id with a different key fails too." |
| **Tamper with ciphertext** | `INVALID` `decryption_failed` | "Flip a byte in transit and the AES-GCM tag fails." |

Each row on screen shows the outcome it expected and whether the server matched. Point at the matches.

## 2:20 – 3:00  Replay rejected

| Click | Expect | Say |
|---|---|---|
| **Replay packet** | `DUPLICATE` | "Resending the exact packet: caught." |
| **Re-encrypt the same payment** | `DUPLICATE` | "A fresh encryption gives different bytes, but the signed nonce is the same, so it's still the same payment." |
| **Flip trailing bits** | `INVALID` `malformed_ciphertext` | "This one decodes to the same bytes but the base64 text differs. A naive server that hashed the text would settle it twice. Ours only accepts the canonical form." |

**Close with:** "Balances: Alice 4650, Bob 1250, Carol 2600. Two real payments, a dozen attacks, and no extra money moved.
The limit I'd call out myself: the receiver can't verify funds offline. That's why real offline UPI uses a pre-funded wallet."

---

## If something goes wrong

| Symptom | Fix |
|---|---|
| Registration fails | Click *Forget this key*, then register again (server data was reset). |
| `429` responses | Rate limit (120/min per IP). Wait a minute, and don't run the ×20 storm repeatedly. |
| Packet never settles | Check TTL: at TTL 2 it can't reach a phone that gets internet. Use TTL 5. |
| Attack buttons are disabled | Send a payment first (attacks need a target payment), or the button is disabled for that target. Hover it to see why. |
| Backend not reachable | The Vite proxy needs the backend on `localhost:8080`. |

## Likely questions

- **"Why not just let the receiver check the balance?"** They're offline too. That's the core limit of the idea.
- **"Why a signature if it's encrypted?"** Encryption hides the payment. It doesn't prove who made it. Anyone can encrypt to the public key.
- **"What if the server restarts?"** Keys persist in `data/keys`, the ledger is in the database, and the unique constraints still reject replays.
- **"Is this UPI?"** No. It's a model of deferred settlement over an untrusted mesh. See the README's limits.
