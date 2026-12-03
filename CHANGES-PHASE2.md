# Phase 2 - React frontend

New folder `frontend/` (Vite + React + TypeScript). No backend code changed.

- Phone view: WebCrypto ECDSA P-256 key (non-extractable, IndexedDB), device registration, signing and
  RSA-OAEP / AES-GCM encryption in the browser.
- Mesh view: client-side mesh of 6 phones, hop-by-hop animation, TTL, click-to-toggle internet with automatic upload.
- Server view: balances, upload log with SETTLED / REJECTED / DUPLICATE / INVALID badges, database ledger,
  attack panel (replay, re-encrypt, flip trailing bits, tamper, change amount, forge, impersonate, stale, over limit, storm x20).
- `npm run test:interop` checks browser output against Java JCA; `npm run test:smoke` checks gossip and attack builders.

Not verified here: `npm install`, `vite build`, and running in a real browser (the sandbox has no network).
