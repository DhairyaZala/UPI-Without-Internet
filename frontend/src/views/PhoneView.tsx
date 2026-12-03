import { useState } from 'react';
import { b64ToBytes } from '../lib/b64';
import {
  buildPayment,
  generateIdentity,
  registerIdentity,
  resetIdentity,
  sendIntoMesh,
} from '../lib/actions';
import { fmtINR, nameOf } from '../lib/fmt';
import { NODE_DEFS } from '../lib/mesh';
import { canonicalString } from '../lib/packet';
import { DEFAULT_VPAS, setState, useStore } from '../lib/store';

export function PhoneView() {
  const s = useStore();
  const vpas = s.accounts.length ? s.accounts.map((a) => a.vpa) : DEFAULT_VPAS;
  const vpa = s.selectedVpa;
  const id = s.identities[vpa];
  const account = s.accounts.find((a) => a.vpa === vpa);

  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [receiverPick, setReceiverPick] = useState('');
  const [amount, setAmount] = useState('250');
  const [ttl, setTtl] = useState(5);
  const [startNode, setStartNode] = useState('alice');

  const receiver = receiverPick && receiverPick !== vpa ? receiverPick : (vpas.find((v) => v !== vpa) ?? '');
  const latest = s.outbox.find((e) => e.senderVpa === vpa);

  async function run(label: string, fn: () => Promise<void>) {
    setBusy(label);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const step1Done = !!id;
  const step2Done = !!id?.registered;

  return (
    <div className="phone-layout">
      <section className="phone-col" aria-label="This browser as a phone">
        <div className="identity-tabs" role="tablist" aria-label="Whose phone is this?">
          {vpas.map((v) => (
            <button
              key={v}
              role="tab"
              aria-selected={v === vpa}
              className={`id-tab${v === vpa ? ' active' : ''}`}
              onClick={() => {
                setState({ selectedVpa: v });
                setError(null);
              }}
            >
              {nameOf(v)}
              {s.identities[v]?.registered && <span className="dot-ok" title="Device registered" />}
            </button>
          ))}
        </div>

        <div className="phone">
          <div className="phone-status">
            <strong>{vpa}</strong>
            <span>{account ? fmtINR(account.balance) : '–'}</span>
          </div>

          <ol className="steps">
            <li className={`step${step1Done ? ' done' : ''}`}>
              <h3>Create this phone’s signing key</h3>
              {!id ? (
                <>
                  <p>Makes an ECDSA P-256 key pair with WebCrypto. The private key can sign but can’t be read back out.</p>
                  <button
                    className="btn primary"
                    disabled={!!busy}
                    onClick={() => run('keys', () => generateIdentity(vpa))}
                  >
                    {busy === 'keys' ? 'Generating…' : 'Generate key pair'}
                  </button>
                </>
              ) : (
                <dl className="kv">
                  <dt>Device ID</dt>
                  <dd className="mono">{id.deviceId}</dd>
                  <dt>Public key</dt>
                  <dd className="mono">{id.fingerprint}</dd>
                </dl>
              )}
            </li>

            <li className={`step${step2Done ? ' done' : ''}${!step1Done ? ' locked' : ''}`}>
              <h3>Register the device (needs internet, once)</h3>
              {id && !id.registered && (
                <>
                  <p>
                    Sends the public key to the server. In this demo a one-time enrollment code stands in for the
                    bank’s login or OTP.
                  </p>
                  <button
                    className="btn primary"
                    disabled={!!busy}
                    onClick={() => run('register', () => registerIdentity(vpa))}
                  >
                    {busy === 'register' ? 'Registering…' : 'Register device'}
                  </button>
                </>
              )}
              {id?.registered && <p>The server now accepts payments signed by this device for {vpa}.</p>}
              {id && (
                <button
                  className="btn link"
                  disabled={!!busy}
                  onClick={() => run('reset', () => resetIdentity(vpa))}
                >
                  Forget this key
                </button>
              )}
            </li>

            <li className={`step${latest ? ' done' : ''}${!step2Done ? ' locked' : ''}`}>
              <h3>Sign and encrypt a payment (works offline)</h3>
              <div className="form">
                <label>
                  Pay to
                  <select value={receiver} onChange={(e) => setReceiverPick(e.target.value)} disabled={!step2Done}>
                    {vpas
                      .filter((v) => v !== vpa)
                      .map((v) => (
                        <option key={v} value={v}>
                          {v}
                        </option>
                      ))}
                  </select>
                </label>
                <label>
                  Amount (₹)
                  <input
                    inputMode="decimal"
                    value={amount}
                    onChange={(e) => setAmount(e.target.value)}
                    disabled={!step2Done}
                  />
                </label>
                <label>
                  Hops allowed (TTL)
                  <select value={ttl} onChange={(e) => setTtl(Number(e.target.value))} disabled={!step2Done}>
                    {[1, 2, 3, 4, 5, 6, 8].map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <button
                className="btn primary"
                disabled={!step2Done || !!busy}
                onClick={() =>
                  run('build', async () => {
                    await buildPayment({ vpa, receiverVpa: receiver, amount, ttl });
                  })
                }
              >
                {busy === 'build' ? 'Signing…' : 'Sign and encrypt'}
              </button>
              <p className="hint">
                {s.serverKey
                  ? `Encrypts to server key ${s.serverKey.keyId} (cached on this phone).`
                  : 'No server key cached yet. It is fetched when the API is reachable.'}
              </p>
            </li>

            <li className={`step${latest?.injectedAt ? ' done' : ''}${!latest ? ' locked' : ''}`}>
              <h3>Hand it to a nearby phone</h3>
              <div className="form">
                <label>
                  Nearest phone
                  <select value={startNode} onChange={(e) => setStartNode(e.target.value)} disabled={!latest}>
                    {NODE_DEFS.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="row">
                <button
                  className="btn primary"
                  disabled={!latest}
                  onClick={() => latest && sendIntoMesh(latest.id, startNode)}
                >
                  Send into the mesh
                </button>
                {latest?.injectedAt && (
                  <button className="btn" onClick={() => setState({ view: 'mesh' })}>
                    Open mesh
                  </button>
                )}
              </div>
              {latest?.injectedAt && (
                <p className="hint">
                  Handed to {NODE_DEFS.find((n) => n.id === latest.injectedAt)?.label}. Gossip it on the Mesh tab.
                </p>
              )}
            </li>
          </ol>

          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
        </div>
      </section>

      <section className="inspector" aria-label="Packet inspector">
        <h2>What goes over the air</h2>
        {!latest ? (
          <p className="empty">Sign a payment to see exactly what travels through the mesh.</p>
        ) : (
          <>
            <div className="card">
              <h3>The phone signed this text</h3>
              <pre className="mono block">{canonicalString(latest.instruction)}</pre>
              <p className="hint">
                {fmtINR(Number(latest.amount))} from {nameOf(latest.senderVpa)} to {nameOf(latest.receiverVpa)}. The
                nonce makes this payment unique, so signing the same text twice is not possible by accident.
              </p>
              <h3>Signature</h3>
              <pre className="mono block wrap">{latest.instruction.signature}</pre>
              <p className="hint">64 bytes, raw r‖s. The server verifies it as ECDSA P-256 / SHA-256 in P1363 format.</p>
            </div>

            <div className="card">
              <h3>What every relay phone can read</h3>
              <dl className="kv wide">
                <dt>packetId</dt>
                <dd className="mono">{latest.packet.packetId}</dd>
                <dt>ttl</dt>
                <dd className="mono">{latest.packet.ttl}</dd>
                <dt>keyId</dt>
                <dd className="mono">{latest.packet.keyId}</dd>
                <dt>ciphertext</dt>
                <dd className="mono wrap">
                  {latest.packet.ciphertext.slice(0, 72)}…
                  <span className="muted"> {b64ToBytes(latest.packet.ciphertext).length} bytes</span>
                </dd>
              </dl>
              <p className="hint">
                The payload is AES-256-GCM encrypted, and the AES key is wrapped with the server’s RSA key. Relays can
                carry the packet but can’t read or change what’s inside.
              </p>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
