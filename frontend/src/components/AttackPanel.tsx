import { useEffect, useState } from 'react';
import { runAttack, runStorm } from '../lib/actions';
import type { AttackOutcome } from '../lib/actions';
import { ATTACKS } from '../lib/attacks';
import type { AttackDef } from '../lib/attacks';
import { nameOf } from '../lib/fmt';
import { useStore } from '../lib/store';
import { Badge } from './Badge';

const GROUPS: AttackDef['group'][] = ['Duplicates', 'Tampering', 'Forgery and policy'];

export function AttackPanel() {
  const s = useStore();
  const [target, setTarget] = useState<string>('');
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [last, setLast] = useState<AttackOutcome | null>(null);

  // Follow the newest payment unless the person picked another one that still exists.
  useEffect(() => {
    if (!s.outbox.some((e) => e.id === target)) setTarget(s.outbox[0]?.id ?? '');
  }, [s.outbox, target]);

  const entry = s.outbox.find((e) => e.id === target);

  async function fire(id: string, fn: () => Promise<AttackOutcome>) {
    setBusy(id);
    setError(null);
    try {
      setLast(await fn());
    } catch (e) {
      setLast(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  function disabledReason(a: AttackDef): string | null {
    if (!entry) return 'Needs a payment from the Phone tab';
    if (a.needsRecorded && !entry.recorded) return 'Deliver this payment to the server first';
    if (a.needsPrivateKey && !s.identities[entry.senderVpa]) return 'Needs the sender’s key in this browser';
    return null;
  }

  return (
    <section className="card attack" aria-label="Attack panel">
      <h2>Attack panel</h2>
      <p className="hint">
        Every button crafts a packet the way an attacker or a faulty relay could, and uploads it. The badge shows what
        the server did.
      </p>

      <label className="target">
        Target payment
        <select value={target} onChange={(e) => setTarget(e.target.value)} disabled={s.outbox.length === 0}>
          {s.outbox.length === 0 && <option value="">No payments yet</option>}
          {s.outbox.map((e) => (
            <option key={e.id} value={e.id}>
              {nameOf(e.senderVpa)} → {nameOf(e.receiverVpa)} · ₹{e.amount} · {e.id.slice(0, 6)}
              {e.recorded ? ` · ${e.recorded.toLowerCase()}` : ' · not delivered'}
            </option>
          ))}
        </select>
      </label>

      {GROUPS.map((g) => (
        <div key={g} className="attack-group">
          <h3>{g}</h3>
          <div className="attack-list">
            {ATTACKS.filter((a) => a.group === g).map((a) => {
              const why = disabledReason(a);
              return (
                <button
                  key={a.id}
                  className="attack-btn"
                  disabled={!!why || !!busy}
                  title={why ?? undefined}
                  onClick={() => fire(a.id, () => runAttack(a.id, target))}
                >
                  <span className="attack-title">{busy === a.id ? 'Sending…' : a.title}</span>
                  <span className="attack-blurb">{why ?? a.blurb}</span>
                  <span className="attack-expect">
                    Expect <Badge outcome={a.expect.outcome} />
                    {a.expect.reason && <span className="mono"> {a.expect.reason}</span>}
                  </span>
                </button>
              );
            })}
            {g === 'Duplicates' && (
              <button
                className="attack-btn"
                disabled={!entry || !!busy}
                title={!entry ? 'Needs a payment from the Phone tab' : undefined}
                onClick={() => fire('storm', () => runStorm(target, 20))}
              >
                <span className="attack-title">{busy === 'storm' ? 'Sending…' : 'Duplicate storm ×20'}</span>
                <span className="attack-blurb">
                  20 bridges upload the same packet at the same instant.
                </span>
                <span className="attack-expect">
                  Expect at most one <Badge outcome="SETTLED" />
                </span>
              </button>
            )}
          </div>
        </div>
      ))}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {last && <Result result={last} />}
    </section>
  );
}

function Result({ result }: { result: AttackOutcome }) {
  if (result.events.length === 1) {
    const e = result.events[0];
    const a = e.attack;
    return (
      <div className={`result-card ${a?.met ? 'pass' : 'fail'}`} role="status">
        <strong>{result.title}</strong>
        <span>
          Server said <Badge outcome={e.outcome} />
          {e.reason && <span className="mono"> {e.reason}</span>}
        </span>
        <span className="verdict">
          {a?.met
            ? 'As expected.'
            : `Not what was expected (${a?.expectOutcome}${a?.expectReason ? ` / ${a.expectReason}` : ''}).`}
        </span>
      </div>
    );
  }

  const tally = new Map<string, number>();
  for (const e of result.events) tally.set(e.outcome, (tally.get(e.outcome) ?? 0) + 1);
  const settled = tally.get('SETTLED') ?? 0;
  return (
    <div className={`result-card ${settled <= 1 ? 'pass' : 'fail'}`} role="status">
      <strong>{result.title}</strong>
      <span className="tally">
        {Array.from(tally.entries()).map(([o, n]) => (
          <span key={o}>
            {n} × <Badge outcome={o as never} />
          </span>
        ))}
      </span>
      <span className="verdict">
        {settled <= 1 ? 'The payment was applied at most once.' : 'More than one copy settled. That is a bug.'}
      </span>
    </div>
  );
}
