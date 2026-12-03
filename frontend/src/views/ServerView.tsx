import { AttackPanel } from '../components/AttackPanel';
import { Badge } from '../components/Badge';
import { clock, fmtINR, nameOf, shortHash } from '../lib/fmt';
import { useStore } from '../lib/store';

export function ServerView() {
  const s = useStore();

  return (
    <div className="server-layout">
      <section className="balances" aria-label="Account balances">
        {s.accounts.length === 0 && <p className="empty">No accounts yet. Start the API to load them.</p>}
        {s.accounts.map((a) => {
          const delta = a.balance - (s.baseline[a.vpa] ?? a.balance);
          return (
            <div key={a.vpa} className="balance">
              <span className="balance-name">{a.holderName}</span>
              <span className="balance-vpa mono">{a.vpa}</span>
              <span className="balance-amt">{fmtINR(a.balance)}</span>
              <span className={`delta${delta > 0 ? ' up' : delta < 0 ? ' down' : ''}`}>
                {delta === 0 ? 'no change this session' : `${delta > 0 ? '+' : '−'}${fmtINR(Math.abs(delta))} this session`}
              </span>
            </div>
          );
        })}
      </section>

      <div className="server-cols">
        <div className="server-main">
          <section className="card" aria-label="Upload log">
            <h2>Bridge uploads</h2>
            <p className="hint">
              Everything this browser has sent to <span className="mono">/api/bridge/ingest</span>, newest first.
              Duplicates and invalid packets never reach the ledger, so they show up only here.
            </p>
            {s.log.length === 0 ? (
              <p className="empty">Nothing uploaded yet. Give a phone internet on the Mesh tab, or use an attack.</p>
            ) : (
              <div className="table-wrap">
                <table className="log">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Result</th>
                      <th>Details</th>
                      <th>From</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.log.slice(0, 60).map((e) => (
                      <tr key={e.seq}>
                        <td className="mono nowrap">{clock(e.at)}</td>
                        <td className="nowrap">
                          <Badge outcome={e.outcome} />
                        </td>
                        <td>
                          {e.attack && (
                            <span className={`tag ${e.attack.met === false ? 'bad' : ''}`}>
                              {e.attack.title}
                              {e.attack.met === true && ' ✓'}
                              {e.attack.met === false && ' ✗'}
                            </span>
                          )}
                          {e.summary && <span> {e.summary}</span>}
                          {e.reason && <span className="mono reason"> {e.reason}</span>}
                          {e.txId != null && e.txId >= 0 && <span className="muted"> tx #{e.txId}</span>}
                          <br />
                          <span className="mono muted">{shortHash(e.hash)}</span>
                        </td>
                        <td className="mono nowrap">
                          {e.via}
                          {e.source === 'mesh' && <span className="muted"> · {e.hops} hops</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card" aria-label="Database ledger">
            <h2>Recorded in the database</h2>
            <p className="hint">Latest 20 rows the server wrote. A payment is either settled or rejected, never both.</p>
            {s.transactions.length === 0 ? (
              <p className="empty">The ledger is empty.</p>
            ) : (
              <div className="table-wrap">
                <table className="log">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Status</th>
                      <th>Payment</th>
                      <th>Hops</th>
                      <th>Settled</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.transactions.map((t) => (
                      <tr key={t.id}>
                        <td className="mono">{t.id}</td>
                        <td>
                          <Badge outcome={t.status} />
                        </td>
                        <td>
                          {nameOf(t.senderVpa)} → {nameOf(t.receiverVpa)} · {fmtINR(t.amount)}
                          <br />
                          <span className="mono muted">nonce {t.nonce.slice(0, 8)}</span>
                        </td>
                        <td className="mono">{t.hopCount}</td>
                        <td className="mono nowrap">{clock(new Date(t.settledAt).getTime())}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>

        <AttackPanel />
      </div>
    </div>
  );
}
