import { useEffect, useState } from 'react';
import { gossipStep, resetMesh, setAllInternet, toggleInternet } from '../lib/actions';
import { EDGES, NODE_DEFS, SERVER_POS, positionOf } from '../lib/mesh';
import type { Flight, MeshNode } from '../lib/mesh';
import { outcomeText } from '../components/Badge';
import { setState, useStore, getState } from '../lib/store';

const clamp01 = (n: number) => Math.max(0, Math.min(1, n));
const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);

function useFrameClock(active: boolean): number {
  const [now, setNow] = useState(() => performance.now());
  useEffect(() => {
    if (!active) return;
    let raf = 0;
    const loop = () => {
      setNow(performance.now());
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [active]);
  return now;
}

function flightPos(f: Flight, now: number) {
  const a = positionOf(f.from);
  const b = positionOf(f.to);
  const t = f.duration === 0 ? 1 : ease(clamp01((now - f.startedAt) / f.duration));
  return { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t };
}

export function MeshView() {
  const s = useStore();
  const nodes = Object.values(s.nodes);
  const hopFlying = s.flights.some((f) => f.kind === 'hop');
  const now = useFrameClock(s.flights.length > 0);
  const [auto, setAuto] = useState(false);

  useEffect(() => {
    if (!auto) return;
    const t = setInterval(() => {
      if (getState().flights.some((f) => f.kind === 'hop')) return;
      if (gossipStep() === 0) setAuto(false);
    }, 250);
    return () => clearInterval(t);
  }, [auto]);

  // Distinct packets currently anywhere in the mesh
  const packetIds = Array.from(new Set(nodes.flatMap((n) => Object.keys(n.packets))));
  const online = nodes.filter((n) => n.hasInternet).length;

  return (
    <div className="mesh-layout">
      <section className="mesh-stage" aria-label="Phones in Bluetooth range of each other">
        <svg viewBox="0 0 760 380" className="mesh-svg" role="img" aria-label="Mesh of phones and the bank server">
          {EDGES.map(([a, b]) => {
            const pa = positionOf(a);
            const pb = positionOf(b);
            return <line key={`${a}-${b}`} className="edge" x1={pa.x} y1={pa.y} x2={pb.x} y2={pb.y} />;
          })}

          {nodes
            .filter((n) => n.hasInternet)
            .map((n) => (
              <line
                key={`up-${n.id}`}
                className="uplink"
                x1={n.x}
                y1={n.y}
                x2={SERVER_POS.x}
                y2={SERVER_POS.y}
              />
            ))}

          <g transform={`translate(${SERVER_POS.x} ${SERVER_POS.y})`}>
            <rect className="server-box" x={-46} y={-46} width={92} height={92} rx={10} />
            <rect className="server-rack" x={-28} y={-28} width={56} height={14} rx={3} />
            <rect className="server-rack" x={-28} y={-7} width={56} height={14} rx={3} />
            <rect className="server-rack" x={-28} y={14} width={56} height={14} rx={3} />
            <text className="node-label" y={66} textAnchor="middle">
              Bank server
            </text>
          </g>

          {nodes.map((n) => (
            <NodeShape key={n.id} node={n} />
          ))}

          {s.flights.map((f) => {
            const p = flightPos(f, now);
            return (
              <g key={f.id} className={`flight ${f.kind}`} transform={`translate(${p.x} ${p.y})`} pointerEvents="none">
                <circle r={11} />
                <text textAnchor="middle" dy="0.35em">
                  {f.kind === 'hop' ? f.ttl : '↑'}
                </text>
              </g>
            );
          })}
        </svg>
        <p className="stage-hint">
          Click a phone to give it internet. A phone with internet uploads whatever it holds. Orange chips are packet
          copies; the number is the TTL left.
        </p>
      </section>

      <aside className="mesh-side">
        <div className="card">
          <h2>Mesh controls</h2>
          <div className="stack">
            <button className="btn primary" disabled={hopFlying || auto} onClick={() => gossipStep()}>
              Gossip one hop
            </button>
            <label className="check">
              <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
              Keep gossiping until nothing moves
            </label>
            <button className="btn" onClick={() => setAllInternet(true)}>
              Everyone gets internet
            </button>
            <button className="btn" onClick={() => setAllInternet(false)} disabled={online === 0}>
              Everyone offline
            </button>
            <button className="btn link" onClick={() => resetMesh()}>
              Clear the mesh
            </button>
          </div>
        </div>

        <div className="card">
          <h3>How packets move</h3>
          <ul className="plain">
            <li>Each hop copies the packet to every phone in range that doesn’t have it and lowers its TTL by 1.</li>
            <li>At TTL 0 a phone keeps the packet but won’t pass it on.</li>
            <li>Several phones can upload the same packet at once. The server settles it exactly once.</li>
          </ul>
        </div>

        <div className="card">
          <h3>In the mesh now</h3>
          {packetIds.length === 0 ? (
            <p className="empty">
              Nothing yet.{' '}
              <button className="btn link inline" onClick={() => setState({ view: 'phone' })}>
                Sign a payment on the Phone tab
              </button>{' '}
              and send it in.
            </p>
          ) : (
            <ul className="plain">
              {packetIds.map((pid) => {
                const holders = nodes.filter((n) => n.packets[pid]);
                const entry = s.outbox.find((e) => e.id === pid);
                return (
                  <li key={pid}>
                    <span className="mono">{pid.slice(0, 8)}</span>
                    {entry && ` · ${entry.senderVpa.split('@')[0]} → ${entry.receiverVpa.split('@')[0]}`}
                    <br />
                    <span className="muted">
                      held by {holders.length} of {NODE_DEFS.length} phones
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </aside>
    </div>
  );
}

function NodeShape({ node }: { node: MeshNode }) {
  const ids = Object.keys(node.packets);
  const shown = ids.slice(0, 3);
  const label = NODE_DEFS.find((d) => d.id === node.id)?.label ?? node.id;
  return (
    <g
      className={`node${node.hasInternet ? ' online' : ''}`}
      transform={`translate(${node.x} ${node.y})`}
      role="button"
      tabIndex={0}
      aria-pressed={node.hasInternet}
      aria-label={`${label}, ${node.hasInternet ? 'has internet' : 'offline'}, holding ${ids.length} packets. Press to toggle internet.`}
      onClick={() => toggleInternet(node.id)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          toggleInternet(node.id);
        }
      }}
    >
      <circle className="node-ring" r={30} />
      <rect className="phone-body" x={-9} y={-15} width={18} height={30} rx={4} />
      <rect className="phone-screen" x={-6} y={-11} width={12} height={19} rx={1.5} />
      <text className="node-label" y={50} textAnchor="middle">
        {label}
      </text>
      {node.hasInternet && (
        <g transform="translate(22 -26)">
          <rect className="net-tag" x={-14} y={-9} width={28} height={18} rx={9} />
          <text className="net-tag-text" textAnchor="middle" dy="0.35em">
            4G
          </text>
        </g>
      )}
      {shown.map((pid, i) => {
        const pkt = node.packets[pid];
        return (
          <g key={pid} transform={`translate(0 ${68 + i * 21})`}>
            <rect className={`chip${pkt.ttl === 0 ? ' dead' : ''}`} x={-34} y={-9} width={68} height={18} rx={4} />
            <text className="chip-text" textAnchor="middle" dy="0.35em">
              {pid.slice(0, 4)} · TTL {pkt.ttl}
            </text>
          </g>
        );
      })}
      {ids.length > shown.length && (
        <text className="node-sub" y={68 + shown.length * 21 + 4} textAnchor="middle">
          +{ids.length - shown.length} more
        </text>
      )}
      {node.lastResult && (
        <g className={`result o-${node.lastResult.outcome}`} transform="translate(0 -48)">
          <rect x={-42} y={-10} width={84} height={20} rx={10} />
          <text textAnchor="middle" dy="0.35em">
            {outcomeText(node.lastResult.outcome)}
          </text>
        </g>
      )}
    </g>
  );
}
