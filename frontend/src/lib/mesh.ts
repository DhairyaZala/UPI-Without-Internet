import type { MeshPacket } from './packet';
import type { Outcome } from './api';

/** Where things sit in the SVG (viewBox 0 0 760 380). */
export const SERVER_POS = { x: 690, y: 190 };

export interface NodeDef {
  id: string;
  label: string;
  x: number;
  y: number;
}

// A small basement: Alice is at one end, strangers relay, two of them could walk outside.
export const NODE_DEFS: NodeDef[] = [
  { id: 'alice', label: "Alice's phone", x: 70, y: 190 },
  { id: 's1', label: 'Stranger 1', x: 200, y: 80 },
  { id: 's2', label: 'Stranger 2', x: 200, y: 300 },
  { id: 's3', label: 'Stranger 3', x: 360, y: 190 },
  { id: 's4', label: 'Stranger 4', x: 520, y: 85 },
  { id: 's5', label: 'Stranger 5', x: 520, y: 295 },
];

/** Who is in Bluetooth range of whom. */
export const EDGES: [string, string][] = [
  ['alice', 's1'],
  ['alice', 's2'],
  ['s1', 's3'],
  ['s2', 's3'],
  ['s3', 's4'],
  ['s3', 's5'],
  ['s4', 's5'],
];

export interface MeshNode extends NodeDef {
  hasInternet: boolean;
  packets: Record<string, MeshPacket>;
  lastResult?: { outcome: Outcome; at: number };
}

export interface Flight {
  id: number;
  kind: 'hop' | 'upload';
  from: string;
  to: string; // node id, or 'server' for uploads
  packetId: string;
  ttl: number; // TTL carried by this copy
  startedAt: number;
  duration: number;
}

export type NodeMap = Record<string, MeshNode>;

export function initialNodes(): NodeMap {
  const out: NodeMap = {};
  for (const d of NODE_DEFS) out[d.id] = { ...d, hasInternet: false, packets: {} };
  return out;
}

export function neighbours(id: string): string[] {
  return EDGES.flatMap(([a, b]) => (a === id ? [b] : b === id ? [a] : []));
}

export interface PlannedHop {
  from: string;
  to: string;
  copy: MeshPacket;
}

/**
 * One round of gossip. Every phone offers every packet it holds (with TTL > 0) to each phone in
 * range that has not got it. The receiver's copy has TTL - 1. If two phones could hand the same
 * packet to the same target in this round, the copy with more TTL left wins (the other would
 * just be a duplicate transfer that the receiver ignores).
 *
 * `inFlight` holds "to:packetId" keys for hops still animating, so a second click does not
 * start duplicates.
 */
export function planGossip(nodes: NodeMap, inFlight: Set<string>): PlannedHop[] {
  const candidates: PlannedHop[] = [];
  for (const node of Object.values(nodes)) {
    for (const pkt of Object.values(node.packets)) {
      if (pkt.ttl <= 0) continue;
      for (const nb of neighbours(node.id)) {
        if (nodes[nb].packets[pkt.packetId]) continue;
        candidates.push({ from: node.id, to: nb, copy: { ...pkt, ttl: pkt.ttl - 1 } });
      }
    }
  }
  candidates.sort((a, b) => b.copy.ttl - a.copy.ttl);

  const claimed = new Set(inFlight);
  const plan: PlannedHop[] = [];
  for (const c of candidates) {
    const key = `${c.to}:${c.copy.packetId}`;
    if (claimed.has(key)) continue;
    claimed.add(key);
    plan.push(c);
  }
  return plan;
}

export function positionOf(id: string): { x: number; y: number } {
  if (id === 'server') return SERVER_POS;
  const d = NODE_DEFS.find((n) => n.id === id);
  return d ? { x: d.x, y: d.y } : { x: 0, y: 0 };
}
