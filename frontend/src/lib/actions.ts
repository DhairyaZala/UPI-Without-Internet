import { api } from './api';
import type { Outcome } from './api';
import { ATTACKS } from './attacks';
import type { OutboxEntry } from './attacks';
import { initialNodes, planGossip } from './mesh';
import type { Flight, MeshNode } from './mesh';
import { encryptInstruction, newNonce, normalizeAmount, signInstruction } from './packet';
import type { MeshPacket, ServerKey } from './packet';
import { deleteIdentity, loadIdentity, saveIdentity } from './keystore';
import type { StoredIdentity } from './keystore';
import {
  exportPublicKeyB64,
  fingerprint,
  generateDeviceKeyPair,
  importServerPublicKey,
} from './webcrypto';
import { DEFAULT_VPAS, getState, setState } from './store';
import type { Identity, IngestEvent } from './store';

const reducedMotion = () =>
  typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
const HOP_MS = () => (reducedMotion() ? 0 : 750);
const UPLOAD_MS = () => (reducedMotion() ? 0 : 850);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let seq = 0;
let flightSeq = 0;
let meshEpoch = 0;

// ------------------------------------------------------------------ server data

let refreshing = false;
let refreshAgain = false;

export async function refreshServer(): Promise<void> {
  if (refreshing) {
    refreshAgain = true;
    return;
  }
  refreshing = true;
  try {
    do {
      refreshAgain = false;
      const [accounts, transactions] = await Promise.all([api.accounts(), api.transactions()]);
      setState((s) => {
        const baseline = { ...s.baseline };
        for (const a of accounts) if (baseline[a.vpa] === undefined) baseline[a.vpa] = a.balance;
        return { accounts, transactions, baseline, apiOk: true, apiError: undefined };
      });
    } while (refreshAgain);
  } catch (e) {
    setState({ apiOk: false, apiError: e instanceof Error ? e.message : 'API unreachable' });
  } finally {
    refreshing = false;
  }
}

/** Uses the cached key when the server is unreachable - which is the point of "offline". */
export async function ensureServerKey(): Promise<ServerKey> {
  const cached = getState().serverKey;
  try {
    const fresh = await api.serverKey();
    if (cached && cached.keyId === fresh.keyId) return cached;
    const key: ServerKey = {
      keyId: fresh.keyId,
      publicKeyB64: fresh.publicKey,
      key: await importServerPublicKey(fresh.publicKey),
    };
    setState({ serverKey: key });
    return key;
  } catch (e) {
    if (cached) return cached;
    throw e;
  }
}

let started = false;
export async function initApp(): Promise<void> {
  if (started) return;
  started = true;
  await refreshServer();
  const vpas = getState().accounts.length ? getState().accounts.map((a) => a.vpa) : DEFAULT_VPAS;
  const identities: Record<string, Identity | undefined> = {};
  for (const vpa of vpas) {
    const rec = await loadIdentity(vpa);
    if (rec) identities[vpa] = await toIdentity(rec);
  }
  setState({ identities, selectedVpa: vpas[0] });
  void ensureServerKey().catch(() => undefined);
  setInterval(() => void refreshServer(), 4000);
}

// ---------------------------------------------------------------------- identities

async function toIdentity(rec: StoredIdentity): Promise<Identity> {
  return {
    vpa: rec.vpa,
    deviceId: rec.deviceId,
    publicKeyB64: rec.publicKeyB64,
    fingerprint: await fingerprint(rec.publicKeyB64),
    privateKey: rec.privateKey,
    registered: rec.registered,
  };
}

function putIdentity(id: Identity | undefined, vpa: string): void {
  setState((s) => ({ identities: { ...s.identities, [vpa]: id } }));
}

export async function generateIdentity(vpa: string): Promise<void> {
  const kp = await generateDeviceKeyPair();
  const rand = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(3)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');
  const rec: StoredIdentity = {
    vpa,
    deviceId: `web-${vpa.split('@')[0]}-${rand}`,
    publicKeyB64: await exportPublicKeyB64(kp.publicKey),
    privateKey: kp.privateKey,
    registered: false,
    createdAt: Date.now(),
  };
  await saveIdentity(rec);
  putIdentity(await toIdentity(rec), vpa);
}

/** Online-time enrolment. Throws ApiError with the server's reason on failure. */
export async function registerIdentity(vpa: string): Promise<void> {
  const id = getState().identities[vpa];
  if (!id) throw new Error('Generate a key pair first.');
  const { enrollmentCode } = await api.enrollmentCode(vpa);
  await api.registerDevice({ deviceId: id.deviceId, vpa, publicKey: id.publicKeyB64, enrollmentCode });
  const rec = await loadIdentity(vpa);
  if (rec) await saveIdentity({ ...rec, registered: true });
  putIdentity({ ...id, registered: true }, vpa);
  void ensureServerKey().catch(() => undefined);
}

export async function resetIdentity(vpa: string): Promise<void> {
  await deleteIdentity(vpa);
  putIdentity(undefined, vpa);
}

// ------------------------------------------------------------------ building payments

export async function buildPayment(input: {
  vpa: string;
  receiverVpa: string;
  amount: string;
  ttl: number;
}): Promise<OutboxEntry> {
  const id = getState().identities[input.vpa];
  if (!id || !id.registered) throw new Error('This phone is not registered yet.');
  const amount = normalizeAmount(input.amount);
  const server = await ensureServerKey();

  const instruction = await signInstruction(id.privateKey, {
    senderVpa: input.vpa,
    receiverVpa: input.receiverVpa,
    amount,
    nonce: newNonce(),
    signedAt: Date.now(),
    deviceId: id.deviceId,
  });
  const packet = await encryptInstruction(instruction, server, input.ttl);
  const entry: OutboxEntry = {
    id: packet.packetId,
    createdAt: Date.now(),
    senderVpa: input.vpa,
    receiverVpa: input.receiverVpa,
    amount,
    deviceId: id.deviceId,
    instruction,
    packet,
  };
  setState((s) => ({ outbox: [entry, ...s.outbox] }));
  return entry;
}

/** Hands the packet to a phone in the mesh. If that phone already has internet it uploads at once. */
export function sendIntoMesh(entryId: string, nodeId: string): void {
  const entry = getState().outbox.find((e) => e.id === entryId);
  if (!entry) return;
  setState((s) => {
    const node = s.nodes[nodeId];
    return {
      nodes: {
        ...s.nodes,
        [nodeId]: { ...node, packets: { ...node.packets, [entry.packet.packetId]: { ...entry.packet } } },
      },
      outbox: s.outbox.map((e) => (e.id === entryId ? { ...e, injectedAt: nodeId } : e)),
    };
  });
  if (getState().nodes[nodeId].hasInternet) void uploadPackets(nodeId, [entry.packet.packetId]);
}

// -------------------------------------------------------------------------- ingest

async function submit(
  packet: MeshPacket,
  via: string,
  hops: number,
  meta: { source: IngestEvent['source']; attack?: { title: string; expect?: { outcome: Outcome; reason?: string } }; summary?: string },
): Promise<IngestEvent> {
  const result = await api.ingest(packet, via, hops);
  const entry = getState().outbox.find((e) => e.id === packet.packetId);
  const event: IngestEvent = {
    seq: ++seq,
    at: Date.now(),
    source: meta.source,
    via,
    packetId: packet.packetId,
    hash: result.packetHash && result.packetHash !== '?' ? result.packetHash : undefined,
    outcome: result.outcome,
    reason: result.reason,
    txId: result.transactionId,
    hops,
    summary: meta.summary ?? (entry ? `${entry.senderVpa} → ${entry.receiverVpa}` : undefined),
    attack: meta.attack && {
      title: meta.attack.title,
      expectOutcome: meta.attack.expect?.outcome,
      expectReason: meta.attack.expect?.reason,
      met:
        meta.attack.expect &&
        result.outcome === meta.attack.expect.outcome &&
        (!meta.attack.expect.reason || result.reason === meta.attack.expect.reason),
    },
  };
  setState((s) => ({
    log: [event, ...s.log].slice(0, 200),
    outbox:
      meta.source === 'mesh' && (event.outcome === 'SETTLED' || event.outcome === 'REJECTED')
        ? s.outbox.map((e) => (e.id === packet.packetId ? { ...e, recorded: event.outcome } : e))
        : s.outbox,
  }));
  void refreshServer();
  return event;
}

const RETRYABLE: Outcome[] = ['RETRY_LATER', 'NETWORK_ERROR', 'RATE_LIMITED'];
const uploading = new Set<string>();

/** A phone with internet uploads what it holds. Several phones doing this at once is the duplicate storm. */
export async function uploadPackets(nodeId: string, packetIds: string[]): Promise<void> {
  const epoch = meshEpoch;
  const jobs = packetIds.map(async (pid) => {
    const key = `${nodeId}:${pid}`;
    const pkt = getState().nodes[nodeId]?.packets[pid];
    if (!pkt || uploading.has(key)) return;
    uploading.add(key);

    const flight: Flight = {
      id: ++flightSeq,
      kind: 'upload',
      from: nodeId,
      to: 'server',
      packetId: pid,
      ttl: pkt.ttl,
      startedAt: performance.now(),
      duration: UPLOAD_MS(),
    };
    setState((s) => ({ flights: [...s.flights, flight] }));

    const [event] = await Promise.all([
      submit(pkt, nodeId, Math.max(0, pkt.initialTtl - pkt.ttl), { source: 'mesh' }),
      sleep(flight.duration),
    ]);
    uploading.delete(key);
    if (epoch !== meshEpoch) return;

    const done = !RETRYABLE.includes(event.outcome);
    const at = Date.now();
    setState((s) => {
      const node = s.nodes[nodeId];
      const packets = { ...node.packets };
      if (done) delete packets[pid];
      const next: MeshNode = { ...node, packets, lastResult: { outcome: event.outcome, at } };
      return { nodes: { ...s.nodes, [nodeId]: next }, flights: s.flights.filter((f) => f.id !== flight.id) };
    });
    setTimeout(() => {
      if (epoch !== meshEpoch) return;
      setState((s) => {
        const node = s.nodes[nodeId];
        if (node.lastResult?.at !== at) return {};
        return { nodes: { ...s.nodes, [nodeId]: { ...node, lastResult: undefined } } };
      });
    }, 3500);
  });
  await Promise.all(jobs);
}

// ---------------------------------------------------------------------------- mesh

export function gossipStep(): number {
  const s = getState();
  const inFlight = new Set(s.flights.filter((f) => f.kind === 'hop').map((f) => `${f.to}:${f.packetId}`));
  const plan = planGossip(s.nodes, inFlight);
  if (plan.length === 0) return 0;

  const epoch = meshEpoch;
  const now = performance.now();
  const flights: Flight[] = plan.map((p) => ({
    id: ++flightSeq,
    kind: 'hop',
    from: p.from,
    to: p.to,
    packetId: p.copy.packetId,
    ttl: p.copy.ttl,
    startedAt: now,
    duration: HOP_MS(),
  }));
  setState((st) => ({ flights: [...st.flights, ...flights] }));

  plan.forEach((p, i) => {
    setTimeout(() => {
      if (epoch !== meshEpoch) return;
      const f = flights[i];
      setState((st) => {
        const node = st.nodes[p.to];
        const packets = node.packets[p.copy.packetId]
          ? node.packets
          : { ...node.packets, [p.copy.packetId]: p.copy };
        return {
          nodes: { ...st.nodes, [p.to]: { ...node, packets } },
          flights: st.flights.filter((x) => x.id !== f.id),
        };
      });
      if (getState().nodes[p.to].hasInternet) void uploadPackets(p.to, [p.copy.packetId]);
    }, flights[i].duration);
  });
  return plan.length;
}

export function toggleInternet(nodeId: string): void {
  const on = !getState().nodes[nodeId].hasInternet;
  setState((s) => ({ nodes: { ...s.nodes, [nodeId]: { ...s.nodes[nodeId], hasInternet: on } } }));
  if (on) void uploadPackets(nodeId, Object.keys(getState().nodes[nodeId].packets));
}

/** Everyone walks outside at once: the "duplicate storm" when several phones hold the same packet. */
export function setAllInternet(on: boolean): void {
  setState((s) => {
    const nodes = { ...s.nodes };
    for (const id of Object.keys(nodes)) nodes[id] = { ...nodes[id], hasInternet: on };
    return { nodes };
  });
  if (on) {
    for (const node of Object.values(getState().nodes)) {
      void uploadPackets(node.id, Object.keys(node.packets));
    }
  }
}

export function resetMesh(): void {
  meshEpoch++;
  uploading.clear();
  setState({ nodes: initialNodes(), flights: [] });
}

// -------------------------------------------------------------------------- attacks

export interface AttackOutcome {
  title: string;
  events: IngestEvent[];
}

export async function runAttack(attackId: string, entryId: string): Promise<AttackOutcome> {
  const def = ATTACKS.find((a) => a.id === attackId);
  const entry = getState().outbox.find((e) => e.id === entryId);
  if (!def || !entry) throw new Error('Pick a payment from the Phone tab first.');
  const server = await ensureServerKey();
  const privateKey = getState().identities[entry.senderVpa]?.privateKey;
  if (def.needsPrivateKey && !privateKey) throw new Error("This browser no longer holds the sender's key.");

  const built = await def.build({ entry, server, privateKey });
  const event = await submit(built.packet, 'attacker', 0, {
    source: 'attack',
    attack: { title: def.title, expect: def.expect },
    summary: built.summary,
  });
  return { title: def.title, events: [event] };
}

/** Many bridges upload the identical packet at the same instant. Exactly one may settle. */
export async function runStorm(entryId: string, copies = 20): Promise<AttackOutcome> {
  const entry = getState().outbox.find((e) => e.id === entryId);
  if (!entry) throw new Error('Pick a payment from the Phone tab first.');
  const events = await Promise.all(
    Array.from({ length: copies }, (_, i) =>
      submit({ ...entry.packet }, `bridge-${i + 1}`, 1 + (i % 4), {
        source: 'attack',
        attack: { title: `Duplicate storm ×${copies}` },
        summary: `${entry.senderVpa} → ${entry.receiverVpa} · same packet from ${copies} bridges`,
      }),
    ),
  );
  return { title: `Duplicate storm ×${copies}`, events };
}
