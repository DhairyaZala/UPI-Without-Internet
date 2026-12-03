/**
 * Offline smoke test for the pure logic: gossip/TTL behaviour and that every attack builder
 * produces a well-formed packet. No server needed. Run: npx tsx scripts/smoke.ts
 */
import { ATTACKS } from '../src/lib/attacks';
import type { OutboxEntry } from '../src/lib/attacks';
import { b64ToBytes, bytesToB64 } from '../src/lib/b64';
import { initialNodes, planGossip } from '../src/lib/mesh';
import { encryptInstruction, newNonce, signInstruction } from '../src/lib/packet';
import type { MeshPacket } from '../src/lib/packet';
import { generateDeviceKeyPair } from '../src/lib/webcrypto';

let failed = 0;
const check = (name: string, ok: boolean, extra = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
  if (!ok) failed++;
};

// ---- gossip: how far does a packet get for a given TTL? ----
function reach(ttl: number): { holders: string[]; rounds: number } {
  const nodes = initialNodes();
  const pkt: MeshPacket = { packetId: 'p1', ttl, initialTtl: ttl, createdAt: 0, ciphertext: 'x', keyId: 'k' };
  nodes.alice.packets.p1 = pkt;
  let rounds = 0;
  for (;;) {
    const plan = planGossip(nodes, new Set());
    if (plan.length === 0) break;
    rounds++;
    for (const h of plan) nodes[h.to].packets[h.copy.packetId] ??= h.copy;
  }
  return { holders: Object.values(nodes).filter((n) => n.packets.p1).map((n) => n.id), rounds };
}
const r2 = reach(2);
check('TTL 2 stops at stranger 3 (never reaches the far phones)', !r2.holders.includes('s4') && r2.holders.includes('s3'), r2.holders.join(','));
const r5 = reach(5);
check('TTL 5 reaches every phone', r5.holders.length === 6, `${r5.rounds} rounds`);
check('TTL 0 copy is never forwarded', reach(0).holders.join() === 'alice');

// ---- every attack builder yields a packet the server could at least parse ----
const server = await crypto.subtle.generateKey(
  { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  true,
  ['encrypt', 'decrypt'],
);
const serverKey = { keyId: 'smoke', publicKeyB64: '', key: server.publicKey };
const device = await generateDeviceKeyPair();
const instruction = await signInstruction(device.privateKey, {
  senderVpa: 'alice@demo', receiverVpa: 'bob@demo', amount: '250', nonce: newNonce(), signedAt: Date.now(), deviceId: 'web-alice-smoke',
});
const packet = await encryptInstruction(instruction, serverKey, 5);
const entry: OutboxEntry = {
  id: packet.packetId, createdAt: Date.now(), senderVpa: 'alice@demo', receiverVpa: 'bob@demo',
  amount: '250', deviceId: 'web-alice-smoke', instruction, packet, recorded: 'SETTLED',
};
check('original ciphertext ends with == (spare bits exist)', packet.ciphertext.endsWith('=='));

for (const a of ATTACKS) {
  try {
    const built = await a.build({ entry, server: serverKey, privateKey: device.privateKey });
    const bytes = b64ToBytes(built.packet.ciphertext);
    const sameBytes = bytesToB64(bytes) === built.packet.ciphertext;
    const origBytes = b64ToBytes(packet.ciphertext);
    let detail = `${bytes.length} bytes`;
    let ok = bytes.length >= 256 + 12 + 16;
    if (a.id === 'flipbits') {
      ok = ok && !sameBytes && Buffer.compare(bytes, origBytes) === 0 && built.packet.ciphertext !== packet.ciphertext;
      detail += ', decodes to the original bytes but the text differs';
    }
    if (a.id === 'replay') ok = ok && built.packet.ciphertext === packet.ciphertext;
    if (a.id === 'reencrypt') ok = ok && built.packet.ciphertext !== packet.ciphertext;
    if (a.id === 'tamper-bytes') ok = ok && Buffer.compare(bytes, origBytes) !== 0 && sameBytes;
    check(`attack "${a.title}" builds`, ok, detail);
  } catch (e) {
    check(`attack "${a.title}" builds`, false, String(e));
  }
}

process.exit(failed ? 1 : 0);
