import { b64ToBytes, bytesToB64, flipTrailingBits } from './b64';
import type { Instruction, MeshPacket, ServerKey } from './packet';
import { encryptInstruction, newNonce, signInstruction } from './packet';
import { generateDeviceKeyPair } from './webcrypto';
import type { Outcome } from './api';

export interface OutboxEntry {
  id: string; // = packetId of the original packet
  createdAt: number;
  senderVpa: string;
  receiverVpa: string;
  amount: string;
  deviceId: string;
  instruction: Instruction;
  packet: MeshPacket;
  injectedAt?: string;
  /** Set once the server has recorded this payment (SETTLED or REJECTED). */
  recorded?: Outcome;
}

export interface AttackContext {
  entry: OutboxEntry;
  server: ServerKey;
  /** The victim's real signing key, available because the "phone" is this browser. */
  privateKey?: CryptoKey;
}

export interface AttackBuild {
  packet: MeshPacket;
  summary?: string;
}

export interface AttackDef {
  id: string;
  group: 'Duplicates' | 'Tampering' | 'Forgery and policy';
  title: string;
  blurb: string;
  expect: { outcome: Outcome; reason?: string };
  /** Needs the original payment to have been recorded by the server first. */
  needsRecorded?: boolean;
  needsPrivateKey?: boolean;
  build: (ctx: AttackContext) => Promise<AttackBuild>;
}

const DAY = 24 * 60 * 60 * 1000;

export const ATTACKS: AttackDef[] = [
  {
    id: 'replay',
    group: 'Duplicates',
    title: 'Replay packet',
    blurb: 'Upload the exact same packet again, as a second bridge would.',
    expect: { outcome: 'DUPLICATE_DROPPED' },
    needsRecorded: true,
    build: async ({ entry }) => ({ packet: { ...entry.packet } }),
  },
  {
    id: 'reencrypt',
    group: 'Duplicates',
    title: 'Re-encrypt the same payment',
    blurb: 'Fresh encryption gives a different ciphertext and hash. The signed nonce is still the same.',
    expect: { outcome: 'DUPLICATE_DROPPED' },
    needsRecorded: true,
    build: async ({ entry, server }) => ({
      packet: await encryptInstruction(entry.instruction, server, entry.packet.initialTtl),
    }),
  },
  {
    id: 'flipbits',
    group: 'Duplicates',
    title: 'Flip trailing bits',
    blurb:
      'Changes the last base64 character in a way that decodes to the very same bytes. A lenient server would see a new packet.',
    expect: { outcome: 'INVALID', reason: 'malformed_ciphertext' },
    needsRecorded: true,
    build: async ({ entry }) => {
      const flipped = flipTrailingBits(entry.packet.ciphertext);
      if (!flipped) throw new Error('This ciphertext has no spare base64 bits.');
      return { packet: { ...entry.packet, ciphertext: flipped } };
    },
  },
  {
    id: 'tamper-bytes',
    group: 'Tampering',
    title: 'Tamper with ciphertext',
    blurb: 'A relay flips one bit inside the encrypted payload.',
    expect: { outcome: 'INVALID', reason: 'decryption_failed' },
    build: async ({ entry }) => {
      const bytes = b64ToBytes(entry.packet.ciphertext);
      bytes[300] ^= 0x01; // inside the AES-GCM part, so the authentication tag no longer matches
      return { packet: { ...entry.packet, ciphertext: bytesToB64(bytes) } };
    },
  },
  {
    id: 'tamper-amount',
    group: 'Tampering',
    title: 'Change the amount',
    blurb: 'Anyone can encrypt to the server. Here the amount is raised but the old signature is kept.',
    expect: { outcome: 'INVALID', reason: 'bad_signature' },
    build: async ({ entry, server }) => {
      const forged: Instruction = {
        ...entry.instruction,
        amount: entry.instruction.amount === '1999' ? '1998' : '1999',
      };
      return {
        packet: await encryptInstruction(forged, server, entry.packet.initialTtl),
        summary: `${entry.senderVpa} → ${entry.receiverVpa} · amount edited to ${forged.amount}`,
      };
    },
  },
  {
    id: 'forge',
    group: 'Forgery and policy',
    title: 'Forge with an unregistered key',
    blurb: 'An attacker signs a payment from the victim with a key the server has never seen.',
    expect: { outcome: 'INVALID', reason: 'unknown_device' },
    build: async ({ entry, server }) => {
      const mallory = await generateDeviceKeyPair();
      const signed = await signInstruction(mallory.privateKey, {
        senderVpa: entry.senderVpa,
        receiverVpa: 'mallory@demo',
        amount: '500',
        nonce: newNonce(),
        signedAt: Date.now(),
        deviceId: `mallory-${Math.random().toString(16).slice(2, 8)}`,
      });
      return {
        packet: await encryptInstruction(signed, server, 5),
        summary: `forged: ${entry.senderVpa} → mallory@demo · 500`,
      };
    },
  },
  {
    id: 'impersonate',
    group: 'Forgery and policy',
    title: "Impersonate the victim's device",
    blurb: "The attacker claims the victim's real deviceId but signs with their own key.",
    expect: { outcome: 'INVALID', reason: 'bad_signature' },
    build: async ({ entry, server }) => {
      const mallory = await generateDeviceKeyPair();
      const signed = await signInstruction(mallory.privateKey, {
        senderVpa: entry.senderVpa,
        receiverVpa: 'mallory@demo',
        amount: '500',
        nonce: newNonce(),
        signedAt: Date.now(),
        deviceId: entry.deviceId,
      });
      return {
        packet: await encryptInstruction(signed, server, 5),
        summary: `impersonation: ${entry.senderVpa} → mallory@demo · 500`,
      };
    },
  },
  {
    id: 'backdate',
    group: 'Forgery and policy',
    title: 'Stale payment (3 days old)',
    blurb: 'A genuine signature, but signed outside the freshness window.',
    expect: { outcome: 'INVALID', reason: 'stale_packet' },
    needsPrivateKey: true,
    build: async ({ entry, server, privateKey }) => {
      const signed = await signInstruction(privateKey!, {
        senderVpa: entry.senderVpa,
        receiverVpa: entry.receiverVpa,
        amount: '10',
        nonce: newNonce(),
        signedAt: Date.now() - 3 * DAY,
        deviceId: entry.deviceId,
      });
      return {
        packet: await encryptInstruction(signed, server, 5),
        summary: `${entry.senderVpa} → ${entry.receiverVpa} · 10, signed 3 days ago`,
      };
    },
  },
  {
    id: 'overlimit',
    group: 'Forgery and policy',
    title: 'Over the per-payment cap',
    blurb: 'A genuine signature on a payment of 5000, above the 2000 limit.',
    expect: { outcome: 'INVALID', reason: 'amount_exceeds_limit' },
    needsPrivateKey: true,
    build: async ({ entry, server, privateKey }) => {
      const signed = await signInstruction(privateKey!, {
        senderVpa: entry.senderVpa,
        receiverVpa: entry.receiverVpa,
        amount: '5000',
        nonce: newNonce(),
        signedAt: Date.now(),
        deviceId: entry.deviceId,
      });
      return {
        packet: await encryptInstruction(signed, server, 5),
        summary: `${entry.senderVpa} → ${entry.receiverVpa} · 5000`,
      };
    },
  },
];
