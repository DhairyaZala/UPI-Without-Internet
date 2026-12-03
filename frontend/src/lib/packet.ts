import { bytesToB64, utf8 } from './b64';
import { encryptHybrid, signText } from './webcrypto';

/** Exactly the JSON shape of PaymentInstruction.java. No extra fields: Jackson rejects unknown ones. */
export interface Instruction {
  senderVpa: string;
  receiverVpa: string;
  amount: string; // decimal string, e.g. "100.50"
  nonce: string;
  signedAt: number;
  deviceId: string;
  signature: string;
}
export type UnsignedInstruction = Omit<Instruction, 'signature'>;

/** Exactly the JSON shape of MeshPacket.java. */
export interface MeshPacket {
  packetId: string;
  ttl: number;
  createdAt: number;
  ciphertext: string;
  keyId: string;
  initialTtl: number;
}

export interface ServerKey {
  keyId: string;
  publicKeyB64: string;
  key: CryptoKey;
}

/**
 * Mirrors Java's `new BigDecimal(s).stripTrailingZeros().toPlainString()` for plain decimals:
 * "100.50" -> "100.5", "2000.00" -> "2000", "0.10" -> "0.1", "007" -> "7".
 */
export function normalizeAmount(input: string): string {
  const m = /^(\d+)(?:\.(\d+))?$/.exec(input.trim());
  if (!m) throw new Error('Amount must be a plain decimal number like 250 or 99.50');
  const intPart = m[1].replace(/^0+(?=\d)/, '');
  const frac = (m[2] ?? '').replace(/0+$/, '');
  return frac ? `${intPart}.${frac}` : intPart;
}

/** Must stay byte-for-byte identical to DeviceSignatureService.canonicalString(). */
export function canonicalString(i: UnsignedInstruction): string {
  return [
    'UPIMESH-v1',
    i.senderVpa,
    i.receiverVpa,
    normalizeAmount(i.amount),
    i.nonce,
    String(i.signedAt),
    i.deviceId,
  ].join('\n');
}

export async function signInstruction(priv: CryptoKey, fields: UnsignedInstruction): Promise<Instruction> {
  return { ...fields, signature: await signText(priv, canonicalString(fields)) };
}

export function newNonce(): string {
  return globalThis.crypto.randomUUID();
}

/**
 * Serialises the instruction for encryption. Trailing spaces (valid JSON whitespace, ignored by
 * Jackson and not covered by the signature) pad the plaintext so the final ciphertext length
 * is 1 mod 3. That makes the base64 end in "==" so the "flip trailing bits" attack always has
 * spare bits to flip. A real client would not do this.
 */
export function instructionBytes(i: Instruction): Uint8Array {
  const json =
    `{"senderVpa":${JSON.stringify(i.senderVpa)},"receiverVpa":${JSON.stringify(i.receiverVpa)},` +
    `"amount":${normalizeAmount(i.amount)},"nonce":${JSON.stringify(i.nonce)},"signedAt":${i.signedAt},` +
    `"deviceId":${JSON.stringify(i.deviceId)},"signature":${JSON.stringify(i.signature)}}`;
  const bytes = utf8(json);
  const pad = (2 - (bytes.length % 3) + 3) % 3;
  if (pad === 0) return bytes;
  const out = new Uint8Array(bytes.length + pad);
  out.set(bytes);
  out.fill(0x20, bytes.length);
  return out;
}

export async function encryptInstruction(i: Instruction, server: ServerKey, ttl: number): Promise<MeshPacket> {
  const ciphertext = bytesToB64(await encryptHybrid(instructionBytes(i), server.key));
  return {
    packetId: globalThis.crypto.randomUUID(),
    ttl,
    initialTtl: ttl,
    createdAt: Date.now(),
    ciphertext,
    keyId: server.keyId,
  };
}
