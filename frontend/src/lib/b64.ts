const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Standard base64 with padding - the same text Java's Base64.getEncoder() produces. */
export function bytesToB64(bytes: Uint8Array): string {
  let s = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    s += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(s);
}

export function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** TypeScript 5.7+ is picky about Uint8Array vs BufferSource; this keeps one cast in one place. */
export function bs(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

/**
 * The "flip trailing bits" attack.
 *
 * When the byte length is not a multiple of 3, the last base64 character carries 2 or 4
 * bits that are pure padding. A lenient decoder (Java's included) ignores them, so
 * "QQ==" and "QR==" both decode to the same single byte. Flipping the lowest bit gives a
 * different string that decodes to IDENTICAL bytes - a second "different" copy of the
 * same packet. Returns null when the ciphertext has no spare bits (length % 3 == 0).
 */
export function flipTrailingBits(b64: string): string | null {
  const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  if (pad === 0) return null;
  const idx = b64.length - pad - 1;
  const value = ALPHABET.indexOf(b64[idx]);
  if (value < 0) return null;
  return b64.slice(0, idx) + ALPHABET[value ^ 0x01] + b64.slice(idx + 1);
}
