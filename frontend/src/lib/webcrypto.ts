import { bs, bytesToB64, b64ToBytes, toHex, utf8 } from './b64';

const subtle = globalThis.crypto.subtle;

// ---------------------------------------------------------------- device key (ECDSA P-256)

/**
 * The private key is created NON-extractable: JavaScript can ask the browser to sign with it
 * but can never read it back out. (Public keys are always exportable.)
 */
export function generateDeviceKeyPair(): Promise<CryptoKeyPair> {
  return subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
}

/** base64(X.509 SubjectPublicKeyInfo) - what Java's X509EncodedKeySpec expects. */
export async function exportPublicKeyB64(pub: CryptoKey): Promise<string> {
  return bytesToB64(new Uint8Array(await subtle.exportKey('spki', pub)));
}

/**
 * WebCrypto ECDSA returns the raw 64-byte r||s (IEEE P1363) form, which is what the server
 * verifies with "SHA256withECDSAinP1363Format". No DER conversion is needed on either side.
 */
export async function signText(priv: CryptoKey, text: string): Promise<string> {
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, bs(utf8(text)));
  return bytesToB64(new Uint8Array(sig));
}

export async function fingerprint(publicKeyB64: string): Promise<string> {
  const digest = await subtle.digest('SHA-256', bs(b64ToBytes(publicKeyB64)));
  return toHex(new Uint8Array(digest)).slice(0, 16);
}

// ------------------------------------------------------- server key (RSA-OAEP) + AES-GCM

export function importServerPublicKey(publicKeyB64: string): Promise<CryptoKey> {
  return subtle.importKey(
    'spki',
    bs(b64ToBytes(publicKeyB64)),
    // Java side: RSA/ECB/OAEPWithSHA-256AndMGF1Padding with MGF1 = SHA-256 (set explicitly).
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt'],
  );
}

/**
 * Wire format (identical to HybridCryptoService.java):
 *   [256 bytes RSA-OAEP(aesKey)] [12 bytes GCM IV] [ciphertext || 16-byte tag]
 * WebCrypto's AES-GCM already outputs ciphertext followed by the tag, like Java.
 */
export async function encryptHybrid(plaintext: Uint8Array, serverKey: CryptoKey): Promise<Uint8Array> {
  const aesKey = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const aesCt = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv: bs(iv), tagLength: 128 }, aesKey, bs(plaintext)),
  );
  const rawAes = await subtle.exportKey('raw', aesKey);
  const wrapped = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, serverKey, rawAes));

  const out = new Uint8Array(wrapped.length + iv.length + aesCt.length);
  out.set(wrapped, 0);
  out.set(iv, wrapped.length);
  out.set(aesCt, wrapped.length + iv.length);
  return out;
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  return toHex(new Uint8Array(await subtle.digest('SHA-256', bs(bytes))));
}
