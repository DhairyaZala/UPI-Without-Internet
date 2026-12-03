/**
 * Browser <-> Java interop check.
 *   1. Java generates an RSA server key.
 *   2. This script uses the REAL browser crypto code (src/lib) to sign + encrypt packets.
 *   3. Java decrypts them with the same JCA transformations the server uses and verifies the
 *      ECDSA signature in P1363 format, including amounts with trailing zeros and a
 *      "flipped trailing bits" variant.
 *
 * Run: npm run test:interop     (needs Node 20+ and a JDK 17+ on PATH)
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { flipTrailingBits } from '../../src/lib/b64';
import { encryptInstruction, newNonce, signInstruction } from '../../src/lib/packet';
import {
  exportPublicKeyB64,
  generateDeviceKeyPair,
  importServerPublicKey,
} from '../../src/lib/webcrypto';

const here = dirname(fileURLToPath(import.meta.url));
const java = join(here, 'Interop.java');
const dir = mkdtempSync(join(tmpdir(), 'upimesh-interop-'));

function runJava(mode: 'gen' | 'verify'): string {
  try {
    return execFileSync('java', [java, mode, dir], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e: any) {
    return String(e.stdout ?? '') + String(e.stderr ?? '');
  }
}

runJava('gen');
const serverPubB64 = readFileSync(join(dir, 'server.pub'), 'utf8').trim();
const server = {
  keyId: 'interop-test',
  publicKeyB64: serverPubB64,
  key: await importServerPublicKey(serverPubB64),
};

const device = await generateDeviceKeyPair();
writeFileSync(join(dir, 'device.pub'), await exportPublicKeyB64(device.publicKey));

const amounts = ['100', '100.50', '2000.00', '0.10', '7.05', '1999.99', '007'];
let n = 0;
for (const amount of amounts) {
  const signed = await signInstruction(device.privateKey, {
    senderVpa: 'alice@demo',
    receiverVpa: 'bob@demo',
    amount,
    nonce: newNonce(),
    signedAt: Date.now(),
    deviceId: 'web-alice-test',
  });
  const packet = await encryptInstruction(signed, server, 5);
  writeFileSync(join(dir, `case-${String(++n).padStart(2, '0')}-amount-${amount}.b64`), packet.ciphertext);

  if (amount === '100') {
    const flipped = flipTrailingBits(packet.ciphertext);
    if (!flipped) throw new Error('expected padded ciphertext to have spare base64 bits');
    writeFileSync(join(dir, 'case-99-flipped-trailing-bits.b64'), flipped);
  }
}

const out = runJava('verify');
console.log(out.trim());
if (/FAIL/.test(out) || !/PASS/.test(out)) {
  console.error('\nInterop FAILED');
  process.exit(1);
}
console.log('\nInterop OK: Java decrypted and verified everything the browser code produced.');
