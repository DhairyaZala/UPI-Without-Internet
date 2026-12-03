/**
 * Device identities live in IndexedDB so a page reload keeps the same phone.
 * CryptoKey objects can be stored directly (structured clone), and because the private key
 * was generated non-extractable, even this code cannot read its bytes.
 */
export interface StoredIdentity {
  vpa: string;
  deviceId: string;
  publicKeyB64: string;
  privateKey: CryptoKey;
  registered: boolean;
  createdAt: number;
}

const DB_NAME = 'upimesh-web';
const STORE = 'identities';
const fallback = new Map<string, StoredIdentity>(); // used if IndexedDB is unavailable (private mode)

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: 'vpa' });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  return new Promise<T>((resolve, reject) => {
    const req = run(db.transaction(STORE, mode).objectStore(STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function loadIdentity(vpa: string): Promise<StoredIdentity | undefined> {
  try {
    return (await tx('readonly', (s) => s.get(vpa))) as StoredIdentity | undefined;
  } catch {
    return fallback.get(vpa);
  }
}

export async function saveIdentity(rec: StoredIdentity): Promise<void> {
  fallback.set(rec.vpa, rec);
  try {
    await tx('readwrite', (s) => s.put(rec));
  } catch {
    /* kept in memory only */
  }
}

export async function deleteIdentity(vpa: string): Promise<void> {
  fallback.delete(vpa);
  try {
    await tx('readwrite', (s) => s.delete(vpa));
  } catch {
    /* ignore */
  }
}
