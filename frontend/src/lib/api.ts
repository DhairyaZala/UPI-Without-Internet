export type Outcome =
  | 'SETTLED'
  | 'REJECTED'
  | 'DUPLICATE_DROPPED'
  | 'INVALID'
  | 'RETRY_LATER'
  | 'RATE_LIMITED'
  | 'NETWORK_ERROR';

export interface IngestResult {
  outcome: Outcome;
  packetHash?: string;
  reason?: string | null;
  transactionId?: number | null;
}

export interface Account {
  vpa: string;
  holderName: string;
  balance: number;
}

export interface LedgerTx {
  id: number;
  packetHash: string;
  senderVpa: string;
  receiverVpa: string;
  nonce: string;
  deviceId?: string | null;
  amount: number;
  signedAt: string | number;
  settledAt: string | number;
  bridgeNodeId: string;
  hopCount: number;
  status: 'SETTLED' | 'REJECTED';
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function readJson<T>(res: Response): Promise<T> {
  const text = await res.text();
  if (!res.ok) {
    let msg = text;
    try {
      const body = JSON.parse(text);
      msg = body.message || body.error || body.reason || text;
    } catch {
      /* plain text */
    }
    throw new ApiError(res.status, msg || res.statusText);
  }
  return JSON.parse(text) as T;
}

export const api = {
  serverKey: () =>
    fetch('/api/server-key').then((r) =>
      readJson<{ keyId: string; publicKey: string }>(r),
    ),

  /** Demo stand-in for "log in to your bank and get a one-time code". */
  enrollmentCode: (vpa: string) =>
    fetch(`/api/demo/enrollment-code?vpa=${encodeURIComponent(vpa)}`, { method: 'POST' }).then((r) =>
      readJson<{ enrollmentCode: string }>(r),
    ),

  registerDevice: (body: { deviceId: string; vpa: string; publicKey: string; enrollmentCode: string }) =>
    fetch('/api/devices/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }).then((r) => readJson<{ deviceId: string; vpa: string; registered: boolean }>(r)),

  accounts: () => fetch('/api/accounts').then((r) => readJson<Account[]>(r)),
  transactions: () => fetch('/api/transactions').then((r) => readJson<LedgerTx[]>(r)),

  /**
   * POST /api/bridge/ingest. Never throws: transport problems become NETWORK_ERROR so the UI
   * can show them in the ledger like any other outcome.
   */
  async ingest(packet: unknown, bridgeNodeId: string, hopCount: number): Promise<IngestResult> {
    try {
      const res = await fetch('/api/bridge/ingest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Bridge-Node-Id': bridgeNodeId,
          'X-Hop-Count': String(hopCount),
        },
        body: JSON.stringify(packet),
      });
      const text = await res.text();
      try {
        const body = JSON.parse(text) as IngestResult;
        if (body && body.outcome) return body;
      } catch {
        /* not JSON */
      }
      return { outcome: 'NETWORK_ERROR', reason: `HTTP ${res.status}` };
    } catch (e) {
      return { outcome: 'NETWORK_ERROR', reason: e instanceof Error ? e.message : 'unreachable' };
    }
  },
};
