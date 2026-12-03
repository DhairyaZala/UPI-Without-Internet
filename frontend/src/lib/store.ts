import { useSyncExternalStore } from 'react';
import type { Account, LedgerTx, Outcome } from './api';
import type { OutboxEntry } from './attacks';
import { initialNodes } from './mesh';
import type { Flight, NodeMap } from './mesh';
import type { ServerKey } from './packet';

export type View = 'phone' | 'mesh' | 'server';

export interface Identity {
  vpa: string;
  deviceId: string;
  publicKeyB64: string;
  fingerprint: string;
  privateKey: CryptoKey;
  registered: boolean;
}

export interface IngestEvent {
  seq: number;
  at: number;
  source: 'mesh' | 'attack';
  via: string;
  packetId: string;
  hash?: string;
  outcome: Outcome;
  reason?: string | null;
  txId?: number | null;
  hops: number;
  summary?: string;
  /** expectOutcome/met are absent for attacks judged as a group (the storm). */
  attack?: { title: string; expectOutcome?: Outcome; expectReason?: string; met?: boolean };
}

export interface State {
  view: View;
  apiOk: boolean | null;
  apiError?: string;
  accounts: Account[];
  baseline: Record<string, number>;
  transactions: LedgerTx[];
  serverKey?: ServerKey;
  identities: Record<string, Identity | undefined>;
  selectedVpa: string;
  outbox: OutboxEntry[];
  nodes: NodeMap;
  flights: Flight[];
  log: IngestEvent[];
}

export const DEFAULT_VPAS = ['alice@demo', 'bob@demo', 'carol@demo', 'dave@demo'];

let state: State = {
  view: 'phone',
  apiOk: null,
  accounts: [],
  baseline: {},
  transactions: [],
  identities: {},
  selectedVpa: DEFAULT_VPAS[0],
  outbox: [],
  nodes: initialNodes(),
  flights: [],
  log: [],
};

const listeners = new Set<() => void>();

export function getState(): State {
  return state;
}

export function setState(patch: Partial<State> | ((s: State) => Partial<State>)): void {
  state = { ...state, ...(typeof patch === 'function' ? patch(state) : patch) };
  listeners.forEach((l) => l());
}

function subscribe(l: () => void): () => void {
  listeners.add(l);
  return () => listeners.delete(l);
}

export function useStore(): State {
  return useSyncExternalStore(subscribe, getState);
}
