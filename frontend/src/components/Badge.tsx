import type { Outcome } from '../lib/api';

const TEXT: Record<Outcome, string> = {
  SETTLED: 'SETTLED',
  REJECTED: 'REJECTED',
  DUPLICATE_DROPPED: 'DUPLICATE',
  INVALID: 'INVALID',
  RETRY_LATER: 'RETRY LATER',
  RATE_LIMITED: 'RATE LIMITED',
  NETWORK_ERROR: 'NO RESPONSE',
};

export function Badge({ outcome }: { outcome: Outcome }) {
  return <span className={`badge o-${outcome}`}>{TEXT[outcome]}</span>;
}

export const outcomeText = (o: Outcome): string => TEXT[o];
