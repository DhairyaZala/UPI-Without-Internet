const inr = new Intl.NumberFormat('en-IN', { style: 'currency', currency: 'INR', maximumFractionDigits: 2 });
export const fmtINR = (n: number): string => inr.format(n);
export const shortHash = (h?: string): string => (h ? `${h.slice(0, 10)}…` : '–');
export const clock = (ms: number): string =>
  new Date(ms).toLocaleTimeString([], { hour12: false });
export const nameOf = (vpa: string): string => vpa.split('@')[0];
