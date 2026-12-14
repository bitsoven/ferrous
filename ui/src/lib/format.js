// Display helpers. Every formatter tolerates missing/odd values and returns a string.

export function fmtInt(n) {
  return Number.isFinite(Number(n)) ? Number(n).toLocaleString() : '—';
}

export function fmtPercent(part, whole, digits = 1) {
  const p = Number(part);
  const w = Number(whole);
  if (!Number.isFinite(p) || !Number.isFinite(w) || w <= 0) return '—';
  return `${((p / w) * 100).toFixed(digits)}%`;
}

export function fmtUptime(totalSecs) {
  const s = Math.max(0, Math.floor(Number(totalSecs) || 0));
  if (s === 0) return '0s';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const parts = [];
  if (d) parts.push(`${d}d`);
  if (h) parts.push(`${h}h`);
  if (m && !d) parts.push(`${m}m`);
  if (sec && !d && !h) parts.push(`${sec}s`);
  return parts.join(' ') || '0s';
}

// ts may be unix seconds, unix milliseconds, or an ISO string.
export function toDate(ts) {
  if (ts === null || ts === undefined || ts === '') return null;
  if (typeof ts === 'number' || /^\d+(\.\d+)?$/.test(String(ts))) {
    const n = Number(ts);
    if (!Number.isFinite(n) || n <= 0) return null;
    return new Date(n < 1e12 ? n * 1000 : n);
  }
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function fmtTime(ts) {
  const d = toDate(ts);
  if (!d) return '—';
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function fmtDate(dateStr) {
  if (!dateStr) return '—';
  const d = new Date(`${dateStr}T00:00:00`);
  if (Number.isNaN(d.getTime())) return String(dateStr);
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function fmtLatencyMs(us) {
  const n = Number(us);
  if (!Number.isFinite(n)) return '—';
  return `${(n / 1000).toFixed(2)} ms`;
}

const RCODES = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
};

export function fmtRcode(rcode) {
  if (rcode === null || rcode === undefined || rcode === '') return '—';
  if (typeof rcode === 'number' || /^\d+$/.test(String(rcode))) {
    const n = Number(rcode);
    return RCODES[n] ?? `RCODE ${n}`;
  }
  return String(rcode);
}
