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

export function fmtShortDateTime(ts) {
  const d = toDate(ts);
  if (!d) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function fmtRelativeTime(ts, now = Date.now()) {
  const d = toDate(ts);
  if (!d) return '—';
  const diff = Math.max(0, Math.floor((now - d.getTime()) / 1000));
  if (diff < 45) return 'just now';
  const mins = Math.round(diff / 60);
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(diff / 3600);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.floor(diff / 86400);
  if (days === 1) return 'yesterday';
  if (days < 7) return `${days} days ago`;
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

// Bit 0 = Mon ... bit 6 = Sun. `full` returns "Every day" instead of "Daily".
export function fmtDaysMask(mask, { full = false } = {}) {
  const m = Number(mask) || 0;
  const on = WEEKDAYS.filter((_, i) => m & (1 << i));
  if (on.length === 0) return 'None';
  if (on.length === 7) return full ? 'Every day' : 'Daily';
  if (m === 31) return 'Mon–Fri';
  if (m === 96) return 'Weekends';
  return on.join(', ');
}

// Minutes since midnight -> HH:MM. An end of 1440 renders as 24:00.
export function fmtClock(minutes, { end = false } = {}) {
  const m = Number(minutes);
  if (!Number.isFinite(m)) return '—';
  if (end && m === 1440) return '24:00';
  const t = ((Math.round(m) % 1440) + 1440) % 1440;
  return `${String(Math.floor(t / 60)).padStart(2, '0')}:${String(t % 60).padStart(2, '0')}`;
}

export function fmtSchedule(schedule) {
  if (!schedule || typeof schedule !== 'object') return 'Always on';
  const days = fmtDaysMask(schedule.daysMask);
  const start = fmtClock(schedule.startMinute);
  const endMinute = Number(schedule.endMinute);
  const end = fmtClock(endMinute, { end: true });
  const wraps = Number(schedule.startMinute) > endMinute;
  return `${days} ${start}–${end}${wraps ? ' (next day)' : ''}`;
}

// "until 14:32 (15 min left)" for a pause expiry timestamp; '' when there is no expiry.
export function fmtPauseUntil(untilUnix, now = Date.now()) {
  const d = toDate(untilUnix);
  if (!d) return '';
  const leftMs = d.getTime() - now;
  if (leftMs <= 0) return 'expired';
  const mins = Math.max(1, Math.ceil(leftMs / 60000));
  const sameDay = new Date(now).toDateString() === d.toDateString();
  const when = sameDay
    ? d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleString(undefined, {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
  return `until ${when} (${mins} min left)`;
}

// `service:<id>` reasons become "Service: <Name>"; other reasons render as-is.
export function fmtReason(reason, serviceNames) {
  if (!reason) return '';
  const raw = String(reason);
  if (!raw.startsWith('service:')) return raw;
  const id = raw.slice('service:'.length);
  const known = serviceNames && typeof serviceNames.get === 'function' ? serviceNames.get(id) : null;
  if (known) return `Service: ${known}`;
  const pretty = id
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
  return `Service: ${pretty || id}`;
}
