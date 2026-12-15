// API helpers and pure transformations for the Filters page (rules, presets, blocking mode).
import { request, asArray, api } from './api.js';

const RULE_KINDS = new Set(['allow', 'block']);
const BLOCKING_MODES = new Set(['default', 'nxdomain', 'refused', 'custom']);

const optStr = (v) => (v === null || v === undefined || v === '' ? null : String(v));

export function normalizeRule(r) {
  const text = String(r?.text ?? '');
  const kind = RULE_KINDS.has(r?.kind)
    ? r.kind
    : text.trimStart().startsWith('@@')
      ? 'allow'
      : 'block';
  return {
    id: r?.id,
    text,
    enabled: r?.enabled === undefined ? true : Boolean(r.enabled),
    createdUnix: Number.isFinite(Number(r?.createdUnix)) ? Number(r.createdUnix) : 0,
    kind: kind === 'allow' || text.trimStart().startsWith('@@') ? 'allow' : 'block',
  };
}

export function normalizeBlocking(b) {
  return {
    mode: BLOCKING_MODES.has(b?.mode) ? b.mode : 'default',
    ipv4: optStr(b?.ipv4),
    ipv6: optStr(b?.ipv6),
  };
}

// Presets are matched against installed subscriptions by list URL, ignoring trailing slashes.
export function urlKey(url) {
  return String(url ?? '')
    .trim()
    .replace(/\/+$/, '');
}

// Turns an Allowlist input into the exact rule text to POST. Plain entries are always wrapped
// as `@@||host^` so a bare domain can never be saved as a block rule.
export function previewAllowEntry(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return { text: '', wrapped: false, error: '' };

  if (trimmed.startsWith('@@')) {
    const rest = trimmed.slice(2).trim();
    if (!rest) {
      return { text: '', wrapped: false, error: 'Enter a domain or pattern after @@.' };
    }
    return { text: `@@${rest}`, wrapped: false, error: '' };
  }

  // Modifiers, regexes and whitespace need a full @@ rule; plain entries are domains only.
  if (/[\s$]/.test(trimmed) || trimmed.includes('/')) {
    return {
      text: '',
      wrapped: true,
      error:
        'Enter a plain domain like example.com, or start with @@ for a full rule (e.g. @@||example.com^$client=192.168.1.20).',
    };
  }

  let host = trimmed;
  if (host.startsWith('||')) host = host.slice(2);
  host = host.replace(/\^+$/, '');
  if (!host || /[\^|#]/.test(host)) {
    return {
      text: '',
      wrapped: true,
      error: 'Enter a domain like example.com or ||example.com^.',
    };
  }
  return { text: `@@||${host}^`, wrapped: true, error: '' };
}

// Non-custom modes clear stored addresses (null); custom sends both strings for server validation.
export function buildBlockingPayload(mode, ipv4, ipv6) {
  if (mode === 'custom') {
    return {
      mode,
      ipv4: String(ipv4 ?? '').trim(),
      ipv6: String(ipv6 ?? '').trim(),
    };
  }
  return { mode, ipv4: null, ipv6: null };
}

const idOf = (id) => encodeURIComponent(String(id));

export const apiFilters = {
  async rules() {
    return asArray(await request('/rules'), 'rules').map(normalizeRule);
  },

  addRule(text, enabled = true) {
    return request('/rules', { method: 'POST', body: { text, enabled } }).then(normalizeRule);
  },

  patchRule(id, body) {
    return request(`/rules/${idOf(id)}`, { method: 'PATCH', body }).then(normalizeRule);
  },

  deleteRule(id) {
    return request(`/rules/${idOf(id)}`, { method: 'DELETE' });
  },

  async presets() {
    return asArray(await request('/presets'), 'presets').map((p) => ({
      id: String(p?.id ?? ''),
      name: String(p?.name ?? ''),
      description: String(p?.description ?? ''),
      category: String(p?.category ?? ''),
      url: String(p?.url ?? ''),
      format: String(p?.format ?? ''),
    }));
  },

  lists() {
    return api.lists();
  },

  installPreset(preset) {
    return api.addList({
      url: preset.url,
      format: preset.format,
      category: preset.category,
      action: 'block',
    });
  },

  async blocking() {
    return normalizeBlocking(await request('/blocking'));
  },

  saveBlocking(payload) {
    return request('/blocking', { method: 'PUT', body: payload }).then(normalizeBlocking);
  },
};
