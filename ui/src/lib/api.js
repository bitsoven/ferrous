// Thin fetch wrapper for the Ferrous admin API (same-origin, relative /api only).
// Auth uses the HttpOnly session cookie, which fetch sends automatically.
let unauthorizedHandler = null;

export function onUnauthorized(fn) {
  unauthorizedHandler = fn;
}

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export async function request(path, { method = 'GET', body, redirectOn401 = true } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let res;
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError('Could not reach the Ferrous API. Is the server running?', 0);
  }

  const text = res.status === 204 ? '' : await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const message =
      (data && typeof data.error === 'string' && data.error) ||
      (text && text.trim().slice(0, 200)) ||
      `Request failed (HTTP ${res.status})`;
    // Login and change-password use 401 for bad credentials, not an expired session.
    if (res.status === 401 && redirectOn401) unauthorizedHandler?.();
    throw new ApiError(message, res.status);
  }
  return data;
}

// Read endpoints may return a bare array or a keyed object; accept both.
export function asArray(data, key) {
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data[key])) return data[key];
  return [];
}

function asObject(data, key) {
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    return data[key] && typeof data[key] === 'object' ? data[key] : data;
  }
  return {};
}

const num = (v, fallback = 0) => (Number.isFinite(Number(v)) ? Number(v) : fallback);

function normalizeList(l) {
  return {
    id: l.id,
    url: l.url ?? '',
    format: l.format ?? '',
    intervalHours: num(l.intervalHours),
    enabled: Boolean(l.enabled),
    blockedRules: num(l.blockedRules),
    allowedRules: num(l.allowedRules),
    skipped: num(l.skipped),
    badRegex: num(l.badRegex),
    lastError: l.lastError ?? l.last_error ?? '',
    updatedUnix: l.updatedUnix ?? l.updated_unix ?? 0,
    category: l.category ? String(l.category) : 'ads',
    action: l.action === 'track' ? 'track' : 'block',
  };
}

function normalizeQuota(q) {
  return {
    id: q.id,
    category: q.category ? String(q.category) : '',
    minutes: num(q.minutes),
    daysMask: num(q.daysMask ?? q.days_mask, 127),
  };
}

// partial: leave services fields undefined when the payload omitted them so callers can merge.
function normalizeClient(c, { partial = false } = {}) {
  const raw = c.listIds ?? c.list_ids;
  const svcRaw = c.serviceIds ?? c.service_ids;
  const override = c.servicesOverride ?? c.services_override;
  return {
    id: c.id,
    name: c.name ?? '',
    ip: c.ip ?? '',
    enabled: c.enabled === undefined ? true : Boolean(c.enabled),
    paused: Boolean(c.paused),
    pausedUntilUnix: optNum(c.pausedUntilUnix ?? c.paused_until_unix),
    listIds: Array.isArray(raw) ? raw : [],
    quotas: (Array.isArray(c.quotas) ? c.quotas : []).map(normalizeQuota),
    servicesOverride:
      override === undefined ? (partial ? undefined : false) : Boolean(override),
    serviceIds: Array.isArray(svcRaw) ? svcRaw.map(String) : partial ? undefined : [],
  };
}

const optNum = (v) => {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};

const optStr = (v) => (v === null || v === undefined || v === '' ? null : String(v));

function normalizeDevice(d) {
  return {
    key: String(d.key ?? ''),
    label: optStr(d.label),
    hostname: optStr(d.hostname),
    ip: optStr(d.ip),
    mac: optStr(d.mac),
    vendor: optStr(d.vendor),
    deviceType: optStr(d.deviceType ?? d.device_type) ?? 'other',
    typeSource: (d.typeSource ?? d.type_source) === 'user' ? 'user' : 'auto',
    online: Boolean(d.online),
    connection: (d.connection ?? '') === 'wireguard' ? 'wireguard' : 'lan',
    interface: optStr(d.interface),
    sources: Array.isArray(d.sources) ? d.sources.map(String) : [],
    firstSeenUnix: optNum(d.firstSeenUnix ?? d.first_seen_unix),
    lastSeenUnix: optNum(d.lastSeenUnix ?? d.last_seen_unix),
    queries24h: num(d.queries24h ?? d.queries_24h),
    leaseExpiresUnix: optNum(d.leaseExpiresUnix ?? d.lease_expires_unix),
    clientId: optNum(d.clientId ?? d.client_id),
    clientName: optStr(d.clientName ?? d.client_name),
    wireguardPeerName: optStr(d.wireguardPeerName ?? d.wireguard_peer_name),
  };
}

function normalizeRiskDomain(d) {
  return {
    domain: String(d.domain ?? ''),
    category: optStr(d.category),
    queries: num(d.queries),
    blocked: num(d.blocked),
    allowed: num(d.allowed),
    firstSeenUnix: optNum(d.firstSeenUnix ?? d.first_seen_unix),
    lastSeenUnix: optNum(d.lastSeenUnix ?? d.last_seen_unix),
    newInPeriod: Boolean(d.newInPeriod ?? d.new_in_period),
  };
}

function normalizeDeviceRisk(d) {
  const r = asObject(d, 'risk');
  const spike = r.spike && typeof r.spike === 'object' ? r.spike : null;
  return {
    days: num(r.days, 7),
    totalQueries: num(r.totalQueries ?? r.total_queries),
    blockedQueries: num(r.blockedQueries ?? r.blocked_queries),
    riskyQueries: num(r.riskyQueries ?? r.risky_queries),
    riskyBlocked: num(r.riskyBlocked ?? r.risky_blocked),
    categories: (Array.isArray(r.categories) ? r.categories : []).map((c) => ({
      category: String(c.category ?? ''),
      queries: num(c.queries),
      blocked: num(c.blocked),
      allowed: num(c.allowed),
      lastSeenUnix: optNum(c.lastSeenUnix ?? c.last_seen_unix),
      risky: Boolean(c.risky),
    })),
    riskyDomains: (Array.isArray(r.riskyDomains ?? r.risky_domains)
      ? (r.riskyDomains ?? r.risky_domains)
      : []
    ).map(normalizeRiskDomain),
    newDomains: (Array.isArray(r.newDomains ?? r.new_domains)
      ? (r.newDomains ?? r.new_domains)
      : []
    ).map(normalizeRiskDomain),
    recentRisky: (Array.isArray(r.recentRisky ?? r.recent_risky)
      ? (r.recentRisky ?? r.recent_risky)
      : []
    ).map((q) => ({
      tsUnix: optNum(q.tsUnix ?? q.ts_unix),
      domain: String(q.domain ?? ''),
      category: String(q.category ?? ''),
      blocked: Boolean(q.blocked),
      reason: optStr(q.reason),
    })),
    daily: (Array.isArray(r.daily) ? r.daily : []).map((day) => ({
      date: String(day.date ?? ''),
      total: num(day.total),
      blocked: num(day.blocked),
      risky: num(day.risky),
    })),
    spike: spike
      ? {
          date: String(spike.date ?? ''),
          total: num(spike.total),
          baseline: num(spike.baseline),
        }
      : null,
  };
}

function normalizeSchedule(s) {
  if (!s || typeof s !== 'object') return null;
  return {
    daysMask: num(s.daysMask ?? s.days_mask, 127),
    startMinute: num(s.startMinute ?? s.start_minute, 0),
    endMinute: num(s.endMinute ?? s.end_minute, 1440),
  };
}

function normalizeService(s) {
  const enabled = Boolean(s.enabled);
  return {
    id: String(s.id ?? ''),
    name: optStr(s.name) ?? String(s.id ?? ''),
    category: optStr(s.category) ?? 'other',
    domainCount: num(s.domainCount ?? s.domain_count),
    enabled,
    schedule: enabled ? normalizeSchedule(s.schedule) : null,
  };
}

function normalizeLog(data) {
  const entries = Array.isArray(data) ? data : asArray(data, 'entries');
  const totalRaw = Array.isArray(data) ? entries.length : data?.total;
  return {
    total: num(totalRaw, entries.length),
    entries: entries.map((e) => ({
      ts: e.ts,
      client: e.client ?? '',
      clientName: optStr(e.clientName ?? e.client_name),
      name: e.name ?? '',
      qtype: e.qtype ?? e.type ?? '',
      rcode: e.rcode ?? '',
      blocked: Boolean(e.blocked),
      latencyUs: num(e.latencyUs ?? e.latency_us),
      category: e.category ? String(e.category) : null,
      reason: e.reason ? String(e.reason) : null,
    })),
  };
}

function normalizeGuardian(d) {
  const g = asObject(d, 'guardian');
  const cats = g.alertCategories ?? g.alert_categories;
  return {
    householdPaused: Boolean(g.householdPaused ?? g.household_paused),
    householdPausedUntilUnix: optNum(
      g.householdPausedUntilUnix ?? g.household_paused_until_unix,
    ),
    alertCategories: Array.isArray(cats) ? cats.map(String) : [],
    alertWebhookConfigured: Boolean(g.alertWebhookConfigured ?? g.alert_webhook_configured),
  };
}

function normalizeQueryLogSettings(d) {
  const s = asObject(d, 'settings');
  return {
    retentionDays: num(s.retentionDays ?? s.retention_days, 7),
    anonymizeClients: Boolean(s.anonymizeClients ?? s.anonymize_clients),
  };
}

function normalizeWireGuardPeer(p) {
  const created = p.createdUnix ?? p.created_unix;
  return {
    id: p.id,
    name: p.name ?? '',
    tunnelIp: p.tunnelIp ?? p.tunnel_ip ?? '',
    publicKey: p.publicKey ?? p.public_key ?? '',
    enabled: p.enabled === undefined ? true : Boolean(p.enabled),
    keepaliveSecs: num(p.keepaliveSecs ?? p.keepalive_secs),
    createdUnix: created === null || created === undefined ? 0 : num(created),
    clientConfigured: Boolean(p.clientConfigured ?? p.client_configured),
  };
}

function normalizeWireGuard(d) {
  const w = asObject(d, 'wireguard');
  const configured = w.configured === undefined ? Boolean(w.enabled) : Boolean(w.configured);
  return {
    configured,
    enabled: configured && Boolean(w.enabled),
    listen: w.listen ?? null,
    dnsIp: w.dnsIp ?? w.dns_ip ?? null,
    serverPublicKey: w.serverPublicKey ?? w.server_public_key ?? null,
    peers: (Array.isArray(w.peers) ? w.peers : []).map(normalizeWireGuardPeer),
  };
}

function normalizeTimeRequest(r) {
  const decided = r.decidedUnix ?? r.decided_unix;
  return {
    id: r.id,
    clientId: r.clientId ?? r.client_id,
    clientName: r.clientName ?? r.client_name ?? '',
    clientIp: r.clientIp ?? r.client_ip ?? '',
    category: r.category ? String(r.category) : '',
    minutes: num(r.minutes),
    status: r.status ?? 'pending',
    createdUnix: r.createdUnix ?? r.created_unix ?? 0,
    decidedUnix: decided === null || decided === undefined ? null : num(decided),
  };
}

function normalizeTop(data) {
  if (!Array.isArray(data)) return [];
  return data.map((item) => {
    if (item && typeof item === 'object') {
      return {
        key: String(item.key ?? item.name ?? item.ip ?? ''),
        count: num(item.count),
        label: optStr(item.label),
      };
    }
    return { key: String(item ?? ''), count: 0, label: null };
  });
}

function normalizeStats(data) {
  const days = asArray(data, 'days').map((d) => ({
    date: String(d?.date ?? ''),
    total: num(d?.total),
    blocked: num(d?.blocked),
  }));
  const obj = asObject(data, 'stats');
  return {
    days,
    topBlocked: normalizeTop(data?.topBlocked ?? obj.topBlocked),
    topQueried: normalizeTop(
      data?.topQueried ?? data?.top_queried ?? obj.topQueried ?? obj.top_queried,
    ),
    topClients: normalizeTop(data?.topClients ?? obj.topClients),
  };
}

function query(params) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
  }
  const s = qs.toString();
  return s ? `?${s}` : '';
}

const idOf = (id) => encodeURIComponent(String(id));

export const api = {
  session() {
    return request('/auth/session', { redirectOn401: false });
  },

  login(username, password) {
    return request('/auth/login', {
      method: 'POST',
      body: { username, password },
      redirectOn401: false,
    });
  },

  logout() {
    return request('/auth/logout', { method: 'POST', redirectOn401: false });
  },

  changePassword(currentPassword, newPassword) {
    return request('/auth/password', {
      method: 'POST',
      body: { currentPassword, newPassword },
      redirectOn401: false,
    });
  },

  async status() {
    const d = (await request('/status')) || {};
    return {
      version: d.version ?? '',
      uptimeSecs: num(d.uptimeSecs ?? d.uptime_secs),
      queriesTotal: num(d.queriesTotal ?? d.queries_total),
      queriesBlocked: num(d.queriesBlocked ?? d.queries_blocked),
      cacheEntries: num(d.cacheEntries ?? d.cache_entries),
      cacheCapacity: num(d.cacheCapacity ?? d.cache_capacity),
      cacheHits: num(d.cacheHits ?? d.cache_hits),
      cacheMisses: num(d.cacheMisses ?? d.cache_misses),
      listCount: num(d.listCount ?? d.list_count),
      clientCount: num(d.clientCount ?? d.client_count),
    };
  },

  async checkUpdate() {
    const d = (await request('/update')) || {};
    return {
      currentVersion: d.currentVersion ?? d.current_version ?? '',
      latestVersion: d.latestVersion ?? d.latest_version ?? '',
      updateAvailable: Boolean(d.updateAvailable ?? d.update_available),
      releaseUrl: d.releaseUrl ?? d.release_url ?? '',
    };
  },

  async lists() {
    const d = await request('/lists');
    return asArray(d, 'lists').map(normalizeList);
  },

  addList(body) {
    return request('/lists', { method: 'POST', body }).then((d) => (d ? normalizeList(d) : d));
  },

  updateList(id, body) {
    return request(`/lists/${idOf(id)}`, { method: 'PATCH', body }).then((d) =>
      d ? normalizeList(d) : d,
    );
  },

  deleteList(id) {
    return request(`/lists/${idOf(id)}`, { method: 'DELETE' });
  },

  refreshList(id) {
    return request(`/lists/${idOf(id)}/refresh`, { method: 'POST' }).then((d) =>
      d ? normalizeList(d) : d,
    );
  },

  async clients() {
    const d = await request('/clients');
    return asArray(d, 'clients').map(normalizeClient);
  },

  addClient(body) {
    return request('/clients', { method: 'POST', body }).then((d) =>
      d ? normalizeClient(d) : d,
    );
  },

  updateClient(id, body) {
    return request(`/clients/${idOf(id)}`, { method: 'PATCH', body }).then((d) =>
      d ? normalizeClient(d, { partial: true }) : d,
    );
  },

  setClientServices(id, body) {
    return request(`/clients/${idOf(id)}/services`, { method: 'PUT', body }).then((d) =>
      d ? normalizeClient(d) : d,
    );
  },

  pauseClient(id, minutes) {
    return request(`/clients/${idOf(id)}/pause`, { method: 'POST', body: { minutes } }).then(
      (d) => (d ? normalizeClient(d) : d),
    );
  },

  resumeClient(id) {
    return request(`/clients/${idOf(id)}/pause`, { method: 'DELETE' }).then((d) =>
      d ? normalizeClient(d) : d,
    );
  },

  async devices() {
    const d = await request('/devices');
    return asArray(d, 'devices').map(normalizeDevice);
  },

  patchDevice(key, body) {
    return request(`/devices/${idOf(key)}`, { method: 'PATCH', body }).then((d) =>
      d ? normalizeDevice(d) : d,
    );
  },

  deviceRisk(key, days = 7) {
    return request(`/devices/${idOf(key)}/risk?days=${encodeURIComponent(String(days))}`).then(
      normalizeDeviceRisk,
    );
  },

  async services() {
    const d = await request('/services');
    return asArray(d, 'services').map(normalizeService);
  },

  setServices(enabled) {
    return request('/services', { method: 'PUT', body: { enabled } }).then((d) =>
      asArray(d, 'services').map(normalizeService),
    );
  },

  deleteClient(id) {
    return request(`/clients/${idOf(id)}`, { method: 'DELETE' });
  },

  async queryLog({ limit = 100, offset = 0, blocked, client, q } = {}) {
    const search = typeof q === 'string' ? q.trim() : q;
    const qs = query({ limit, offset, blocked, client, q: search });
    return normalizeLog(await request(`/querylog${qs}`));
  },

  async queryLogSettings() {
    return normalizeQueryLogSettings(await request('/querylog/settings'));
  },

  updateQueryLogSettings(body) {
    return request('/querylog/settings', { method: 'PUT', body }).then(normalizeQueryLogSettings);
  },

  async stats(days = 7) {
    return normalizeStats(await request(`/stats${query({ days })}`));
  },

  async guardian() {
    return normalizeGuardian(await request('/guardian'));
  },

  updateGuardian(body) {
    return request('/guardian', { method: 'PATCH', body }).then(normalizeGuardian);
  },

  pauseGuardian(minutes) {
    return request('/guardian/pause', { method: 'POST', body: { minutes } }).then(
      normalizeGuardian,
    );
  },

  resumeGuardian() {
    return request('/guardian/pause', { method: 'DELETE' }).then(normalizeGuardian);
  },

  addQuota(clientId, body) {
    return request(`/clients/${idOf(clientId)}/quotas`, { method: 'POST', body }).then((d) =>
      d ? normalizeQuota(d) : d,
    );
  },

  updateQuota(id, body) {
    return request(`/quotas/${idOf(id)}`, { method: 'PATCH', body }).then((d) =>
      d ? normalizeQuota(d) : d,
    );
  },

  deleteQuota(id) {
    return request(`/quotas/${idOf(id)}`, { method: 'DELETE' });
  },

  async wireguard() {
    return normalizeWireGuard(await request('/wireguard'));
  },

  async updateWireGuardSettings(body) {
    return normalizeWireGuard(await request('/wireguard/settings', { method: 'PUT', body }));
  },

  async addWireGuardPeer(body) {
    const d = (await request('/wireguard/peers', { method: 'POST', body })) || {};
    const privateKey = d.privateKey ?? d.private_key ?? null;
    const clientConfig = d.clientConfig ?? d.client_config ?? null;
    return {
      peer: d.peer && typeof d.peer === 'object' ? normalizeWireGuardPeer(d.peer) : null,
      privateKey: privateKey === '' ? null : privateKey,
      clientConfig: clientConfig === '' || clientConfig === undefined ? null : clientConfig,
    };
  },

  updateWireGuardPeer(id, body) {
    return request(`/wireguard/peers/${idOf(id)}`, { method: 'PATCH', body }).then((d) =>
      d ? normalizeWireGuardPeer(d) : d,
    );
  },

  deleteWireGuardPeer(id) {
    return request(`/wireguard/peers/${idOf(id)}`, { method: 'DELETE' });
  },

  async timeRequests(status = 'pending', limit) {
    const d = await request(`/time-requests${query({ status, limit })}`);
    return asArray(d, 'requests').map(normalizeTimeRequest);
  },

  approveTimeRequest(id) {
    return request(`/time-requests/${idOf(id)}/approve`, { method: 'POST' }).then((d) =>
      d ? normalizeTimeRequest(d) : d,
    );
  },

  denyTimeRequest(id) {
    return request(`/time-requests/${idOf(id)}/deny`, { method: 'POST' }).then((d) =>
      d ? normalizeTimeRequest(d) : d,
    );
  },
};
