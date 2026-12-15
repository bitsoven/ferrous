// DHCP server API helpers: thin normalizers over the shared request() wrapper.
import { request, asArray } from './api.js';

const str = (v) => (v === null || v === undefined ? '' : String(v));

const optStr = (v) => (v === null || v === undefined || v === '' ? null : String(v));

const optNum = (v) => {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};

const num = (v, fallback = 0) => (Number.isFinite(Number(v)) ? Number(v) : fallback);

function normalizeSettings(d) {
  const v = d && typeof d === 'object' ? d : {};
  return {
    enabled: Boolean(v.enabled),
    running: Boolean(v.running),
    listen: str(v.listen),
    rangeStart: str(v.rangeStart),
    rangeEnd: str(v.rangeEnd),
    subnetMask: str(v.subnetMask),
    gateway: str(v.gateway),
    leaseTimeSecs: num(v.leaseTimeSecs, 86400),
    dnsServers: Array.isArray(v.dnsServers) ? v.dnsServers.map(String) : [],
    activeLeases: num(v.activeLeases),
  };
}

function normalizeLease(l) {
  const x = l && typeof l === 'object' ? l : {};
  return {
    mac: str(x.mac),
    ip: str(x.ip),
    hostname: optStr(x.hostname),
    expiresUnix: optNum(x.expiresUnix),
    static: Boolean(x.static ?? x.isStatic),
  };
}

function normalizeStaticLease(s) {
  const x = s && typeof s === 'object' ? s : {};
  return {
    id: x.id,
    mac: str(x.mac),
    ip: str(x.ip),
    hostname: optStr(x.hostname),
  };
}

// Read endpoints may return a bare array or a keyed object; accept both.
const listOf = (data, key) => asArray(data, key).map(normalizeLease);

const idOf = (id) => encodeURIComponent(String(id));

export const dhcpApi = {
  async settings() {
    return normalizeSettings(await request('/dhcp'));
  },

  async updateSettings(body) {
    return normalizeSettings(await request('/dhcp', { method: 'PUT', body }));
  },

  async leases() {
    return listOf(await request('/dhcp/leases'), 'leases');
  },

  async staticLeases() {
    return asArray(await request('/dhcp/static-leases'), 'staticLeases').map(normalizeStaticLease);
  },

  async addStaticLease(body) {
    return normalizeStaticLease(
      await request('/dhcp/static-leases', { method: 'POST', body }),
    );
  },

  async updateStaticLease(id, body) {
    return normalizeStaticLease(
      await request(`/dhcp/static-leases/${idOf(id)}`, { method: 'PATCH', body }),
    );
  },

  deleteStaticLease(id) {
    return request(`/dhcp/static-leases/${idOf(id)}`, { method: 'DELETE' });
  },
};
