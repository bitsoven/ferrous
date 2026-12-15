// DNS settings, rewrites and Safe Search endpoints.
import { request } from './api.js';

const asList = (data) => (Array.isArray(data) ? data : []);

function normalizeRewrite(r) {
  return {
    id: r.id,
    domain: String(r.domain ?? ''),
    answer: String(r.answer ?? ''),
    kind: String(r.kind ?? '').toUpperCase(),
    createdUnix: Number(r.createdUnix ?? r.created_unix ?? 0),
  };
}

const idOf = (id) => encodeURIComponent(String(id));

export const dnsApi = {
  settings() {
    return request('/dns');
  },

  saveSettings(body) {
    return request('/dns', { method: 'PUT', body });
  },

  async rewrites() {
    return asList(await request('/rewrites')).map(normalizeRewrite);
  },

  async addRewrite(body) {
    return normalizeRewrite((await request('/rewrites', { method: 'POST', body })) || {});
  },

  async patchRewrite(id, body) {
    return normalizeRewrite(
      (await request(`/rewrites/${idOf(id)}`, { method: 'PATCH', body })) || {},
    );
  },

  deleteRewrite(id) {
    return request(`/rewrites/${idOf(id)}`, { method: 'DELETE' });
  },

  async safety() {
    const d = (await request('/safety')) || {};
    return { safeSearchEnabled: Boolean(d.safeSearchEnabled ?? d.safe_search_enabled) };
  },

  async saveSafety(enabled) {
    const d =
      (await request('/safety', {
        method: 'PUT',
        body: { safeSearchEnabled: Boolean(enabled) },
      })) || {};
    return { safeSearchEnabled: Boolean(d.safeSearchEnabled ?? d.safe_search_enabled) };
  },
};
