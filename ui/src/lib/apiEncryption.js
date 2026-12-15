// DNS encryption settings, certificate upload and self-signed generation.
import { request } from './api.js';

const optStr = (v) => (v === null || v === undefined || v === '' ? null : String(v));

function normalizeView(d) {
  const v = d && typeof d === 'object' ? d : {};
  const running = v.running && typeof v.running === 'object' ? v.running : {};
  return {
    tlsListen: optStr(v.tlsListen),
    dohListen: optStr(v.dohListen),
    dohPath: typeof v.dohPath === 'string' && v.dohPath ? v.dohPath : '/dns-query',
    certificateConfigured: Boolean(v.certificateConfigured),
    certificateSource: String(v.certificateSource ?? 'none'),
    certificateFingerprint: optStr(v.certificateFingerprint),
    running: { dot: Boolean(running.dot), doh: Boolean(running.doh) },
  };
}

export const encryptionApi = {
  async get() {
    return normalizeView(await request('/encryption'));
  },

  async update(body) {
    return normalizeView(await request('/encryption', { method: 'PUT', body }));
  },

  async uploadCertificate(certPem, keyPem) {
    return normalizeView(
      await request('/encryption/certificate', {
        method: 'POST',
        body: { certPem, keyPem },
      }),
    );
  },

  async selfSigned(names) {
    return normalizeView(
      await request('/encryption/certificate/self-signed', {
        method: 'POST',
        body: { names },
      }),
    );
  },
};
