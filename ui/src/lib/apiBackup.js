// Versioned configuration backup/restore endpoints.
import { request } from './api.js';

const list = (value) => (Array.isArray(value) ? value : []);

// Counts records present in a backup document for UI previews and summaries.
export function backupCounts(doc) {
  const data = doc && typeof doc === 'object' && doc.data && typeof doc.data === 'object' ? doc.data : {};
  const clients = list(data.clients);
  return {
    lists: list(data.lists).length,
    clients: clients.length,
    quotas: clients.reduce((total, client) => total + list(client?.quotas).length, 0),
    services: list(data.services).length,
    rules: list(data.rules).length,
    rewrites: list(data.rewrites).length,
    staticLeases: list(data.dhcp?.staticLeases).length,
    devices: list(data.devices).length,
  };
}

export function restoreCountEntries(restored) {
  const r = restored && typeof restored === 'object' ? restored : {};
  const labels = [
    ['lists', 'Lists'],
    ['clients', 'Clients'],
    ['quotas', 'Quotas'],
    ['listAssignments', 'List assignments'],
    ['services', 'Blocked services'],
    ['rules', 'Custom rules'],
    ['rewrites', 'Rewrites'],
    ['staticLeases', 'Static leases'],
    ['devices', 'Device overrides'],
    ['alertCategories', 'Alert categories'],
  ];
  return labels.map(([key, label]) => ({ key, label, value: Number(r[key]) || 0 }));
}

export const apiBackup = {
  download() {
    return request('/backup');
  },

  restore(document) {
    return request('/backup/restore', { method: 'POST', body: document });
  },
};
