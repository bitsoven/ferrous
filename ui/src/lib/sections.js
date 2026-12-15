// Section metadata shared by the sidebar navigation and each page heading.
// Top-level sections are grouped in the sidebar; related pages live as hub tabs.
export const SECTIONS = [
  {
    id: 'dashboard',
    group: 'Monitor',
    label: 'Dashboard',
    title: 'Dashboard',
    icon: 'dashboard',
    subtitle: 'Live health of your DNS filter — query volume, cache efficiency and recent activity.',
  },
  {
    id: 'querylog',
    group: 'Monitor',
    label: 'Query log',
    title: 'Query log',
    icon: 'querylog',
    subtitle: 'Every DNS query resolved or blocked, newest first.',
  },
  {
    id: 'clients-devices',
    group: 'Manage',
    label: 'Clients & devices',
    title: 'Clients & devices',
    icon: 'clients',
    subtitle: 'Devices on your network, their lists, quotas and passive inventory.',
  },
  {
    id: 'filtering',
    group: 'Manage',
    label: 'Filtering',
    title: 'Filtering',
    icon: 'filter',
    subtitle: 'Blocklists, presets, custom rules, allowlist, blocked services and blocking mode.',
  },
  {
    id: 'network',
    group: 'Manage',
    label: 'Network',
    title: 'Network',
    icon: 'globe',
    subtitle: 'DNS resolver settings, rewrites, encrypted DNS and DHCP.',
  },
  {
    id: 'guardian',
    group: 'Manage',
    label: 'Guardian',
    title: 'Guardian',
    icon: 'guardian',
    subtitle: 'Pause the whole household and review requests for extra screen time.',
  },
  {
    id: 'wireguard',
    group: 'Manage',
    label: 'WireGuard',
    title: 'WireGuard',
    icon: 'wireguard',
    subtitle: 'Private VPN access so devices can use Ferrous DNS from anywhere.',
  },
  {
    id: 'backup',
    group: 'System',
    label: 'Backup',
    title: 'Backup & restore',
    icon: 'database',
    subtitle: 'Export your non-secret configuration as JSON and restore it from a backup file.',
  },
];

// Headings used by child pages rendered inside the hub tabs. Kept separate from
// SECTIONS so a hub's nav label/title never leaks into an individual page.
const PAGE_META = {
  clients: {
    id: 'clients',
    title: 'Clients',
    subtitle: 'Devices on your network, the lists they use and their screen-time quotas.',
  },
  devices: {
    id: 'devices',
    title: 'Devices',
    subtitle: 'Every device discovered on your network, with names and types you can customise.',
  },
  lists: {
    id: 'lists',
    title: 'Blocklists',
    subtitle: 'Subscriptions that decide what gets blocked or tracked on your network.',
  },
  filters: {
    id: 'filters',
    title: 'Filters',
    subtitle: 'Curated blocklist presets, custom filtering rules, allowlist and blocking mode.',
  },
  services: {
    id: 'services',
    title: 'Blocked services',
    subtitle: 'Block whole apps and services across your network, always or on a schedule.',
  },
  dns: {
    id: 'dns',
    title: 'DNS settings',
    subtitle: 'Upstreams, cache, local rewrites and DNS access controls.',
  },
  encryption: {
    id: 'encryption',
    title: 'Encryption',
    subtitle: 'Encrypted DNS listeners (DoT and DoH) and the TLS certificate they serve.',
  },
  dhcp: {
    id: 'dhcp',
    title: 'DHCP server',
    subtitle: 'Hand out addresses, DNS and gateway settings to devices on your network.',
  },
  stats: {
    id: 'stats',
    title: 'Statistics',
    subtitle: 'Trends for queries and blocked traffic over time.',
  },
};

export const sectionById = (id) =>
  SECTIONS.find((s) => s.id === id) ??
  PAGE_META[id] ??
  (id === 'overview' ? SECTIONS[0] : SECTIONS[0]);
