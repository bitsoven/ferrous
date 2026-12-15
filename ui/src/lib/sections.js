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
    id: 'clients',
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

export const sectionById = (id) => SECTIONS.find((s) => s.id === id) ?? SECTIONS[0];
