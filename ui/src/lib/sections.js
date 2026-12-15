// Section metadata shared by the sidebar navigation and each page heading.
export const SECTIONS = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    title: 'Dashboard',
    icon: 'dashboard',
    subtitle: 'Live health of your DNS filter — query volume, cache efficiency and recent activity.',
  },
  {
    id: 'lists',
    label: 'Lists',
    title: 'Blocklists',
    icon: 'lists',
    subtitle: 'Subscriptions that decide what gets blocked or tracked on your network.',
  },
  {
    id: 'clients',
    label: 'Clients',
    title: 'Clients',
    icon: 'clients',
    subtitle: 'Devices on your network, the lists they use and their screen-time quotas.',
  },
  {
    id: 'devices',
    label: 'Devices',
    title: 'Devices',
    icon: 'devices',
    subtitle: 'Every device discovered on your network, with names and types you can customise.',
  },
  {
    id: 'services',
    label: 'Blocked services',
    title: 'Blocked services',
    icon: 'services',
    subtitle: 'Block whole apps and services across your network, always or on a schedule.',
  },
  {
    id: 'filters',
    label: 'Filters',
    title: 'Filters',
    icon: 'filter',
    subtitle: 'Curated blocklist presets, custom filtering rules, allowlist and blocking mode.',
  },
  {
    id: 'dns',
    label: 'DNS',
    title: 'DNS settings',
    icon: 'dns',
    subtitle: 'Upstreams, cache, rewrites, Safe Search and DNS access controls.',
  },
  {
    id: 'dhcp',
    label: 'DHCP',
    title: 'DHCP server',
    icon: 'dhcp',
    subtitle: 'Hand out addresses, DNS and gateway settings to devices on your network.',
  },
  {
    id: 'wireguard',
    label: 'WireGuard',
    title: 'WireGuard',
    icon: 'wireguard',
    subtitle: 'Private VPN access so devices can use Ferrous DNS from anywhere.',
  },
  {
    id: 'guardian',
    label: 'Guardian',
    title: 'Guardian',
    icon: 'guardian',
    subtitle: 'Pause the whole household and review requests for extra screen time.',
  },
  {
    id: 'querylog',
    label: 'Query log',
    title: 'Query log',
    icon: 'querylog',
    subtitle: 'Every DNS query resolved or blocked, newest first.',
  },
  {
    id: 'stats',
    label: 'Stats',
    title: 'Statistics',
    icon: 'stats',
    subtitle: 'Trends for queries and blocked traffic over time.',
  },
];

export const sectionById = (id) => SECTIONS.find((s) => s.id === id) ?? SECTIONS[0];
