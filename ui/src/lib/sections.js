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
