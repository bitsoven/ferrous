<script>
  // Inline 24px stroke icons. Static, trusted path markup only.
  let { name, size = 18, stroke = 1.8, class: cls = '' } = $props();

  const ICONS = {
    dashboard:
      '<rect x="3" y="3" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="2"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="2"/>',
    lists:
      '<path d="M12 3l7 3v5.2c0 4.5-2.9 8.3-7 10.1-4.1-1.8-7-5.6-7-10.1V6z"/><path d="M9 12.2l2.1 2.1 4-4.2"/>',
    clients:
      '<rect x="2.5" y="4" width="13" height="9" rx="2"/><path d="M6 17h5"/><path d="M8.5 13v4"/><rect x="16.5" y="8.5" width="5" height="11.5" rx="1.6"/><path d="M18.7 17.3h0.6"/>',
    devices:
      '<rect x="3" y="4.5" width="12" height="8.5" rx="1.8"/><path d="M2 16.5h14"/><rect x="17" y="8" width="4.5" height="10.5" rx="1.4"/><path d="M18.9 16.4h.7"/>',
    services:
      '<rect x="3.5" y="3.5" width="7" height="7" rx="2"/><rect x="13.5" y="3.5" width="7" height="7" rx="2"/><rect x="3.5" y="13.5" width="7" height="7" rx="2"/><path d="M14 14l6 6"/><path d="M20 14l-6 6"/>',
    filter:
      '<path d="M4 5h16l-6.2 7.1v5.2l-3.6 1.8v-7z"/><path d="M9.5 3.2l1.6 1.8"/><path d="M13 3.2l-1.6 1.8"/>',
    dns: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
    dhcp:
      '<rect x="3" y="4" width="18" height="6.8" rx="2"/><rect x="3" y="13.2" width="18" height="6.8" rx="2"/><path d="M7 7.4h.2"/><path d="M7 16.6h.2"/><path d="M16.5 7.4h1.5"/><path d="M16.5 16.6h1.5"/>',
    chat: '<path d="M4 6.2A2.7 2.7 0 016.7 3.5h10.6A2.7 2.7 0 0120 6.2v6.6a2.7 2.7 0 01-2.7 2.7H10l-4.6 4v-4A2.7 2.7 0 014 12.8z"/><path d="M8 8.2h8"/><path d="M8 11.2h5"/>',
    play: '<circle cx="12" cy="12" r="9"/><path d="M10.2 8.4l5 3.6-5 3.6z"/>',
    music:
      '<path d="M9.5 17.5V6.2l9-1.8v11"/><circle cx="7.1" cy="17.6" r="2.4"/><circle cx="16.1" cy="15.6" r="2.4"/>',
    cart: '<circle cx="9.6" cy="19.2" r="1.3"/><circle cx="16.8" cy="19.2" r="1.3"/><path d="M3 4.5h2.4l2.2 10.2h10.2l1.8-7.2H6.1"/>',
    gamepad:
      '<path d="M7.6 8h8.8a4.4 4.4 0 014.2 5.7l-.9 3a2.3 2.3 0 01-4.1.8L14 16h-4l-1.6 1.5a2.3 2.3 0 01-4.1-.8l-.9-3A4.4 4.4 0 017.6 8z"/><path d="M7.5 11.2v3"/><path d="M6 12.7h3"/><path d="M16 11.4h.01"/><path d="M18 13.4h.01"/>',
    wireguard:
      '<circle cx="8" cy="15.5" r="4.2"/><path d="M11 12.5L20.5 3"/><path d="M16.8 6.7l3 3"/><path d="M14.2 9.3l2.4 2.4"/>',
    guardian:
      '<path d="M12 3l7 3v5.2c0 4.5-2.9 8.3-7 10.1-4.1-1.8-7-5.6-7-10.1V6z"/><path d="M12 15.6s-3-1.8-3-3.9a1.7 1.7 0 013-1.05 1.7 1.7 0 013 1.05c0 2.1-3 3.9-3 3.9z"/>',
    querylog:
      '<path d="M4 6h16"/><path d="M4 11.5h9"/><path d="M4 17h6"/><circle cx="16.5" cy="15" r="3.2"/><path d="M18.9 17.4L21.5 20"/>',
    stats:
      '<rect x="3.5" y="12" width="4.2" height="8.5" rx="1.4"/><rect x="9.9" y="5.5" width="4.2" height="15" rx="1.4"/><rect x="16.3" y="9" width="4.2" height="11.5" rx="1.4"/>',
    refresh:
      '<path d="M20 11.5a8 8 0 00-14.2-4.6L4 8.8"/><path d="M4 4.2v4.6h4.6"/><path d="M4 12.5a8 8 0 0014.2 4.6L20 15.2"/><path d="M20 19.8v-4.6h-4.6"/>',
    'arrow-up': '<path d="M12 19V5"/><path d="M6 11l6-6 6 6"/>',
    menu: '<path d="M4 7h16"/><path d="M4 12h16"/><path d="M4 17h16"/>',
    x: '<path d="M6 6l12 12"/><path d="M18 6L6 18"/>',
    lock:
      '<rect x="4.5" y="10.5" width="15" height="10" rx="2.4"/><path d="M8 10.5V7.8a4 4 0 018 0v2.7"/><path d="M12 14.6v2.2"/>',
    logout:
      '<path d="M9.5 4H6.2A2.2 2.2 0 004 6.2v11.6A2.2 2.2 0 006.2 20h3.3"/><path d="M15.5 8l4 4-4 4"/><path d="M19.5 12H9.5"/>',
    user: '<circle cx="12" cy="8" r="3.6"/><path d="M4.8 20a7.2 7.2 0 0114.4 0"/>',
    plus: '<path d="M12 5v14"/><path d="M5 12h14"/>',
    trash:
      '<path d="M4 7h16"/><path d="M9.5 7V4.6h5V7"/><path d="M6.6 7l.8 12a1.8 1.8 0 001.8 1.7h5.6a1.8 1.8 0 001.8-1.7l.8-12"/><path d="M10 11v6"/><path d="M14 11v6"/>',
    edit: '<path d="M4 20h4L19.2 8.8a2.83 2.83 0 00-4-4L4 16z"/><path d="M13.6 6.4l4 4"/>',
    check: '<path d="M5 12.6l4.4 4.4L19 7.4"/>',
    alert:
      '<path d="M12 4.2l8.8 15.4H3.2z"/><path d="M12 10v4.2"/><path d="M12 17.2v.2"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.8v.2"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7.4V12l3.1 2"/>',
    ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
    globe:
      '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
    zap: '<path d="M13 3L5.2 13.5h5.9L10.4 21 18.8 10.5h-6z"/>',
    database:
      '<ellipse cx="12" cy="6" rx="7.5" ry="3"/><path d="M4.5 6v6c0 1.65 3.4 3 7.5 3s7.5-1.35 7.5-3V6"/><path d="M4.5 12v6c0 1.65 3.4 3 7.5 3s7.5-1.35 7.5-3v-6"/>',
    layers: '<path d="M12 3l9 4.8-9 4.8-9-4.8z"/><path d="M3 12.4l9 4.8 9-4.8"/><path d="M3 16.8l9 4.8 9-4.8"/>',
    activity: '<path d="M3 12h4.2l2.6-7.2 4.8 14.4L17.2 12H21"/>',
    server:
      '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.2"/><path d="M7 16.5h.2"/>',
    copy:
      '<rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2.4"/><path d="M15.5 8.5V6.3A2.3 2.3 0 0013.2 4H6.3A2.3 2.3 0 004 6.3v6.9a2.3 2.3 0 002.3 2.3h2.2"/>',
    'chevron-left': '<path d="M14.5 6l-6 6 6 6"/>',
    'chevron-right': '<path d="M9.5 6l6 6-6 6"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.6 4.6"/>',
    inbox:
      '<path d="M3.5 13l2.8-8h11.4l2.8 8v5a2 2 0 01-2 2h-13a2 2 0 01-2-2z"/><path d="M3.5 13h5l1.2 2.5h4.6L15.5 13h5"/>',
    shield:
      '<path d="M12 3l7 3v5.2c0 4.5-2.9 8.3-7 10.1-4.1-1.8-7-5.6-7-10.1V6z"/>',
    send: '<path d="M20.5 3.5L10 14"/><path d="M20.5 3.5l-6.4 17.8-4-7.3-7.6-4z"/>',
    heart:
      '<path d="M12 20s-7.5-4.6-7.5-10A4.3 4.3 0 0112 7.6 4.3 4.3 0 0119.5 10c0 5.4-7.5 10-7.5 10z"/>',
    gauge: '<path d="M4 17.5a8.5 8.5 0 1116 0"/><path d="M12 14.5l4.2-4.8"/><circle cx="12" cy="14.7" r="1.3"/>',
    hourglass:
      '<path d="M6.5 3.5h11"/><path d="M6.5 20.5h11"/><path d="M7.5 3.5v3.2c0 2 1.5 3.6 4.5 5.3 3-1.7 4.5-3.3 4.5-5.3V3.5"/><path d="M7.5 20.5v-3.2c0-2 1.5-3.6 4.5-5.3 3 1.7 4.5 3.3 4.5 5.3v3.2"/>',
  };
</script>

<svg
  class="icon {cls}"
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width={stroke}
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  focusable="false"
>
  {@html ICONS[name] ?? ''}
</svg>
