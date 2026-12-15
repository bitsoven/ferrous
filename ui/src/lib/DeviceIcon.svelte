<script>
  // Inline 24px stroke glyphs for device types. Static, trusted path markup only.
  let { type = 'other', size = 20, stroke = 1.7 } = $props();

  const ICONS = {
    phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.4"/><path d="M10.5 18.4h3"/>',
    tablet: '<rect x="4.5" y="2.5" width="15" height="19" rx="2.4"/><path d="M10.5 18.4h3"/>',
    laptop:
      '<rect x="4.5" y="4.5" width="15" height="10" rx="2"/><path d="M2 19h20"/><path d="M9 19h6"/>',
    desktop:
      '<rect x="3" y="4" width="11" height="9" rx="1.8"/><path d="M5.5 17h6"/><path d="M8.5 13v4"/><rect x="16.5" y="4" width="4.5" height="16" rx="1.6"/><path d="M18.2 7.2h1.1"/><path d="M18.2 16.5h1.1"/>',
    tv: '<rect x="2.5" y="4.5" width="19" height="12.5" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>',
    console:
      '<path d="M7.6 8h8.8a4.4 4.4 0 014.2 5.7l-.9 3a2.3 2.3 0 01-4.1.8L14 16h-4l-1.6 1.5a2.3 2.3 0 01-4.1-.8l-.9-3A4.4 4.4 0 017.6 8z"/><path d="M7.5 11.2v3"/><path d="M6 12.7h3"/><path d="M16 11.4h.01"/><path d="M18 13.4h.01"/>',
    speaker:
      '<rect x="6" y="2.5" width="12" height="19" rx="2.6"/><circle cx="12" cy="14.5" r="3"/><path d="M12 6.6h.01"/>',
    iot: '<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 3v4"/><path d="M15 3v4"/><path d="M9 17v4"/><path d="M15 17v4"/><path d="M3 9h4"/><path d="M3 15h4"/><path d="M17 9h4"/><path d="M17 15h4"/>',
    printer:
      '<path d="M7 8V3.5h10V8"/><rect x="3.5" y="8" width="17" height="8.5" rx="2"/><rect x="7" y="14" width="10" height="6.5" rx="1.2"/><path d="M17 11.4h.01"/>',
    router:
      '<rect x="3" y="13" width="18" height="6.5" rx="2"/><path d="M7 16.2h.01"/><path d="M10 16.2h.01"/><path d="M12 10V7.5"/><path d="M8.6 6.6a4.8 4.8 0 016.8 0"/>',
    server:
      '<rect x="4" y="3.5" width="16" height="7" rx="2"/><rect x="4" y="13.5" width="16" height="7" rx="2"/><path d="M8 7h.01"/><path d="M8 17h.01"/><path d="M12 7h4"/><path d="M12 17h4"/>',
    other:
      '<rect x="4" y="4" width="16" height="16" rx="3.2"/><path d="M9 9.6h.01"/><path d="M15 9.6h.01"/><path d="M9 15h6"/>',
  };
</script>

<svg
  class="icon"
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
  {@html ICONS[type] ?? ICONS.other}
</svg>
