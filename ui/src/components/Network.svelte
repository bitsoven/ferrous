<script>
  import Dns from './Dns.svelte';
  import Encryption from './Encryption.svelte';
  import Dhcp from './Dhcp.svelte';

  const TABS = [
    { id: 'dns', label: 'DNS' },
    { id: 'encryption', label: 'Encryption' },
    { id: 'dhcp', label: 'DHCP' },
  ];
  const STORAGE_KEY = 'ferrous.network.tab';

  function initialTab() {
    try {
      const saved = sessionStorage.getItem(STORAGE_KEY);
      if (TABS.some((t) => t.id === saved)) return saved;
    } catch {
      // sessionStorage can be unavailable in privacy-restricted contexts.
    }
    return 'dns';
  }

  function rememberTab(id) {
    try {
      sessionStorage.setItem(STORAGE_KEY, id);
    } catch {
      // Persistence is best-effort.
    }
  }

  let active = $state(initialTab());

  function select(id) {
    active = id;
    rememberTab(id);
  }

  function onTabKeydown(event) {
    const keys = { ArrowRight: 1, ArrowLeft: -1 };
    const current = TABS.findIndex((t) => t.id === active);
    let next = current;
    if (event.key in keys) next = (current + keys[event.key] + TABS.length) % TABS.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = TABS.length - 1;
    else return;
    event.preventDefault();
    const tab = TABS[next];
    select(tab.id);
    event.currentTarget.querySelector(`#network-tab-${tab.id}`)?.focus();
  }
</script>

<div class="stack">
  <div
    class="seg hub-tabs"
    role="tablist"
    tabindex="-1"
    aria-label="Network sections"
    onkeydown={onTabKeydown}
  >
    {#each TABS as t (t.id)}
      <button
        type="button"
        role="tab"
        id={`network-tab-${t.id}`}
        aria-selected={active === t.id}
        aria-controls={`network-panel-${t.id}`}
        tabindex={active === t.id ? 0 : -1}
        onclick={() => select(t.id)}
      >
        {t.label}
      </button>
    {/each}
  </div>
  <div
    class="network-panel"
    role="tabpanel"
    id={`network-panel-${active}`}
    aria-labelledby={`network-tab-${active}`}
  >
    {#if active === 'dns'}
      <Dns />
    {:else if active === 'encryption'}
      <Encryption />
    {:else}
      <Dhcp />
    {/if}
  </div>
</div>

<style>
  .hub-tabs button[aria-selected='true'] {
    background: var(--surface);
    color: var(--accent-ink);
    box-shadow:
      var(--shadow-sm),
      inset 0 0 0 1px color-mix(in srgb, var(--accent) 28%, transparent);
  }

  .hub-tabs button:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .network-panel {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
</style>
