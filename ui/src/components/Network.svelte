<script>
  import Dns from './Dns.svelte';
  import Encryption from './Encryption.svelte';
  import Dhcp from './Dhcp.svelte';
  import SegTabs from '../lib/SegTabs.svelte';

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

  let active = $state(initialTab());

  function select(id) {
    active = id;
    try {
      sessionStorage.setItem(STORAGE_KEY, id);
    } catch {
      // Persistence is best-effort.
    }
  }
</script>

<div class="stack">
  <SegTabs
    tabs={TABS}
    {active}
    onselect={select}
    ariaLabel="Network sections"
    idPrefix="network-tab"
    panelPrefix="network-panel"
    class="hub-tabs"
  />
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
  .network-panel {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
</style>
