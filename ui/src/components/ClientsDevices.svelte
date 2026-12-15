<script>
  import Clients from './Clients.svelte';
  import Devices from './Devices.svelte';
  import SegTabs from '../lib/SegTabs.svelte';

  const TABS = [
    { id: 'clients', label: 'Clients' },
    { id: 'devices', label: 'Devices' },
  ];
  const STORAGE_KEY = 'ferrous.hub.clients';
  const DEFAULT_TAB = 'clients';

  function savedTab() {
    try {
      const value = sessionStorage.getItem(STORAGE_KEY);
      return TABS.some((t) => t.id === value) ? value : DEFAULT_TAB;
    } catch {
      return DEFAULT_TAB;
    }
  }

  let active = $state(savedTab());

  function select(id) {
    active = id;
    try {
      sessionStorage.setItem(STORAGE_KEY, id);
    } catch {
      // Storage may be unavailable (private mode); tab still switches in memory.
    }
  }
</script>

<div class="stack hub">
  <SegTabs
    tabs={TABS}
    {active}
    onselect={select}
    ariaLabel="Clients & devices views"
    idPrefix="clients-tab"
    panelPrefix="clients-panel"
    class="hub-tabs"
  />
  <div
    class="hub-panel"
    role="tabpanel"
    id={`clients-panel-${active}`}
    aria-labelledby={`clients-tab-${active}`}
  >
    {#if active === 'clients'}
      <Clients />
    {:else}
      <Devices />
    {/if}
  </div>
</div>

<style>
  .hub {
    gap: 0.95rem;
  }

  .hub-panel {
    min-width: 0;
  }
</style>
