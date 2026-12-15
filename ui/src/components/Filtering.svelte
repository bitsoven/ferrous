<script>
  import Lists from './Lists.svelte';
  import Filters from './Filters.svelte';
  import Services from './Services.svelte';
  import SegTabs from '../lib/SegTabs.svelte';

  const TABS = [
    { id: 'lists', label: 'Blocklists' },
    { id: 'filters', label: 'Presets & rules' },
    { id: 'services', label: 'Blocked services' },
  ];
  const STORAGE_KEY = 'ferrous.hub.filtering';
  const DEFAULT_TAB = 'lists';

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
    ariaLabel="Filtering views"
    idPrefix="filtering-tab"
    panelPrefix="filtering-panel"
    class="hub-tabs"
  />
  <div
    class="hub-panel"
    role="tabpanel"
    id={`filtering-panel-${active}`}
    aria-labelledby={`filtering-tab-${active}`}
  >
    {#if active === 'lists'}
      <Lists />
    {:else if active === 'filters'}
      <Filters />
    {:else}
      <Services />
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
