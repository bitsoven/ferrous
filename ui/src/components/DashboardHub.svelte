<script>
  import Dashboard from './Dashboard.svelte';
  import Stats from './Stats.svelte';
  import SegTabs from '../lib/SegTabs.svelte';

  let { update = null, updateChecking = false, updateError = '', oncheck = null } = $props();

  const TABS = [
    { id: 'overview', label: 'Overview' },
    { id: 'stats', label: 'Statistics' },
  ];
  const STORAGE_KEY = 'ferrous.hub.dashboard';
  const DEFAULT_TAB = 'overview';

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
    ariaLabel="Dashboard views"
    idPrefix="dashboard-tab"
    panelPrefix="dashboard-panel"
    class="hub-tabs"
  />
  <div
    class="hub-panel"
    role="tabpanel"
    id={`dashboard-panel-${active}`}
    aria-labelledby={`dashboard-tab-${active}`}
  >
    {#if active === 'overview'}
      <Dashboard {update} {updateChecking} {updateError} {oncheck} />
    {:else}
      <Stats />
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
