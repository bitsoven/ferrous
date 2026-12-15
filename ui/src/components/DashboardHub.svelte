<script>
  import Dashboard from './Dashboard.svelte';
  import Stats from './Stats.svelte';

  let { update = null, updateChecking = false, updateError = '', oncheck = null } = $props();

  const TABS = [
    { id: 'overview', label: 'Overview' },
    { id: 'stats', label: 'Statistics' },
  ];
  let active = $state('overview');
</script>

<div class="stack">
  <div class="seg hub-tabs" role="group" aria-label="Dashboard sections">
    {#each TABS as t (t.id)}
      <button type="button" aria-pressed={active === t.id} onclick={() => (active = t.id)}>
        {t.label}
      </button>
    {/each}
  </div>
  {#if active === 'overview'}
    <Dashboard {update} {updateChecking} {updateError} {oncheck} />
  {:else}
    <Stats />
  {/if}
</div>
