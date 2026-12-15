<script>
  import Lists from './Lists.svelte';
  import Filters from './Filters.svelte';
  import Services from './Services.svelte';

  const TABS = [
    { id: 'lists', label: 'Blocklists' },
    { id: 'filters', label: 'Presets & rules' },
    { id: 'services', label: 'Blocked services' },
  ];
  let active = $state('lists');
</script>

<div class="stack">
  <div class="seg hub-tabs" role="group" aria-label="Filtering sections">
    {#each TABS as t (t.id)}
      <button type="button" aria-pressed={active === t.id} onclick={() => (active = t.id)}>
        {t.label}
      </button>
    {/each}
  </div>
  {#if active === 'lists'}
    <Lists />
  {:else if active === 'filters'}
    <Filters />
  {:else}
    <Services />
  {/if}
</div>
