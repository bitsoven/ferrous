<script>
  import Clients from './Clients.svelte';
  import Devices from './Devices.svelte';

  const TABS = [
    { id: 'clients', label: 'Clients' },
    { id: 'devices', label: 'Devices' },
  ];
  let active = $state('clients');
</script>

<div class="stack">
  <div class="seg hub-tabs" role="group" aria-label="Clients and devices sections">
    {#each TABS as t (t.id)}
      <button type="button" aria-pressed={active === t.id} onclick={() => (active = t.id)}>
        {t.label}
      </button>
    {/each}
  </div>
  {#if active === 'clients'}
    <Clients />
  {:else}
    <Devices />
  {/if}
</div>
