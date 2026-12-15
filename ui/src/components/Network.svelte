<script>
  import Dns from './Dns.svelte';
  import Encryption from './Encryption.svelte';
  import Dhcp from './Dhcp.svelte';

  const TABS = [
    { id: 'dns', label: 'DNS' },
    { id: 'encryption', label: 'Encryption' },
    { id: 'dhcp', label: 'DHCP' },
  ];
  let active = $state('dns');
</script>

<div class="stack">
  <div class="seg hub-tabs" role="group" aria-label="Network sections">
    {#each TABS as t (t.id)}
      <button type="button" aria-pressed={active === t.id} onclick={() => (active = t.id)}>
        {t.label}
      </button>
    {/each}
  </div>
  {#if active === 'dns'}
    <Dns />
  {:else if active === 'encryption'}
    <Encryption />
  {:else}
    <Dhcp />
  {/if}
</div>
