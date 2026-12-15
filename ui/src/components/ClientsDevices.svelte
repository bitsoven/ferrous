<script>
  import Clients from './Clients.svelte';
  import Devices from './Devices.svelte';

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

  function onTabKey(event, index) {
    let next = null;
    if (event.key === 'ArrowRight') next = (index + 1) % TABS.length;
    else if (event.key === 'ArrowLeft') next = (index - 1 + TABS.length) % TABS.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = TABS.length - 1;
    if (next === null) return;
    event.preventDefault();
    select(TABS[next].id);
    event.currentTarget.parentElement.querySelectorAll('[role="tab"]')[next]?.focus();
  }
</script>

<div class="stack hub">
  <div class="seg hub-tabs" role="tablist" aria-label="Clients &amp; devices views">
    {#each TABS as t, i (t.id)}
      <button
        type="button"
        role="tab"
        id={`clients-tab-${t.id}`}
        aria-selected={active === t.id}
        aria-controls={`clients-panel-${t.id}`}
        tabindex={active === t.id ? 0 : -1}
        onclick={() => select(t.id)}
        onkeydown={(event) => onTabKey(event, i)}
      >
        {t.label}
      </button>
    {/each}
  </div>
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

  .hub-tabs {
    padding: 4px;
    gap: 3px;
    border-radius: 13px;
  }

  .hub-tabs button {
    min-height: 2.25rem;
    padding: 0.4rem 1rem;
    border-radius: 9px;
    font-size: 0.86rem;
  }

  .hub-tabs button[aria-selected='true'] {
    background: var(--surface);
    color: var(--accent-ink);
    box-shadow:
      var(--shadow-sm),
      inset 0 0 0 1px color-mix(in srgb, var(--accent) 28%, transparent);
  }

  .hub-panel {
    min-width: 0;
  }

  @media (max-width: 640px) {
    .hub-tabs {
      align-self: stretch;
      width: 100%;
      padding: 4px;
      border-radius: 12px;
    }

    .hub-tabs button {
      flex: 1 0 auto;
      justify-content: center;
      min-height: 2.75rem;
      padding: 0.45rem 0.65rem;
    }
  }
</style>
