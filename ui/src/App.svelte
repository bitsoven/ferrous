<script>
  import { getToken, onUnauthorized, setToken } from './lib/api.js';
  import TokenPrompt from './components/TokenPrompt.svelte';
  import Dashboard from './components/Dashboard.svelte';
  import Lists from './components/Lists.svelte';
  import Clients from './components/Clients.svelte';
  import Guardian from './components/Guardian.svelte';
  import QueryLog from './components/QueryLog.svelte';
  import Stats from './components/Stats.svelte';

  const TABS = [
    { id: 'dashboard', label: 'Dashboard' },
    { id: 'lists', label: 'Lists' },
    { id: 'clients', label: 'Clients' },
    { id: 'guardian', label: 'Guardian' },
    { id: 'querylog', label: 'Query log' },
    { id: 'stats', label: 'Stats' },
  ];

  let tab = $state('dashboard');
  // Bumped whenever the token changes so the active tab remounts and refetches.
  let epoch = $state(0);
  let promptOpen = $state(false);
  let promptRejected = $state(false);
  let hasToken = $state(false);

  hasToken = Boolean(getToken());

  // Any 401 from any tab opens the token prompt.
  onUnauthorized(() => {
    promptRejected = true;
    promptOpen = true;
  });

  function openPrompt() {
    promptRejected = false;
    promptOpen = true;
  }

  function saveToken(value) {
    setToken(value);
    hasToken = Boolean(value);
    promptOpen = false;
    promptRejected = false;
    epoch += 1;
  }

  function cancelPrompt() {
    promptOpen = false;
    promptRejected = false;
  }
</script>

<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <strong>Ferrous</strong>
      <span class="small muted">DNS filter</span>
    </div>
    <button class="btn btn-sm" onclick={openPrompt} aria-label="Set API token">
      {hasToken ? 'API token ●' : 'API token'}
    </button>
  </div>
  <nav class="tabs" aria-label="Admin sections">
    {#each TABS as t (t.id)}
      <button type="button" aria-current={tab === t.id ? 'page' : undefined} onclick={() => (tab = t.id)}>
        {t.label}
      </button>
    {/each}
  </nav>
</header>

<main>
  {#key `${tab}:${epoch}`}
    {#if tab === 'dashboard'}
      <Dashboard />
    {:else if tab === 'lists'}
      <Lists />
    {:else if tab === 'clients'}
      <Clients />
    {:else if tab === 'guardian'}
      <Guardian />
    {:else if tab === 'querylog'}
      <QueryLog />
    {:else if tab === 'stats'}
      <Stats />
    {/if}
  {/key}
</main>

<TokenPrompt
  open={promptOpen}
  rejected={promptRejected}
  onsave={saveToken}
  oncancel={cancelPrompt}
/>
