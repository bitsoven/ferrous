<script>
  import { onMount } from 'svelte';
  import { api, onUnauthorized } from './lib/api.js';
  import Login from './components/Login.svelte';
  import ChangePassword from './components/ChangePassword.svelte';
  import Dashboard from './components/Dashboard.svelte';
  import Lists from './components/Lists.svelte';
  import Clients from './components/Clients.svelte';
  import WireGuard from './components/WireGuard.svelte';
  import Guardian from './components/Guardian.svelte';
  import QueryLog from './components/QueryLog.svelte';
  import Stats from './components/Stats.svelte';

  const TABS = [
    { id: 'dashboard', label: 'Dashboard' },
    { id: 'lists', label: 'Lists' },
    { id: 'clients', label: 'Clients' },
    { id: 'wireguard', label: 'WireGuard' },
    { id: 'guardian', label: 'Guardian' },
    { id: 'querylog', label: 'Query log' },
    { id: 'stats', label: 'Stats' },
  ];

  let phase = $state('checking'); // checking | login | ready | error
  let sessionError = $state('');
  let expired = $state(false);
  let user = $state(null);
  // Bumped after sign-in and session expiry so the active tab remounts and refetches.
  let epoch = $state(0);
  let tab = $state('dashboard');
  let changeOpen = $state(false);
  let menuEl = $state(null);
  let menuOpen = $state(false);

  async function checkSession() {
    phase = 'checking';
    sessionError = '';
    try {
      const s = await api.session();
      if (s?.authRequired && !s?.authenticated) {
        user = null;
        phase = 'login';
      } else {
        user = s?.user ?? null;
        phase = 'ready';
        epoch += 1;
      }
    } catch (e) {
      sessionError = e.message;
      phase = 'error';
    }
  }

  onMount(checkSession);

  // Any 401 from a protected call returns to the login screen; tab selection is kept.
  onUnauthorized(() => {
    if (phase !== 'ready') return;
    user = null;
    expired = true;
    changeOpen = false;
    menuOpen = false;
    phase = 'login';
  });

  function onLoggedIn(nextUser) {
    user = nextUser;
    expired = false;
    phase = 'ready';
    epoch += 1;
  }

  async function logout() {
    menuOpen = false;
    try {
      await api.logout();
    } catch {
      // Return to login even if the request failed (e.g. session already gone).
    }
    user = null;
    expired = false;
    changeOpen = false;
    phase = 'login';
  }

  function openChangePassword() {
    menuOpen = false;
    changeOpen = true;
  }

  function onWindowClick(event) {
    if (menuOpen && menuEl && !menuEl.contains(event.target)) menuOpen = false;
  }

  function onWindowKeydown(event) {
    if (event.key === 'Escape' && menuOpen) menuOpen = false;
  }
</script>

<svelte:window onclick={onWindowClick} onkeydown={onWindowKeydown} />

{#if phase === 'ready'}
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <strong>Ferrous</strong>
        <span class="small muted brand-sub">DNS filter</span>
      </div>
      {#if user}
        <div class="account">
          <details bind:this={menuEl} bind:open={menuOpen}>
            <summary class="btn btn-sm account-trigger">
              <span class="account-user">{user.username}</span>
              <span aria-hidden="true">▾</span>
            </summary>
            <div class="account-menu">
              <button type="button" onclick={openChangePassword}>Change password</button>
            </div>
          </details>
          <button type="button" class="btn btn-sm" onclick={logout}>Logout</button>
        </div>
      {:else}
        <span class="small muted">Open mode</span>
      {/if}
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
      {:else if tab === 'wireguard'}
        <WireGuard />
      {:else if tab === 'guardian'}
        <Guardian />
      {:else if tab === 'querylog'}
        <QueryLog />
      {:else if tab === 'stats'}
        <Stats />
      {/if}
    {/key}
  </main>

  <ChangePassword open={changeOpen} onclose={() => (changeOpen = false)} />
{:else if phase === 'checking'}
  <main class="auth-shell" aria-busy="true">
    <p class="small muted" role="status">Checking session…</p>
  </main>
{:else if phase === 'error'}
  <main class="auth-shell">
    <section class="card auth-card" aria-labelledby="session-error-title">
      <div class="auth-brand">
        <strong>Ferrous</strong>
        <span class="small muted">DNS filter</span>
      </div>
      <h1 id="session-error-title" class="auth-title">Can't reach Ferrous</h1>
      <div class="alert alert-error" role="alert">{sessionError}</div>
      <button type="button" class="btn btn-primary" onclick={checkSession}>Retry</button>
    </section>
  </main>
{:else}
  <Login {expired} onlogin={onLoggedIn} />
{/if}
