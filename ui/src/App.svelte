<script>
  import { onMount } from 'svelte';
  import { api, onUnauthorized } from './lib/api.js';
  import { SECTIONS, sectionById } from './lib/sections.js';
  import Logo from './lib/Logo.svelte';
  import Icon from './lib/Icon.svelte';
  import Login from './components/Login.svelte';
  import ChangePassword from './components/ChangePassword.svelte';
  import Dashboard from './components/Dashboard.svelte';
  import Lists from './components/Lists.svelte';
  import Clients from './components/Clients.svelte';
  import Devices from './components/Devices.svelte';
  import Services from './components/Services.svelte';
  import Filters from './components/Filters.svelte';
  import Dns from './components/Dns.svelte';
  import Dhcp from './components/Dhcp.svelte';
  import Encryption from './components/Encryption.svelte';
  import WireGuard from './components/WireGuard.svelte';
  import Guardian from './components/Guardian.svelte';
  import QueryLog from './components/QueryLog.svelte';
  import Stats from './components/Stats.svelte';
  import Backup from './components/Backup.svelte';

  let phase = $state('checking'); // checking | login | ready | error
  let sessionError = $state('');
  let expired = $state(false);
  let user = $state(null);
  // Bumped after sign-in and session expiry so the active page remounts and refetches.
  let epoch = $state(0);
  let tab = $state('dashboard');
  let changeOpen = $state(false);
  let navOpen = $state(false);
  let toggleEl = $state(null);
  let closeEl = $state(null);
  let update = $state(null);
  let updateChecking = $state(false);
  let updateError = $state('');

  async function checkForUpdate(manual = false) {
    if (updateChecking) return;
    updateChecking = true;
    if (manual) updateError = '';
    try {
      update = await api.checkUpdate();
      updateError = '';
    } catch (e) {
      if (manual) updateError = e.message || 'Could not check for updates.';
    } finally {
      updateChecking = false;
    }
  }

  let active = $derived(sectionById(tab));
  let initial = $derived((user?.username || '?').trim().charAt(0).toUpperCase() || '?');

  // Wait one frame so the drawer is visible (visibility transition) before moving focus into it.
  $effect(() => {
    if (!navOpen) return;
    const id = requestAnimationFrame(() => closeEl?.focus());
    return () => cancelAnimationFrame(id);
  });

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
        checkForUpdate();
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
    navOpen = false;
    phase = 'login';
  });

  function onLoggedIn(nextUser) {
    user = nextUser;
    expired = false;
    phase = 'ready';
    epoch += 1;
    checkForUpdate();
  }

  async function logout() {
    navOpen = false;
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
    if (navOpen) closeNav();
    changeOpen = true;
  }

  function select(id) {
    tab = id;
    if (navOpen) closeNav();
  }

  function closeNav() {
    if (!navOpen) return;
    navOpen = false;
    toggleEl?.focus();
  }

  function onWindowKeydown(event) {
    if (event.key === 'Escape' && navOpen) {
      event.preventDefault();
      closeNav();
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

{#if phase === 'ready'}
  <div class="app-shell" class:nav-open={navOpen}>
    <header class="mobilebar">
      <button
        bind:this={toggleEl}
        type="button"
        class="icon-btn"
        aria-label="Open navigation"
        aria-expanded={navOpen}
        aria-controls="app-sidebar"
        onclick={() => (navOpen = true)}
      >
        <Icon name="menu" size={20} />
      </button>
      <div class="mobilebar-brand">
        <Logo size={26} />
        <span>Ferrous</span>
      </div>
      <span class="mobilebar-title">{active.title}</span>
    </header>

    {#if navOpen}
      <div class="sidebar-backdrop" aria-hidden="true" onclick={closeNav}></div>
    {/if}

    <aside id="app-sidebar" class="sidebar">
      <div class="sidebar-brand">
        <Logo size={38} />
        <div class="brand-text">
          <strong>Ferrous</strong>
          <span>DNS filter</span>
        </div>
        <button
          bind:this={closeEl}
          type="button"
          class="icon-btn sidebar-close"
          aria-label="Close navigation"
          onclick={closeNav}
        >
          <Icon name="x" size={18} />
        </button>
      </div>

      <nav class="nav" aria-label="Admin sections">
        <p class="nav-label">Console</p>
        {#each SECTIONS as s (s.id)}
          <button
            type="button"
            class="nav-item"
            aria-current={tab === s.id ? 'page' : undefined}
            onclick={() => select(s.id)}
          >
            <Icon name={s.icon} size={18} />
            <span>{s.label}</span>
          </button>
        {/each}
      </nav>

      <div class="sidebar-foot">
        {#if update?.updateAvailable}
          <a
            class="update-banner"
            href={update.releaseUrl}
            target="_blank"
            rel="noopener noreferrer"
            title="Open release notes"
          >
            <span class="update-banner-icon"><Icon name="arrow-up" size={15} /></span>
            <span class="update-banner-text">
              <strong>Update available</strong>
              <span>v{update.currentVersion} → v{update.latestVersion}</span>
              <span class="update-banner-hint">Run sudo ferrous-update</span>
            </span>
          </a>
        {/if}
        {#if user}
          <div class="account-card">
            <span class="avatar" aria-hidden="true">{initial}</span>
            <div class="account-meta">
              <strong title={user.username}>{user.username}</strong>
              <span>Administrator</span>
            </div>
          </div>
          <div class="account-actions">
            <button type="button" class="btn btn-sm" onclick={openChangePassword}>
              <Icon name="lock" size={14} />Change password
            </button>
            <button type="button" class="btn btn-sm btn-ghost" onclick={logout}>
              <Icon name="logout" size={14} />Logout
            </button>
          </div>
        {:else}
          <div class="account-card">
            <span class="avatar" aria-hidden="true"><Icon name="shield" size={17} /></span>
            <div class="account-meta">
              <strong>Open mode</strong>
              <span>Sign-in not required</span>
            </div>
          </div>
        {/if}
      </div>
    </aside>

    <div class="main-wrap">
      <main class="page">
        {#key `${tab}:${epoch}`}
          {#if tab === 'dashboard'}
            <Dashboard
              {update}
              {updateChecking}
              {updateError}
              oncheck={checkForUpdate}
            />
          {:else if tab === 'lists'}
            <Lists />
          {:else if tab === 'clients'}
            <Clients />
          {:else if tab === 'devices'}
            <Devices />
          {:else if tab === 'services'}
            <Services />
          {:else if tab === 'filters'}
            <Filters />
          {:else if tab === 'dns'}
            <Dns />
          {:else if tab === 'encryption'}
            <Encryption />
          {:else if tab === 'dhcp'}
            <Dhcp />
          {:else if tab === 'wireguard'}
            <WireGuard />
          {:else if tab === 'guardian'}
            <Guardian />
          {:else if tab === 'querylog'}
            <QueryLog />
          {:else if tab === 'stats'}
            <Stats />
          {:else if tab === 'backup'}
            <Backup />
          {/if}
        {/key}
      </main>
    </div>
  </div>

  <ChangePassword open={changeOpen} onclose={() => (changeOpen = false)} />
{:else if phase === 'checking'}
  <main class="auth-shell" aria-busy="true">
    <div class="auth-checking">
      <Logo size={56} />
      <p class="small muted" role="status">Checking session…</p>
    </div>
  </main>
{:else if phase === 'error'}
  <main class="auth-shell">
    <section class="card auth-card" aria-labelledby="session-error-title">
      <div class="auth-branding">
        <Logo size={52} />
        <div>
          <strong class="auth-wordmark">Ferrous</strong>
          <span class="auth-tagline">DNS filter</span>
        </div>
      </div>
      <div class="auth-head">
        <h1 id="session-error-title" class="auth-title">Can't reach Ferrous</h1>
      </div>
      <div class="alert alert-error" role="alert">{sessionError}</div>
      <button type="button" class="btn btn-primary btn-lg btn-block" onclick={checkSession}>Retry</button>
    </section>
  </main>
{:else}
  <Login {expired} onlogin={onLoggedIn} />
{/if}
