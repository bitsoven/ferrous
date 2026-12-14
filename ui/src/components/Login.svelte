<script>
  import { api } from '../lib/api.js';

  let { expired = false, onlogin } = $props();

  let username = $state('');
  let password = $state('');
  let error = $state('');
  let busy = $state(false);
  let userInput = $state(null);

  $effect(() => {
    userInput?.focus();
  });

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    error = '';
    const name = username.trim();
    if (!name || !password) {
      error = 'Enter your username and password.';
      return;
    }
    busy = true;
    try {
      const res = await api.login(name, password);
      onlogin?.(res?.user ?? { username: name });
    } catch (e) {
      // Show the API's generic message so the form does not reveal whether the username exists.
      error = e.message || 'Sign in failed.';
      password = '';
    } finally {
      busy = false;
    }
  }
</script>

<main class="auth-shell">
  <section class="card auth-card" aria-labelledby="login-title">
    <div class="auth-brand">
      <strong>Ferrous</strong>
      <span class="small muted">DNS filter</span>
    </div>
    <div>
      <h1 id="login-title" class="auth-title">Sign in</h1>
      <p class="small muted" style="margin-top: 0.25rem">
        {#if expired}
          Your session expired. Sign in again to continue.
        {:else}
          Sign in with your admin account.
        {/if}
      </p>
    </div>

    {#if error}
      <div class="alert alert-error" role="alert">{error}</div>
    {/if}

    <form onsubmit={submit} class="stack" style="gap: 0.85rem" novalidate>
      <label class="field">
        <span>Username</span>
        <input
          bind:this={userInput}
          type="text"
          name="username"
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          bind:value={username}
          disabled={busy}
          required
        />
      </label>
      <label class="field">
        <span>Password</span>
        <input
          type="password"
          name="password"
          autocomplete="current-password"
          bind:value={password}
          disabled={busy}
          required
        />
      </label>
      <button type="submit" class="btn btn-primary" disabled={busy}>
        {busy ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  </section>
</main>
