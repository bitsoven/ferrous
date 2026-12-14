<script>
  import { api } from '../lib/api.js';

  let { open = false, onclose } = $props();

  let current = $state('');
  let next = $state('');
  let confirm = $state('');
  let error = $state('');
  let done = $state('');
  let busy = $state(false);
  let firstInput = $state(null);

  $effect(() => {
    if (open) {
      current = '';
      next = '';
      confirm = '';
      error = '';
      done = '';
      busy = false;
      firstInput?.focus();
    }
  });

  function onkeydown(event) {
    if (open && event.key === 'Escape') onclose?.();
  }

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    error = '';
    done = '';
    if (!current || !next) {
      error = 'Enter your current and new password.';
      return;
    }
    if (next.length < 8) {
      error = 'New password must be at least 8 characters.';
      return;
    }
    if (next !== confirm) {
      error = 'New passwords do not match.';
      return;
    }
    busy = true;
    try {
      await api.changePassword(current, next);
      current = '';
      next = '';
      confirm = '';
      done = 'Password changed.';
    } catch (e) {
      error = e.message || 'Could not change password.';
    } finally {
      busy = false;
    }
  }
</script>

<svelte:window {onkeydown} />

{#if open}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) onclose?.();
    }}
  >
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="password-title">
      <form onsubmit={submit} class="stack" style="gap: 0.9rem" novalidate>
        <div>
          <h2 id="password-title">Change password</h2>
          <p class="small muted" style="margin-top: 0.25rem">
            Use at least 8 characters that only you know.
          </p>
        </div>

        {#if error}
          <div class="alert alert-error" role="alert">{error}</div>
        {/if}
        {#if done}
          <div class="alert alert-ok" role="status">{done}</div>
        {/if}

        <label class="field">
          <span>Current password</span>
          <input
            bind:this={firstInput}
            type="password"
            name="current-password"
            autocomplete="current-password"
            bind:value={current}
            disabled={busy}
            required
          />
        </label>
        <div class="field">
          <label class="field">
            <span>New password</span>
            <input
              type="password"
              name="new-password"
              autocomplete="new-password"
              minlength="8"
              aria-describedby="password-hint"
              bind:value={next}
              disabled={busy}
              required
            />
          </label>
          <p id="password-hint" class="small muted">At least 8 characters.</p>
        </div>
        <label class="field">
          <span>Confirm new password</span>
          <input
            type="password"
            name="confirm-password"
            autocomplete="new-password"
            bind:value={confirm}
            disabled={busy}
            required
          />
        </label>

        <div class="dialog-foot">
          <button type="button" class="btn" onclick={() => onclose?.()} disabled={busy}>Close</button>
          <button type="submit" class="btn btn-primary" disabled={busy}>
            {busy ? 'Saving…' : 'Change password'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
