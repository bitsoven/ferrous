<script>
  import { getToken } from '../lib/api.js';

  let { open = false, rejected = false, onsave, oncancel } = $props();

  let value = $state('');
  let input = $state(null);

  $effect(() => {
    if (open) {
      value = getToken();
      input?.focus();
      input?.select();
    }
  });

  function submit(event) {
    event.preventDefault();
    onsave?.(value.trim());
  }

  function onkeydown(event) {
    if (event.key === 'Escape') oncancel?.();
  }
</script>

<svelte:window {onkeydown} />

{#if open}
  <div class="overlay">
    <div
      class="dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="token-title"
      aria-describedby="token-desc"
    >
      <form onsubmit={submit} class="stack" style="gap: 0.85rem">
        <h2 id="token-title">API token</h2>
        <p id="token-desc" class="small muted">
          {#if rejected}
            The Ferrous API rejected the request (401). Enter the admin token to continue.
          {:else}
            Enter the admin API token. It is sent as <code>Authorization: Bearer …</code> and stored
            only in this browser's local storage. Leave empty to send no token.
          {/if}
        </p>
        <label class="field">
          <span>Token</span>
          <input
            bind:this={input}
            type="password"
            name="token"
            autocomplete="off"
            spellcheck="false"
            bind:value
          />
        </label>
        <div class="btn-row" style="justify-content: flex-end">
          <button type="button" class="btn" onclick={() => oncancel?.()}>Cancel</button>
          <button type="submit" class="btn btn-primary">Save token</button>
        </div>
      </form>
    </div>
  </div>
{/if}
