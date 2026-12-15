<script>
  import { tick } from 'svelte';
  import { api } from '../lib/api.js';

  let { open = false, onclose, onsaved } = $props();

  let retentionDays = $state(7);
  let anonymizeClients = $state(false);
  let loading = $state(false);
  let saving = $state(false);
  let error = $state('');
  let firstInput = $state(null);
  let seq = 0;

  $effect(() => {
    if (open) loadSettings();
  });

  async function loadSettings() {
    const mine = ++seq;
    loading = true;
    error = '';
    saving = false;
    try {
      const settings = await api.queryLogSettings();
      if (mine !== seq) return;
      retentionDays = settings.retentionDays;
      anonymizeClients = settings.anonymizeClients;
      await tick();
      if (mine === seq) firstInput?.focus();
    } catch (e) {
      if (mine !== seq) return;
      error = e.message || 'Could not load log settings.';
    } finally {
      if (mine === seq) loading = false;
    }
  }

  function onkeydown(event) {
    if (open && event.key === 'Escape' && !saving) onclose?.();
  }

  async function submit(event) {
    event.preventDefault();
    if (saving || loading) return;
    error = '';
    const days = Number(retentionDays);
    if (!Number.isInteger(days) || days < 1 || days > 365) {
      error = 'Retention days must be a whole number between 1 and 365.';
      return;
    }
    saving = true;
    try {
      const saved = await api.updateQueryLogSettings({
        retentionDays: days,
        anonymizeClients: Boolean(anonymizeClients),
      });
      onsaved?.(saved);
      onclose?.();
    } catch (e) {
      error = e.message || 'Could not save log settings.';
    } finally {
      saving = false;
    }
  }
</script>

<svelte:window {onkeydown} />

{#if open}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget && !saving) onclose?.();
    }}
  >
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="log-settings-title">
      <form onsubmit={submit} class="stack" style="gap: 0.9rem" novalidate>
        <div>
          <h2 id="log-settings-title">Query log settings</h2>
          <p class="small muted" style="margin-top: 0.25rem">
            Control how long queries are kept and how client addresses appear in the log.
          </p>
        </div>

        {#if error}
          <div class="alert alert-error" role="alert">{error}</div>
        {/if}

        {#if loading}
          <p class="loading" aria-live="polite">Loading log settings…</p>
        {:else}
          <label class="field">
            <span>Retention days</span>
            <input
              bind:this={firstInput}
              type="number"
              name="retention-days"
              min="1"
              max="365"
              step="1"
              aria-describedby="retention-hint"
              bind:value={retentionDays}
              disabled={saving}
              required
            />
            <span id="retention-hint" class="small muted field-hint">
              Whole number from 1 to 365. Applies to future log entries and pruning; existing
              entries may remain until the next prune.
            </span>
          </label>

          <div class="field">
            <label class="check">
              <input
                type="checkbox"
                name="anonymize-clients"
                bind:checked={anonymizeClients}
                disabled={saving}
              />
              <span>Anonymize client IPs</span>
            </label>
            <p class="small muted" style="margin: 0">
              Masks the last IPv4 octet and keeps IPv6 /64; applies immediately to the log and top
              clients.
            </p>
          </div>
        {/if}

        <div class="dialog-foot">
          <button type="button" class="btn" onclick={() => onclose?.()} disabled={saving}>
            Close
          </button>
          <button type="submit" class="btn btn-primary" disabled={saving || loading}>
            {saving ? 'Saving…' : 'Save settings'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
