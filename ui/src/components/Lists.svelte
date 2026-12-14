<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt, fmtTime } from '../lib/format.js';

  let lists = $state([]);
  let loading = $state(true);
  let error = $state('');
  let rowErrors = $state({});
  let busy = $state({});

  let url = $state('');
  let format = $state('');
  let interval = $state('');
  let formError = $state('');
  let adding = $state(false);

  async function load() {
    loading = true;
    error = '';
    try {
      lists = await api.lists();
    } catch (e) {
      error = e.message;
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
  });

  function replaceRow(updated, id) {
    if (updated && updated.id !== undefined) {
      lists = lists.map((l) => (l.id === id ? updated : l));
    }
  }

  async function onAdd(event) {
    event.preventDefault();
    formError = '';
    const trimmedUrl = url.trim();
    if (!trimmedUrl) {
      formError = 'URL is required.';
      return;
    }
    const body = { url: trimmedUrl };
    if (format.trim()) body.format = format.trim();
    if (interval !== '') {
      const hours = Number(interval);
      if (!Number.isFinite(hours) || hours <= 0) {
        formError = 'Interval must be a positive number of hours.';
        return;
      }
      body.intervalHours = hours;
    }
    adding = true;
    try {
      await api.addList(body);
      url = '';
      format = '';
      interval = '';
      await load();
    } catch (e) {
      formError = e.message;
    } finally {
      adding = false;
    }
  }

  async function toggleEnabled(list) {
    const next = !list.enabled;
    rowErrors = { ...rowErrors, [list.id]: '' };
    busy = { ...busy, [list.id]: 'toggle' };
    // Optimistic flip keeps the checkbox in sync with state; revert if the API rejects it.
    lists = lists.map((l) => (l.id === list.id ? { ...l, enabled: next } : l));
    try {
      const updated = await api.updateList(list.id, { enabled: next });
      if (updated && updated.id !== undefined) replaceRow(updated, list.id);
    } catch (e) {
      lists = lists.map((l) => (l.id === list.id ? { ...l, enabled: list.enabled } : l));
      rowErrors = { ...rowErrors, [list.id]: e.message };
    } finally {
      busy = { ...busy, [list.id]: '' };
    }
  }

  async function refresh(list) {
    rowErrors = { ...rowErrors, [list.id]: '' };
    busy = { ...busy, [list.id]: 'refresh' };
    try {
      const updated = await api.refreshList(list.id);
      if (updated && updated.id !== undefined) replaceRow(updated, list.id);
      else await load();
    } catch (e) {
      rowErrors = { ...rowErrors, [list.id]: e.message };
    } finally {
      busy = { ...busy, [list.id]: '' };
    }
  }

  async function remove(list) {
    if (!confirm(`Delete list "${list.url}"?`)) return;
    rowErrors = { ...rowErrors, [list.id]: '' };
    busy = { ...busy, [list.id]: 'delete' };
    try {
      await api.deleteList(list.id);
      lists = lists.filter((l) => l.id !== list.id);
    } catch (e) {
      rowErrors = { ...rowErrors, [list.id]: e.message };
      busy = { ...busy, [list.id]: '' };
    }
  }
</script>

<div class="stack">
  <div class="row spread">
    <h2>Blocklists</h2>
    <button class="btn" onclick={load} disabled={loading}>
      {loading ? 'Refreshing…' : 'Reload'}
    </button>
  </div>

  <div class="card">
    <div class="card-head">
      <h3>Add subscription</h3>
    </div>
    <form class="form-grid" onsubmit={onAdd}>
      <label class="field grow">
        <span>List URL</span>
        <input
          type="url"
          name="url"
          placeholder="https://example.com/hosts.txt"
          required
          bind:value={url}
        />
      </label>
      <label class="field narrow">
        <span>Format (optional)</span>
        <input type="text" name="format" placeholder="auto" bind:value={format} />
      </label>
      <label class="field narrow">
        <span>Interval hours (optional)</span>
        <input type="number" name="intervalHours" min="1" step="1" placeholder="default" bind:value={interval} />
      </label>
      <button type="submit" class="btn btn-primary" disabled={adding}>
        {adding ? 'Adding…' : 'Add list'}
      </button>
    </form>
    {#if formError}
      <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{formError}</div>
    {/if}
  </div>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load lists: {error}</div>
  {/if}

  <div class="card">
    {#if loading && lists.length === 0}
      <p class="loading" aria-live="polite">Loading lists…</p>
    {:else if lists.length === 0}
      <p class="empty">No blocklists yet. Add a subscription above to start blocking.</p>
    {:else}
      <div class="table-wrap">
        <table class="wide" style="min-width: 780px">
          <thead>
            <tr>
              <th>URL</th>
              <th>Format</th>
              <th class="num">Interval</th>
              <th>Enabled</th>
              <th>Rules</th>
              <th>Last error</th>
              <th>Updated</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each lists as l (l.id)}
              <tr>
                <td class="break" style="min-width: 14rem">
                  {l.url}
                  {#if rowErrors[l.id]}
                    <div class="alert alert-error small" role="alert" style="margin-top: 0.4rem">
                      {rowErrors[l.id]}
                    </div>
                  {/if}
                </td>
                <td class="nowrap">{l.format || '—'}</td>
                <td class="num">{l.intervalHours ? `${fmtInt(l.intervalHours)} h` : '—'}</td>
                <td>
                  <label class="check">
                    <input
                      type="checkbox"
                      checked={l.enabled}
                      disabled={Boolean(busy[l.id])}
                      aria-label={`Enable list ${l.url}`}
                      onchange={() => toggleEnabled(l)}
                    />
                    <span class="small">{l.enabled ? 'On' : 'Off'}</span>
                  </label>
                </td>
                <td>
                  <div class="nowrap">{fmtInt(l.blockedRules)} blocked</div>
                  <div class="small muted">
                    {fmtInt(l.allowedRules)} allowed{#if l.skipped}, {fmtInt(l.skipped)} skipped{/if}{#if l.badRegex}, {fmtInt(l.badRegex)} bad regex{/if}
                  </div>
                </td>
                <td class="break small" style="max-width: 16rem">
                  {#if l.lastError}
                    <span style="color: var(--danger)">{l.lastError}</span>
                  {:else}
                    <span class="muted">—</span>
                  {/if}
                </td>
                <td class="nowrap small">
                  {l.updatedUnix ? fmtTime(l.updatedUnix) : 'Never'}
                </td>
                <td>
                  <div class="btn-row">
                    <button
                      class="btn btn-sm"
                      disabled={Boolean(busy[l.id])}
                      aria-label={`Refresh ${l.url} now`}
                      onclick={() => refresh(l)}
                    >
                      {busy[l.id] === 'refresh' ? 'Refreshing…' : 'Refresh'}
                    </button>
                    <button
                      class="btn btn-sm btn-danger"
                      disabled={Boolean(busy[l.id])}
                      aria-label={`Delete list ${l.url}`}
                      onclick={() => remove(l)}
                    >
                      Delete
                    </button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>
