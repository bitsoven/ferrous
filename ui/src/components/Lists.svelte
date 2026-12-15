<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt, fmtTime } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('lists');

  let lists = $state([]);
  let loading = $state(true);
  let error = $state('');
  let rowErrors = $state({});
  let busy = $state({});

  let url = $state('');
  let format = $state('');
  let interval = $state('');
  let category = $state('');
  let action = $state('block');
  let formError = $state('');
  let adding = $state(false);

  let editId = $state(null);
  let editCategory = $state('');
  let editAction = $state('block');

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
    const body = { url: trimmedUrl, action };
    if (format.trim()) body.format = format.trim();
    if (interval !== '') {
      const hours = Number(interval);
      if (!Number.isFinite(hours) || hours <= 0) {
        formError = 'Interval must be a positive number of hours.';
        return;
      }
      body.intervalHours = hours;
    }
    if (category.trim()) body.category = category.trim();
    adding = true;
    try {
      await api.addList(body);
      url = '';
      format = '';
      interval = '';
      category = '';
      action = 'block';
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

  function startEdit(list) {
    editId = list.id;
    editCategory = list.category || 'ads';
    editAction = list.action || 'block';
    rowErrors = { ...rowErrors, [list.id]: '' };
  }

  function cancelEdit() {
    editId = null;
  }

  async function saveEdit(list) {
    rowErrors = { ...rowErrors, [list.id]: '' };
    const cat = editCategory.trim();
    if (!cat) {
      rowErrors = { ...rowErrors, [list.id]: 'Category is required.' };
      return;
    }
    busy = { ...busy, [list.id]: 'save' };
    try {
      const updated = await api.updateList(list.id, { category: cat, action: editAction });
      if (updated && updated.id !== undefined) replaceRow(updated, list.id);
      else lists = lists.map((l) => (l.id === list.id ? { ...l, category: cat, action: editAction } : l));
      if (editId === list.id) editId = null;
    } catch (e) {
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
      if (editId === list.id) editId = null;
    } catch (e) {
      rowErrors = { ...rowErrors, [list.id]: e.message };
      busy = { ...busy, [list.id]: '' };
    }
  }
</script>

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <button class="btn" onclick={load} disabled={loading}>
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Refreshing…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  <div class="card">
    <div class="card-head">
      <h2>Add subscription</h2>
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
      <label class="field narrow">
        <span>Category</span>
        <input type="text" name="category" placeholder="ads" bind:value={category} />
      </label>
      <label class="field narrow">
        <span>Action</span>
        <select name="action" bind:value={action}>
          <option value="block">Block</option>
          <option value="track">Track</option>
        </select>
      </label>
      <button type="submit" class="btn btn-primary" disabled={adding}>
        {adding ? 'Adding…' : 'Add list'}
      </button>
    </form>
    <p class="small muted" style="margin-top: 0.6rem">
      Track lists never block; they classify traffic for quotas.
    </p>
    {#if formError}
      <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{formError}</div>
    {/if}
  </div>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load lists: {error}</div>
  {/if}

  <div class="card">
    <div class="card-head">
      <h2>Subscriptions</h2>
      <span class="small muted">{lists.length} {lists.length === 1 ? 'list' : 'lists'}</span>
    </div>
    {#if loading && lists.length === 0}
      <p class="loading" aria-live="polite">Loading lists…</p>
    {:else if lists.length === 0}
      <p class="empty">No blocklists yet. Add a subscription above to start blocking.</p>
    {:else}
      <div class="table-wrap">
        <table class="wide table-compact" style="min-width: 1040px">
          <thead>
            <tr>
              <th>URL</th>
              <th>Category</th>
              <th>Action</th>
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
              {@const editing = editId === l.id}
              <tr>
                <td>
                  <div class="url-cell" title={l.url}>{l.url}</div>
                  {#if rowErrors[l.id]}
                    <div class="alert alert-error small" role="alert" style="margin-top: 0.4rem">
                      {rowErrors[l.id]}
                    </div>
                  {/if}
                </td>
                <td>
                  {#if editing}
                    <input
                      type="text"
                      aria-label={`Category for ${l.url}`}
                      bind:value={editCategory}
                    />
                  {:else}
                    <span class="chip">{l.category || 'ads'}</span>
                  {/if}
                </td>
                <td>
                  {#if editing}
                    <select aria-label={`Action for ${l.url}`} bind:value={editAction}>
                      <option value="block">Block</option>
                      <option value="track">Track</option>
                    </select>
                  {:else}
                    <span class="badge {l.action === 'track' ? 'badge-muted' : 'badge-blocked'}">
                      {l.action === 'track' ? 'Track' : 'Block'}
                    </span>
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
                <td class="small cell-when">
                  {l.updatedUnix ? fmtTime(l.updatedUnix) : 'Never'}
                </td>
                <td class="nowrap">
                  {#if editing}
                    <div class="btn-row" style="flex-wrap: nowrap">
                      <button
                        class="btn btn-sm btn-icon btn-primary"
                        disabled={Boolean(busy[l.id])}
                        title="Save"
                        aria-label={`Save category and action for ${l.url}`}
                        onclick={() => saveEdit(l)}
                      >
                        <Icon
                          name={busy[l.id] === 'save' ? 'refresh' : 'check'}
                          size={14}
                          class={busy[l.id] === 'save' ? 'spin' : ''}
                        />
                      </button>
                      <button
                        class="btn btn-sm btn-icon"
                        disabled={Boolean(busy[l.id])}
                        title="Cancel"
                        aria-label={`Cancel editing ${l.url}`}
                        onclick={cancelEdit}
                      >
                        <Icon name="x" size={14} />
                      </button>
                    </div>
                  {:else}
                    <div class="btn-row" style="flex-wrap: nowrap">
                      <button
                        class="btn btn-sm btn-icon"
                        disabled={Boolean(busy[l.id])}
                        aria-label={`Edit category and action for ${l.url}`}
                        title="Edit category and action"
                        onclick={() => startEdit(l)}
                      >
                        <Icon name="edit" size={14} />
                      </button>
                      <button
                        class="btn btn-sm btn-icon"
                        disabled={Boolean(busy[l.id])}
                        aria-label={`Refresh ${l.url} now`}
                        title="Refresh now"
                        onclick={() => refresh(l)}
                      >
                        <Icon name="refresh" size={14} class={busy[l.id] === 'refresh' ? 'spin' : ''} />
                      </button>
                      <button
                        class="btn btn-sm btn-icon btn-danger"
                        disabled={Boolean(busy[l.id])}
                        aria-label={`Delete list ${l.url}`}
                        title="Delete list"
                        onclick={() => remove(l)}
                      >
                        <Icon name="trash" size={14} />
                      </button>
                    </div>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>
