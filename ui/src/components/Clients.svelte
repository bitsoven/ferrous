<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';

  let clients = $state([]);
  let lists = $state([]);
  let loading = $state(true);
  let error = $state('');
  let rowErrors = $state({});
  let busy = $state({});

  // Form doubles as "add" (editingId === null) and "edit".
  let editingId = $state(null);
  let name = $state('');
  let ip = $state('');
  let enabled = $state(true);
  let selected = $state([]);
  let formError = $state('');
  let saving = $state(false);

  async function load() {
    loading = true;
    error = '';
    try {
      const [c, l] = await Promise.all([api.clients(), api.lists()]);
      clients = c;
      lists = l;
    } catch (e) {
      error = e.message;
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
  });

  let listNames = $derived(new Map(lists.map((l) => [String(l.id), l.url || `List ${l.id}`])));

  function resetForm() {
    editingId = null;
    name = '';
    ip = '';
    enabled = true;
    selected = [];
    formError = '';
  }

  function startEdit(client) {
    editingId = client.id;
    name = client.name;
    ip = client.ip;
    enabled = client.enabled;
    selected = client.listIds.map(String);
    formError = '';
  }

  function toggleSelected(id) {
    const key = String(id);
    selected = selected.includes(key) ? selected.filter((s) => s !== key) : [...selected, key];
  }

  async function onSubmit(event) {
    event.preventDefault();
    formError = '';
    if (!name.trim()) {
      formError = 'Name is required.';
      return;
    }
    if (editingId === null && !ip.trim()) {
      formError = 'IP address is required.';
      return;
    }
    // Send back list ids with the same type the API gave us.
    const listIds = selected.map((key) => {
      const match = lists.find((l) => String(l.id) === key);
      return match ? match.id : key;
    });
    saving = true;
    try {
      if (editingId === null) {
        await api.addClient({ name: name.trim(), ip: ip.trim(), listIds });
      } else {
        await api.updateClient(editingId, { name: name.trim(), enabled, listIds });
      }
      resetForm();
      await load();
    } catch (e) {
      formError = e.message;
    } finally {
      saving = false;
    }
  }

  function replaceRow(updated, id) {
    clients = clients.map((c) => (c.id === id ? updated : c));
    if (editingId === id) {
      name = updated.name;
      enabled = updated.enabled;
      selected = updated.listIds.map(String);
    }
  }

  async function toggleEnabled(client) {
    const next = !client.enabled;
    rowErrors = { ...rowErrors, [client.id]: '' };
    busy = { ...busy, [client.id]: 'toggle' };
    clients = clients.map((c) => (c.id === client.id ? { ...c, enabled: next } : c));
    try {
      const updated = await api.updateClient(client.id, { enabled: next });
      if (updated && updated.id !== undefined) {
        // PATCH may omit unchanged fields; keep known values when a field is missing.
        replaceRow(
          {
            ...client,
            ...updated,
            name: updated.name || client.name,
            ip: updated.ip || client.ip,
            listIds: Array.isArray(updated.listIds) ? updated.listIds : client.listIds,
          },
          client.id,
        );
      }
    } catch (e) {
      clients = clients.map((c) => (c.id === client.id ? { ...c, enabled: client.enabled } : c));
      rowErrors = { ...rowErrors, [client.id]: e.message };
    } finally {
      busy = { ...busy, [client.id]: '' };
    }
  }

  async function remove(client) {
    const label = client.name || client.ip;
    if (!confirm(`Delete client "${label}"?`)) return;
    rowErrors = { ...rowErrors, [client.id]: '' };
    busy = { ...busy, [client.id]: 'delete' };
    try {
      await api.deleteClient(client.id);
      clients = clients.filter((c) => c.id !== client.id);
      if (editingId === client.id) resetForm();
    } catch (e) {
      rowErrors = { ...rowErrors, [client.id]: e.message };
      busy = { ...busy, [client.id]: '' };
    }
  }
</script>

<div class="stack">
  <div class="row spread">
    <h2>Clients</h2>
    <button class="btn" onclick={load} disabled={loading}>
      {loading ? 'Refreshing…' : 'Reload'}
    </button>
  </div>

  <p class="alert alert-info">
    Clients not listed here are not restricted: their queries are filtered using all enabled lists.
    A listed client only gets the lists assigned to it.
  </p>

  <div class="card">
    <div class="card-head">
      <h3>{editingId === null ? 'Add client' : `Edit client: ${name || ip}`}</h3>
      {#if editingId !== null}
        <button type="button" class="btn btn-sm" onclick={resetForm}>Cancel edit</button>
      {/if}
    </div>
    <form class="form-grid" onsubmit={onSubmit}>
      <label class="field grow">
        <span>Name</span>
        <input type="text" name="name" placeholder="Laptop" required bind:value={name} />
      </label>
      <label class="field grow">
        <span>IP address</span>
        <input
          type="text"
          name="ip"
          placeholder="192.168.1.20"
          inputmode="decimal"
          required={editingId === null}
          disabled={editingId !== null}
          title={editingId !== null ? 'The IP address cannot be changed after creation' : undefined}
          bind:value={ip}
        />
      </label>
      <div class="field grow" style="flex-basis: 100%">
        <span id="assign-label">Assigned lists</span>
        {#if lists.length === 0}
          <p class="small muted">No lists exist yet. Nothing to assign.</p>
        {:else}
          <div class="checklist" role="group" aria-labelledby="assign-label">
            {#each lists as l (l.id)}
              <label class="check">
                <input
                  type="checkbox"
                  checked={selected.includes(String(l.id))}
                  onchange={() => toggleSelected(l.id)}
                />
                <span class="url">{l.url}{#if !l.enabled} <span class="muted">(disabled)</span>{/if}</span>
              </label>
            {/each}
          </div>
        {/if}
      </div>
      {#if editingId !== null}
        <label class="check">
          <input type="checkbox" bind:checked={enabled} />
          <span>Enabled</span>
        </label>
      {/if}
      <button type="submit" class="btn btn-primary" disabled={saving}>
        {saving ? 'Saving…' : editingId === null ? 'Add client' : 'Save changes'}
      </button>
    </form>
    {#if formError}
      <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{formError}</div>
    {/if}
  </div>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load clients: {error}</div>
  {/if}

  <div class="card">
    {#if loading && clients.length === 0}
      <p class="loading" aria-live="polite">Loading clients…</p>
    {:else if clients.length === 0}
      <p class="empty">No clients configured. All devices use every enabled list.</p>
    {:else}
      <div class="table-wrap">
        <table class="wide" style="min-width: 720px">
          <thead>
            <tr>
              <th>Name</th>
              <th>IP</th>
              <th>Enabled</th>
              <th>Assigned lists</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each clients as c (c.id)}
              <tr>
                <td class="break" style="font-weight: 600">
                  {c.name || '—'}
                  {#if rowErrors[c.id]}
                    <div class="alert alert-error small" role="alert" style="margin-top: 0.4rem; font-weight: 400">
                      {rowErrors[c.id]}
                    </div>
                  {/if}
                </td>
                <td class="nowrap mono">{c.ip || '—'}</td>
                <td>
                  <label class="check">
                    <input
                      type="checkbox"
                      checked={c.enabled}
                      disabled={Boolean(busy[c.id])}
                      aria-label={`Enable client ${c.name || c.ip}`}
                      onchange={() => toggleEnabled(c)}
                    />
                    <span class="small">{c.enabled ? 'On' : 'Off'}</span>
                  </label>
                </td>
                <td>
                  {#if c.listIds.length === 0}
                    <span class="small muted">No lists (nothing blocked for this client)</span>
                  {:else}
                    <div class="chips">
                      {#each c.listIds as id (id)}
                        {@const known = listNames.has(String(id))}
                        <span class="chip {known ? '' : 'chip-unknown'}" title={known ? listNames.get(String(id)) : 'List not found'}>
                          {known ? listNames.get(String(id)) : `List #${id} (missing)`}
                        </span>
                      {/each}
                    </div>
                  {/if}
                </td>
                <td>
                  <div class="btn-row">
                    <button
                      class="btn btn-sm"
                      aria-label={`Edit client ${c.name || c.ip}`}
                      onclick={() => startEdit(c)}
                    >
                      Edit
                    </button>
                    <button
                      class="btn btn-sm btn-danger"
                      disabled={Boolean(busy[c.id])}
                      aria-label={`Delete client ${c.name || c.ip}`}
                      onclick={() => remove(c)}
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
