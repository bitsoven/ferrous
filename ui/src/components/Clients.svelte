<script>
  import { onMount, tick } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt, fmtPauseUntil } from '../lib/format.js';
  import { categoryLabel } from '../lib/serviceMeta.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('clients');

  const DAY_NAMES = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const ALL_DAYS = [true, true, true, true, true, true, true];
  const QUICK_PAUSES = [
    { minutes: 15, label: '15 min' },
    { minutes: 30, label: '30 min' },
    { minutes: 60, label: '1 h' },
    { minutes: 240, label: '4 h' },
  ];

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

  // Blocked services catalog + the form's custom-set selection.
  let servicesCatalog = $state([]);
  let servicesCatalogLoading = $state(true);
  let servicesCatalogLoaded = $state(false);
  let servicesCatalogError = $state('');
  let servicesOverride = $state(false);
  let customServices = $state([]);
  let svcQuery = $state('');

  // Quota editor state.
  let quotaClientId = $state(null);
  let quotaCategory = $state('');
  let quotaMinutes = $state('30');
  let quotaDays = $state([...ALL_DAYS]);
  let quotaFormError = $state('');
  let quotaSaving = $state(false);
  let quotaErrors = $state({});
  let quotaBusy = $state({});
  let editingQuotaId = $state(null);
  let editQuotaMinutes = $state('');
  let editQuotaDays = $state([...ALL_DAYS]);

  // Timed pause dialog state.
  let pauseTarget = $state(null);
  let pauseMinutesInput = $state(60);
  let pauseError = $state('');
  let pauseSaving = $state(false);
  let pauseFirstInput = $state(null);

  function maskToDays(mask) {
    const m = Number(mask) || 0;
    return DAY_NAMES.map((_, i) => Boolean(m & (1 << i)));
  }

  // Bit 0 = Mon ... bit 6 = Sun.
  function daysToMask(days) {
    return days.reduce((m, on, i) => (on ? m | (1 << i) : m), 0);
  }

  function fmtDaysMask(mask) {
    const m = Number(mask) || 0;
    const on = DAY_NAMES.filter((_, i) => m & (1 << i));
    if (on.length === 7) return 'Every day';
    return on.length ? on.join(', ') : 'None';
  }

  function ensureQuotaClient() {
    if (clients.length === 0) {
      quotaClientId = null;
      return;
    }
    if (!clients.some((c) => String(c.id) === String(quotaClientId))) {
      quotaClientId = clients[0].id;
    }
  }

  async function load() {
    loading = true;
    error = '';
    try {
      const [c, l] = await Promise.all([api.clients(), api.lists()]);
      clients = c;
      lists = l;
      ensureQuotaClient();
    } catch (e) {
      error = e.message;
    } finally {
      loading = false;
    }
  }

  async function loadServices() {
    servicesCatalogLoading = true;
    servicesCatalogError = '';
    try {
      servicesCatalog = await api.services();
      servicesCatalogLoaded = true;
    } catch (e) {
      servicesCatalogError = e.message || 'Could not load blocked services.';
    } finally {
      servicesCatalogLoading = false;
    }
  }

  onMount(() => {
    load();
    loadServices();
  });

  let listNames = $derived(new Map(lists.map((l) => [String(l.id), l.url || `List ${l.id}`])));
  let knownServiceIds = $derived(new Set(servicesCatalog.map((s) => String(s.id))));
  let filteredCatalog = $derived.by(() => {
    const needle = svcQuery.trim().toLowerCase();
    return servicesCatalog
      .filter((s) => {
        if (!needle) return true;
        return [s.name, s.category, categoryLabel(s.category)].some((v) =>
          String(v ?? '').toLowerCase().includes(needle),
        );
      })
      .slice()
      .sort(
        (a, b) =>
          categoryLabel(a.category).localeCompare(categoryLabel(b.category)) ||
          a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
      );
  });

  function toggleCustomService(id) {
    const key = String(id);
    customServices = customServices.includes(key)
      ? customServices.filter((s) => s !== key)
      : [...customServices, key];
  }

  function clientServiceSummary(c) {
    if (!c.servicesOverride) return 'Inherits the global blocked services';
    if (c.serviceIds.length === 0) return 'Custom set: no services blocked for this client';
    const names = c.serviceIds.map((id) => {
      const match = servicesCatalog.find((s) => String(s.id) === String(id));
      return match ? match.name : String(id);
    });
    return `Custom set: ${names.join(', ')}`;
  }
  let quotaClient = $derived(clients.find((c) => String(c.id) === String(quotaClientId)) ?? null);

  function resetForm() {
    editingId = null;
    name = '';
    ip = '';
    enabled = true;
    selected = [];
    servicesOverride = false;
    customServices = [];
    svcQuery = '';
    formError = '';
  }

  function startEdit(client) {
    editingId = client.id;
    name = client.name;
    ip = client.ip;
    enabled = client.enabled;
    selected = client.listIds.map(String);
    servicesOverride = Boolean(client.servicesOverride);
    customServices = (client.serviceIds || []).map(String);
    svcQuery = '';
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
    const wasNew = editingId === null;
    try {
      const saved = wasNew
        ? await api.addClient({ name: name.trim(), ip: ip.trim(), listIds })
        : await api.updateClient(editingId, { name: name.trim(), enabled, listIds });
      const targetId = wasNew ? saved?.id : editingId;

      // Catalog failed to load: keep the server's service settings untouched and save the rest.
      let servicesError = '';
      if (servicesCatalogLoaded) {
        if (targetId === undefined || targetId === null) {
          servicesError = 'the server did not return the new client id';
        } else {
          try {
            const serviceIds = servicesOverride
              ? customServices.filter((id) => knownServiceIds.has(String(id)))
              : [];
            await api.setClientServices(targetId, { override: servicesOverride, serviceIds });
          } catch (e) {
            servicesError = e.message || 'Unknown error';
          }
        }
      }

      if (servicesError) {
        if (wasNew && targetId !== undefined && targetId !== null) {
          // Keep editing the client that now exists so retrying does not create a duplicate.
          editingId = targetId;
        }
        await load();
        formError = wasNew
          ? `Client “${name.trim()}” was created, but its blocked services could not be saved: ${servicesError}. The form now edits that client — save again to retry.`
          : `Client details were saved, but its blocked services could not be saved: ${servicesError}.`;
        return;
      }

      resetForm();
      await load();
    } catch (e) {
      formError = e.message;
    } finally {
      saving = false;
    }
  }

  function mergeClient(prev, updated) {
    return {
      ...prev,
      ...updated,
      name: updated.name || prev.name,
      ip: updated.ip || prev.ip,
      paused: updated.paused === undefined ? prev.paused : updated.paused,
      pausedUntilUnix:
        updated.pausedUntilUnix === undefined ? prev.pausedUntilUnix : updated.pausedUntilUnix,
      listIds: Array.isArray(updated.listIds) ? updated.listIds : prev.listIds,
      quotas: Array.isArray(updated.quotas) ? updated.quotas : prev.quotas,
      servicesOverride:
        updated.servicesOverride === undefined ? prev.servicesOverride : updated.servicesOverride,
      serviceIds: Array.isArray(updated.serviceIds) ? updated.serviceIds : prev.serviceIds,
    };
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
      // PATCH may omit unchanged fields; keep known values when a field is missing.
      if (updated && updated.id !== undefined) replaceRow(mergeClient(client, updated), client.id);
    } catch (e) {
      clients = clients.map((c) => (c.id === client.id ? { ...c, enabled: client.enabled } : c));
      rowErrors = { ...rowErrors, [client.id]: e.message };
    } finally {
      busy = { ...busy, [client.id]: '' };
    }
  }

  async function pauseIndefinitely(client) {
    rowErrors = { ...rowErrors, [client.id]: '' };
    busy = { ...busy, [client.id]: 'pause' };
    try {
      const updated = await api.updateClient(client.id, { paused: true });
      if (updated && updated.id !== undefined) {
        replaceRow(mergeClient(client, updated), client.id);
      } else {
        clients = clients.map((c) =>
          c.id === client.id ? { ...c, paused: true, pausedUntilUnix: null } : c,
        );
      }
    } catch (e) {
      rowErrors = { ...rowErrors, [client.id]: e.message };
    } finally {
      busy = { ...busy, [client.id]: '' };
    }
  }

  async function resumePausedClient(client) {
    rowErrors = { ...rowErrors, [client.id]: '' };
    busy = { ...busy, [client.id]: 'pause' };
    try {
      const updated = await api.resumeClient(client.id);
      if (updated && updated.id !== undefined) {
        replaceRow(mergeClient(client, updated), client.id);
      } else {
        clients = clients.map((c) =>
          c.id === client.id ? { ...c, paused: false, pausedUntilUnix: null } : c,
        );
      }
    } catch (e) {
      rowErrors = { ...rowErrors, [client.id]: e.message };
    } finally {
      busy = { ...busy, [client.id]: '' };
    }
  }

  function openPauseModal(client) {
    pauseTarget = client;
    pauseMinutesInput = 60;
    pauseError = '';
    pauseSaving = false;
    tick().then(() => pauseFirstInput?.focus());
  }

  function closePauseModal() {
    if (pauseSaving) return;
    pauseTarget = null;
    pauseError = '';
  }

  function onkeydown(event) {
    if (pauseTarget && event.key === 'Escape') closePauseModal();
  }

  async function submitTimedPause(event) {
    event.preventDefault();
    if (!pauseTarget || pauseSaving) return;
    pauseError = '';
    const mins = Number(pauseMinutesInput);
    if (!Number.isInteger(mins) || mins < 1 || mins > 10080) {
      pauseError = 'Minutes must be a whole number between 1 and 10080.';
      return;
    }
    const client = pauseTarget;
    pauseSaving = true;
    rowErrors = { ...rowErrors, [client.id]: '' };
    try {
      const updated = await api.pauseClient(client.id, mins);
      if (updated && updated.id !== undefined) {
        replaceRow(mergeClient(client, updated), client.id);
      } else {
        clients = clients.map((c) => (c.id === client.id ? { ...c, paused: true } : c));
      }
      pauseTarget = null;
      pauseError = '';
    } catch (e) {
      pauseError = e.message || 'Could not pause client.';
    } finally {
      pauseSaving = false;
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
      if (String(quotaClientId) === String(client.id)) {
        quotaClientId = null;
        ensureQuotaClient();
      }
    } catch (e) {
      rowErrors = { ...rowErrors, [client.id]: e.message };
      busy = { ...busy, [client.id]: '' };
    }
  }

  // ----- Quotas -----

  function validateQuota(category, minutes, days) {
    const cat = category.trim();
    if (!cat) return { error: 'Category is required.' };
    const mins = Number(minutes);
    if (!Number.isInteger(mins) || mins < 1 || mins > 1440) {
      return { error: 'Minutes per day must be a whole number between 1 and 1440.' };
    }
    const mask = daysToMask(days);
    if (mask === 0) return { error: 'Pick at least one weekday.' };
    return { category: cat, minutes: mins, daysMask: mask };
  }

  function patchQuotas(clientId, fn) {
    clients = clients.map((c) => (c.id === clientId ? { ...c, quotas: fn(c.quotas) } : c));
  }

  async function addQuota(event) {
    event.preventDefault();
    quotaFormError = '';
    if (!quotaClient) {
      quotaFormError = 'Select a client first.';
      return;
    }
    const checked = validateQuota(quotaCategory, quotaMinutes, quotaDays);
    if (checked.error) {
      quotaFormError = checked.error;
      return;
    }
    const clientId = quotaClient.id;
    quotaSaving = true;
    try {
      const created = await api.addQuota(clientId, {
        category: checked.category,
        minutes: checked.minutes,
        daysMask: checked.daysMask,
      });
      if (created && created.id !== undefined) {
        patchQuotas(clientId, (qs) => [...qs, created]);
      } else {
        await load();
      }
      quotaCategory = '';
      quotaMinutes = '30';
      quotaDays = [...ALL_DAYS];
    } catch (e) {
      quotaFormError = e.message;
    } finally {
      quotaSaving = false;
    }
  }

  function startEditQuota(q) {
    editingQuotaId = q.id;
    editQuotaMinutes = q.minutes;
    editQuotaDays = maskToDays(q.daysMask);
    quotaErrors = { ...quotaErrors, [q.id]: '' };
  }

  function cancelEditQuota() {
    editingQuotaId = null;
  }

  async function saveQuota(q) {
    quotaErrors = { ...quotaErrors, [q.id]: '' };
    const checked = validateQuota(q.category, editQuotaMinutes, editQuotaDays);
    if (checked.error) {
      quotaErrors = { ...quotaErrors, [q.id]: checked.error };
      return;
    }
    if (!quotaClient) return;
    const clientId = quotaClient.id;
    quotaBusy = { ...quotaBusy, [q.id]: 'save' };
    try {
      const updated = await api.updateQuota(q.id, {
        minutes: checked.minutes,
        daysMask: checked.daysMask,
      });
      const next = updated && updated.id !== undefined ? updated : { ...q, ...checked };
      patchQuotas(clientId, (qs) => qs.map((x) => (x.id === q.id ? next : x)));
      if (editingQuotaId === q.id) editingQuotaId = null;
    } catch (e) {
      quotaErrors = { ...quotaErrors, [q.id]: e.message };
    } finally {
      quotaBusy = { ...quotaBusy, [q.id]: '' };
    }
  }

  async function removeQuota(q) {
    if (!quotaClient) return;
    if (!confirm(`Delete quota "${q.category}"?`)) return;
    const clientId = quotaClient.id;
    quotaErrors = { ...quotaErrors, [q.id]: '' };
    quotaBusy = { ...quotaBusy, [q.id]: 'delete' };
    try {
      await api.deleteQuota(q.id);
      patchQuotas(clientId, (qs) => qs.filter((x) => x.id !== q.id));
      if (editingQuotaId === q.id) editingQuotaId = null;
    } catch (e) {
      quotaErrors = { ...quotaErrors, [q.id]: e.message };
    } finally {
      quotaBusy = { ...quotaBusy, [q.id]: '' };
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

  <p class="alert alert-info">
    <Icon name="info" size={16} />
    <span>
      Clients not listed here are not restricted: their queries are filtered using all enabled
      lists. A listed client only gets the lists assigned to it.
    </span>
  </p>

  <div class="card">
    <div class="card-head">
      <h2>{editingId === null ? 'Add client' : `Edit client: ${name || ip}`}</h2>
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
        <p class="alert alert-info small" style="margin: 0">
          <strong>No lists selected = all enabled lists apply.</strong>
        </p>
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
                <span class="url">
                  {l.url}{#if l.category}<span class="muted">{' · '}{l.category}</span>{/if}{#if l.action === 'track'}<span class="muted">{' · '}track</span>{/if}{#if !l.enabled}<span class="muted">{' '}(disabled)</span>{/if}
                </span>
              </label>
            {/each}
          </div>
        {/if}
      </div>
      <div class="field grow" style="flex-basis: 100%">
        <span id="client-services-label">Blocked services</span>
        {#if servicesCatalogLoading && !servicesCatalogLoaded}
          <p class="small muted" style="margin: 0" aria-live="polite">Loading blocked services…</p>
        {:else if servicesCatalogError && !servicesCatalogLoaded}
          <div class="row" style="gap: 0.5rem">
            <div class="alert alert-error small" role="alert" style="margin: 0; flex: 1 1 240px">
              Could not load blocked services: {servicesCatalogError}. Other client settings can still
              be saved.
            </div>
            <button type="button" class="btn btn-sm" onclick={loadServices} disabled={servicesCatalogLoading}>
              Retry
            </button>
          </div>
        {:else}
          <div class="radio-seg" role="radiogroup" aria-labelledby="client-services-label">
            <label class="radio-seg-opt">
              <input
                type="radio"
                name="client-services-mode"
                bind:group={servicesOverride}
                value={false}
              />
              <span>Inherit global</span>
            </label>
            <label class="radio-seg-opt">
              <input
                type="radio"
                name="client-services-mode"
                bind:group={servicesOverride}
                value={true}
              />
              <span>Custom set</span>
            </label>
          </div>
          {#if !servicesOverride}
            <p class="small muted" style="margin: 0">
              This client blocks the same services as the global set on the Blocked services page.
            </p>
          {:else if servicesCatalog.length === 0}
            <p class="small muted" style="margin: 0">No services are available to pick from.</p>
          {:else}
            <div class="svc-picker-head">
              <input
                type="search"
                placeholder="Filter services…"
                aria-label="Filter blocked services"
                autocomplete="off"
                bind:value={svcQuery}
              />
              <span class="small muted nowrap" aria-live="polite">
                {customServices.length} selected
              </span>
            </div>
            {#if filteredCatalog.length === 0}
              <p class="small muted" style="margin: 0">No services match “{svcQuery.trim()}”.</p>
            {:else}
              <div class="svc-picker" role="group" aria-label="Custom blocked services">
                {#each filteredCatalog as s (s.id)}
                  <label class="svc-pick">
                    <input
                      type="checkbox"
                      checked={customServices.includes(String(s.id))}
                      onchange={() => toggleCustomService(s.id)}
                    />
                    <span class="svc-pick-text">
                      <span class="svc-pick-name break">{s.name}</span>
                      <span class="small muted">{categoryLabel(s.category)}</span>
                    </span>
                  </label>
                {/each}
              </div>
            {/if}
            {#if customServices.length === 0}
              <p class="small muted" style="margin: 0">
                No services selected: this client will not have any services blocked by its custom set.
              </p>
            {/if}
          {/if}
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
    <div class="card-head">
      <h2>Configured clients</h2>
      <span class="small muted">{clients.length} {clients.length === 1 ? 'client' : 'clients'}</span>
    </div>
    {#if loading && clients.length === 0}
      <p class="loading" aria-live="polite">Loading clients…</p>
    {:else if clients.length === 0}
      <p class="empty">No clients configured. All devices use every enabled list.</p>
    {:else}
      <div class="table-wrap">
        <table class="wide table-clients">
          <thead>
            <tr>
              <th>Name</th>
              <th class="hide-sm">IP</th>
              <th class="hide-sm">Enabled</th>
              <th>Paused</th>
              <th class="hide-sm">Assigned lists</th>
              <th class="hide-sm">Blocked services</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each clients as c (c.id)}
              <tr>
                <td class="break client-name">
                  {c.name || '—'}
                  {#if rowErrors[c.id]}
                    <div class="alert alert-error small" role="alert" style="margin-top: 0.4rem; font-weight: 400">
                      {rowErrors[c.id]}
                    </div>
                  {/if}
                </td>
                <td class="nowrap mono hide-sm">{c.ip || '—'}</td>
                <td class="hide-sm">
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
                  <div class="pause-cell">
                    <span class="badge {c.paused ? 'badge-blocked' : 'badge-muted'}" style="white-space: nowrap">
                      {c.paused ? 'Paused' : 'Not paused'}
                    </span>
                    {#if c.paused && c.pausedUntilUnix}
                      <span class="small muted">{fmtPauseUntil(c.pausedUntilUnix)}</span>
                    {/if}
                    <div class="btn-row">
                      {#if c.paused}
                        <button
                          class="btn btn-sm"
                          disabled={Boolean(busy[c.id])}
                          aria-label={`Resume client ${c.name || c.ip}`}
                          onclick={() => resumePausedClient(c)}
                        >
                          {busy[c.id] === 'pause' ? '…' : 'Resume'}
                        </button>
                      {:else}
                        <button
                          class="btn btn-sm"
                          disabled={Boolean(busy[c.id])}
                          aria-label={`Pause client ${c.name || c.ip} indefinitely`}
                          onclick={() => pauseIndefinitely(c)}
                        >
                          {busy[c.id] === 'pause' ? '…' : 'Pause'}
                        </button>
                        <button
                          class="btn btn-sm"
                          disabled={Boolean(busy[c.id])}
                          aria-label={`Pause client ${c.name || c.ip} for a set time`}
                          onclick={() => openPauseModal(c)}
                        >
                          Pause for…
                        </button>
                      {/if}
                    </div>
                  </div>
                </td>
                <td class="hide-sm">
                  {#if c.listIds.length === 0}
                    <span class="small muted">All enabled lists apply</span>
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
                <td class="hide-sm">
                  {#if c.servicesOverride}
                    <span class="badge badge-warn" title={clientServiceSummary(c)}>
                      <Icon name="ban" size={11} />
                      {#if c.serviceIds.length === 0}
                        Custom: none
                      {:else}
                        {c.serviceIds.length} custom {c.serviceIds.length === 1 ? 'service' : 'services'}
                      {/if}
                    </span>
                  {:else}
                    <span class="small muted" title={clientServiceSummary(c)}>Inherits global</span>
                  {/if}
                </td>
                <td class="nowrap">
                  <div class="btn-row" style="flex-wrap: nowrap">
                    <button
                      class="btn btn-sm"
                      aria-label={`Edit client ${c.name || c.ip}`}
                      onclick={() => startEdit(c)}
                    >
                      <Icon name="edit" size={13} />Edit
                    </button>
                    <button
                      class="btn btn-sm btn-danger"
                      disabled={Boolean(busy[c.id])}
                      aria-label={`Delete client ${c.name || c.ip}`}
                      onclick={() => remove(c)}
                    >
                      <Icon name="trash" size={13} />Delete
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

  <div class="card">
    <div class="card-head">
      <h2>Screen-time quotas</h2>
    </div>
    <p class="small muted" style="margin-bottom: 0.9rem">
      A quota applies on the checked weekdays and resets at midnight; outside checked days the
      category is unlimited.
    </p>
    {#if loading && clients.length === 0}
      <p class="loading" aria-live="polite">Loading quotas…</p>
    {:else if clients.length === 0}
      <p class="empty">Add a client first to set screen-time quotas.</p>
    {:else}
      <div class="stack">
        <label class="field" style="max-width: 18rem">
          <span>Client</span>
          <select bind:value={quotaClientId}>
            {#each clients as c (c.id)}
              <option value={c.id}>{c.name || c.ip}</option>
            {/each}
          </select>
        </label>

        {#if quotaClient}
          {#if quotaClient.quotas.length === 0}
            <p class="empty">No quotas for {quotaClient.name || quotaClient.ip} yet. Add one below.</p>
          {:else}
            <div class="table-wrap">
              <table class="wide" style="min-width: 560px">
                <thead>
                  <tr>
                    <th>Category</th>
                    <th class="num">Minutes / day</th>
                    <th>Weekdays</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {#each quotaClient.quotas as q (q.id)}
                    {@const editing = editingQuotaId === q.id}
                    <tr>
                      <td>
                        <span class="chip">{q.category || '—'}</span>
                        {#if quotaErrors[q.id]}
                          <div class="alert alert-error small" role="alert" style="margin-top: 0.4rem">
                            {quotaErrors[q.id]}
                          </div>
                        {/if}
                      </td>
                      <td class="num">
                        {#if editing}
                          <input
                            type="number"
                            min="1"
                            max="1440"
                            step="1"
                            style="width: 6rem"
                            aria-label={`Minutes per day for ${q.category}`}
                            bind:value={editQuotaMinutes}
                          />
                        {:else}
                          {fmtInt(q.minutes)}
                        {/if}
                      </td>
                      <td>
                        {#if editing}
                          <div class="weekdays" role="group" aria-label={`Weekdays for ${q.category}`}>
                            {#each DAY_NAMES as day, i (day)}
                              <label class="check small">
                                <input type="checkbox" bind:checked={editQuotaDays[i]} />
                                <span>{day}</span>
                              </label>
                            {/each}
                          </div>
                        {:else}
                          <span class="small">{fmtDaysMask(q.daysMask)}</span>
                        {/if}
                      </td>
                      <td class="nowrap">
                        {#if editing}
                          <div class="btn-row" style="flex-wrap: nowrap">
                            <button
                              class="btn btn-sm btn-primary"
                              disabled={Boolean(quotaBusy[q.id])}
                              onclick={() => saveQuota(q)}
                            >
                              {quotaBusy[q.id] === 'save' ? 'Saving…' : 'Save'}
                            </button>
                            <button class="btn btn-sm" disabled={Boolean(quotaBusy[q.id])} onclick={cancelEditQuota}>
                              Cancel
                            </button>
                          </div>
                        {:else}
                          <div class="btn-row" style="flex-wrap: nowrap">
                            <button
                              class="btn btn-sm"
                              disabled={Boolean(quotaBusy[q.id])}
                              aria-label={`Edit quota ${q.category}`}
                              onclick={() => startEditQuota(q)}
                            >
                              <Icon name="edit" size={13} />Edit
                            </button>
                            <button
                              class="btn btn-sm btn-danger"
                              disabled={Boolean(quotaBusy[q.id])}
                              aria-label={`Delete quota ${q.category}`}
                              onclick={() => removeQuota(q)}
                            >
                              {quotaBusy[q.id] === 'delete' ? 'Deleting…' : 'Delete'}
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

          <form class="form-grid" onsubmit={addQuota}>
            <label class="field" style="flex: 0 1 150px">
              <span>Category</span>
              <input type="text" name="quotaCategory" placeholder="social" bind:value={quotaCategory} />
            </label>
            <label class="field" style="flex: 0 1 130px">
              <span>Minutes / day</span>
              <input
                type="number"
                name="quotaMinutes"
                min="1"
                max="1440"
                step="1"
                bind:value={quotaMinutes}
              />
            </label>
            <div class="field">
              <span id="quota-days-label">Weekdays</span>
              <div class="weekdays" role="group" aria-labelledby="quota-days-label">
                {#each DAY_NAMES as day, i (day)}
                  <label class="check small">
                    <input type="checkbox" bind:checked={quotaDays[i]} />
                    <span>{day}</span>
                  </label>
                {/each}
              </div>
            </div>
            <button type="submit" class="btn btn-primary" disabled={quotaSaving}>
              {quotaSaving ? 'Adding…' : 'Add quota'}
            </button>
          </form>
          {#if quotaFormError}
            <div class="alert alert-error" role="alert">{quotaFormError}</div>
          {/if}
        {/if}
      </div>
    {/if}
  </div>
</div>

<svelte:window {onkeydown} />

{#if pauseTarget}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) closePauseModal();
    }}
  >
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="pause-client-title">
      <form onsubmit={submitTimedPause} class="stack" style="gap: 0.9rem" novalidate>
        <div>
          <h2 id="pause-client-title">Pause {pauseTarget.name || pauseTarget.ip}</h2>
          <p class="small muted" style="margin-top: 0.25rem">
            DNS filtering is paused for this client, then resumes automatically. Choose 1–10080
            minutes.
          </p>
        </div>

        {#if pauseError}
          <div class="alert alert-error" role="alert">{pauseError}</div>
        {/if}

        <div class="field">
          <span id="pause-quick-label">Quick durations</span>
          <div class="seg" role="group" aria-labelledby="pause-quick-label">
            {#each QUICK_PAUSES as opt (opt.minutes)}
              <button
                type="button"
                aria-pressed={Number(pauseMinutesInput) === opt.minutes}
                disabled={pauseSaving}
                onclick={() => (pauseMinutesInput = opt.minutes)}
              >
                {opt.label}
              </button>
            {/each}
          </div>
        </div>

        <label class="field">
          <span>Minutes</span>
          <input
            bind:this={pauseFirstInput}
            type="number"
            name="pause-minutes"
            min="1"
            max="10080"
            step="1"
            bind:value={pauseMinutesInput}
            disabled={pauseSaving}
            required
          />
        </label>

        <div class="dialog-foot">
          <button type="button" class="btn" onclick={closePauseModal} disabled={pauseSaving}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={pauseSaving}>
            {pauseSaving ? 'Pausing…' : 'Pause client'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .client-name {
    font-weight: 600;
    min-width: 8.5rem;
  }

  @media (max-width: 640px) {
    .client-name {
      min-width: 0;
    }

    .table-clients th,
    .table-clients td {
      padding-left: 0.4rem;
      padding-right: 0.4rem;
    }
  }
</style>
