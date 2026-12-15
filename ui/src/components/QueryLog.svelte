<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt, fmtLatencyMs, fmtReason, fmtRcode, fmtTime } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';
  import QueryLogSettings from './QueryLogSettings.svelte';

  const meta = sectionById('querylog');
  const LIMIT = 100;

  let entries = $state([]);
  let total = $state(0);
  let offset = $state(0);
  let loading = $state(true);
  let error = $state('');
  let formError = $state('');

  let searchInput = $state('');
  let clientInput = $state('');
  let blockedOnly = $state(false);
  let applied = $state({ client: '', blocked: false, q: '' });
  let settings = $state({ retentionDays: 7, anonymizeClients: false });
  let settingsOpen = $state(false);
  let notice = $state('');
  // Service id -> name for "service:<id>" reasons; falls back to prettified ids on failure.
  let serviceNames = $state(new Map());

  let seq = 0;

  async function load(nextOffset = offset) {
    const mine = ++seq;
    loading = true;
    error = '';
    try {
      const res = await api.queryLog({
        limit: LIMIT,
        offset: nextOffset,
        blocked: applied.blocked ? true : undefined,
        client: applied.client || undefined,
        q: applied.q || undefined,
      });
      if (mine !== seq) return;
      entries = res.entries;
      total = res.total;
      offset = nextOffset;
    } catch (e) {
      if (mine !== seq) return;
      error = e.message;
    } finally {
      if (mine === seq) loading = false;
    }
  }

  onMount(() => {
    load(0);
    api
      .services()
      .then((list) => {
        serviceNames = new Map(list.map((s) => [String(s.id), s.name]));
      })
      .catch(() => {
        // The catalog is optional here; reasons fall back to a prettified id.
      });
    api
      .queryLogSettings()
      .then((s) => {
        settings = s;
      })
      .catch(() => {
        // The anonymization hint is optional; the log itself still loads.
      });
  });

  function applyFilters(event) {
    event?.preventDefault();
    const q = searchInput.trim();
    if (q.length > 200) {
      formError = 'Search text must be 200 characters or fewer.';
      return;
    }
    formError = '';
    applied = { client: clientInput.trim(), blocked: blockedOnly, q };
    load(0);
  }

  function clearFilters() {
    searchInput = '';
    clientInput = '';
    blockedOnly = false;
    formError = '';
    applied = { client: '', blocked: false, q: '' };
    load(0);
  }

  function clearSearch() {
    searchInput = '';
    formError = '';
    applied = { ...applied, q: '' };
    load(0);
  }

  function openSettings() {
    notice = '';
    settingsOpen = true;
  }

  async function onSettingsSaved(saved) {
    settings = saved ?? settings;
    notice = 'Log settings saved.';
    await load(offset);
  }

  let hasFilters = $derived(Boolean(applied.q || applied.client || applied.blocked));

  function goto(nextOffset) {
    load(Math.max(0, nextOffset));
  }

  let first = $derived(total === 0 ? 0 : offset + 1);
  let last = $derived(Math.min(offset + entries.length, total));
  let hasPrev = $derived(offset > 0 && !loading);
  let hasNext = $derived(offset + LIMIT < total && !loading);
</script>

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <button class="btn" onclick={openSettings}>
        <Icon name="lock" size={15} />
        Log settings
      </button>
      <button class="btn" onclick={() => load(offset)} disabled={loading}>
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Loading…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  {#if notice}
    <div class="alert alert-ok" role="status">{notice}</div>
  {/if}

  {#if settings.anonymizeClients}
    <p class="small muted row" style="gap: 0.35rem; margin: -0.35rem 0 0; flex-wrap: nowrap; align-items: flex-start">
      <Icon name="lock" size={13} />
      <span>Client IPs are anonymized in the log and top-clients statistics.</span>
    </p>
  {/if}

  <div class="card">
    <form class="form-grid" onsubmit={applyFilters}>
      <label class="field grow search-field">
        <span>Search</span>
        <input
          type="search"
          name="q"
          maxlength="200"
          placeholder="Search domain, client or reason…"
          autocomplete="off"
          aria-label="Search query log"
          bind:value={searchInput}
        />
      </label>
      <label class="field grow">
        <span>Client IP</span>
        <input
          type="search"
          name="client"
          placeholder="e.g. 192.168.1.20"
          inputmode="decimal"
          autocomplete="off"
          bind:value={clientInput}
        />
      </label>
      <label class="check" style="align-self: flex-end; min-height: 2.35rem">
        <input type="checkbox" bind:checked={blockedOnly} />
        <span>Blocked only</span>
      </label>
      <button type="submit" class="btn btn-primary" disabled={loading}>Apply filters</button>
      <button type="button" class="btn" onclick={clearFilters} disabled={loading}>Clear</button>
    </form>
    {#if formError}
      <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{formError}</div>
    {/if}
  </div>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load the query log: {error}</div>
  {/if}

  <div class="card">
    <div class="card-head">
      <h2>Queries</h2>
      <div class="row" style="gap: 0.4rem 0.6rem">
        {#if applied.q}
          <span class="badge badge-info">Search: “{applied.q}”</span>
          <button type="button" class="btn btn-sm" onclick={clearSearch} disabled={loading}>
            Clear search
          </button>
        {/if}
        <span class="small muted" aria-live="polite">
          {#if total > 0}
            Showing {fmtInt(first)}–{fmtInt(last)} of {fmtInt(total)}
          {:else if !loading}
            0 entries
          {/if}
        </span>
      </div>
    </div>

    {#if loading && entries.length === 0}
      <p class="loading" aria-live="polite">Loading query log…</p>
    {:else if entries.length === 0}
      <p class="empty">
        {#if hasFilters}
          No queries match these filters.
          <button type="button" class="btn btn-sm" style="margin-left: 0.5rem" onclick={clearFilters}>
            Clear filters
          </button>
        {:else}
          No queries logged yet.
        {/if}
      </p>
    {:else}
      <div class="table-wrap" aria-busy={loading}>
        <table class="wide" style="min-width: 900px">
          <thead>
            <tr>
              <th>Time (local)</th>
              <th>Client</th>
              <th>Name</th>
              <th>Type</th>
              <th>Rcode</th>
              <th>Category</th>
              <th>Blocked</th>
              <th>Reason</th>
              <th class="num">Latency</th>
            </tr>
          </thead>
          <tbody>
            {#each entries as e, i (offset + i)}
              <tr>
                <td class="nowrap small">{fmtTime(e.ts)}</td>
                <td class="nowrap mono">{e.client || '—'}</td>
                <td class="break mono" style="min-width: 10.5rem">{e.name || '—'}</td>
                <td class="nowrap">{e.qtype || '—'}</td>
                <td class="nowrap small">{fmtRcode(e.rcode)}</td>
                <td>
                  {#if e.category}
                    <span class="chip">{e.category}</span>
                  {:else}
                    <span class="muted">—</span>
                  {/if}
                </td>
                <td class="nowrap">
                  <span class="badge {e.blocked ? 'badge-blocked' : 'badge-allowed'}">
                    {e.blocked ? 'Blocked' : 'Forwarded'}
                  </span>
                </td>
                <td class="reason-cell">
                  {#if e.reason}
                    <span class="badge badge-muted reason-badge" style="font-weight: 600">
                      {fmtReason(e.reason, serviceNames)}
                    </span>
                  {:else}
                    <span class="muted">—</span>
                  {/if}
                </td>
                <td class="num">{fmtLatencyMs(e.latencyUs)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    <div class="row spread" style="margin-top: 0.85rem">
      <span class="small muted">100 entries per page</span>
      <div class="btn-row">
        <button class="btn btn-sm" disabled={!hasPrev} onclick={() => goto(offset - LIMIT)}>
          <Icon name="chevron-left" size={14} />Previous
        </button>
        <button class="btn btn-sm" disabled={!hasNext} onclick={() => goto(offset + LIMIT)}>
          Next<Icon name="chevron-right" size={14} />
        </button>
      </div>
    </div>
  </div>
</div>

<QueryLogSettings open={settingsOpen} onclose={() => (settingsOpen = false)} onsaved={onSettingsSaved} />
