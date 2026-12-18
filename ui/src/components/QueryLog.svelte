<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { apiFilters } from '../lib/apiFilters.js';
  import { fmtInt, fmtLatencyMs, fmtReason, fmtRcode, fmtTime } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';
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

  // Quick block/allow rule dialog
  let ruleDialog = $state(null); // { kind: 'block' | 'allow', entry }
  let ruleText = $state('');
  let ruleSaving = $state(false);
  let ruleError = $state('');
  let ruleInput = $state(null);

  function ruleDomain(entry) {
    return String(entry?.name ?? '').trim().replace(/\.+$/, '');
  }

  async function openRuleDialog(kind, entry) {
    const domain = ruleDomain(entry);
    if (!domain) return;
    notice = '';
    ruleError = '';
    ruleSaving = false;
    ruleText = `${kind === 'allow' ? '@@' : ''}||${domain}^`;
    ruleDialog = { kind, entry, domain };
  }

  function closeRuleDialog() {
    if (ruleSaving) return;
    ruleDialog = null;
    ruleError = '';
  }

  async function saveRule(event) {
    event?.preventDefault();
    if (!ruleDialog || ruleSaving) return;
    const text = ruleText.trim();
    if (!text) {
      ruleError = 'Enter a rule to save.';
      return;
    }
    ruleError = '';
    ruleSaving = true;
    try {
      const created = await apiFilters.addRule(text, true);
      ruleDialog = null;
      notice = `Added rule ${created?.text || text}`;
    } catch (e) {
      ruleError =
        e?.status === 409
          ? 'This rule already exists.'
          : e?.message || 'Could not add rule.';
    } finally {
      ruleSaving = false;
    }
  }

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
        <table class="wide table-querylog">
          <thead>
            <tr>
              <th class="hide-sm">Time (local)</th>
              <th class="hide-sm">Client</th>
              <th>Name</th>
              <th class="hide-sm">Type</th>
              <th class="hide-sm">Rcode</th>
              <th class="hide-sm">Category</th>
              <th>Blocked</th>
              <th class="hide-sm">Reason</th>
              <th class="num hide-sm">Latency</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each entries as e, i (offset + i)}
              {@const domain = ruleDomain(e)}
              <tr>
                <td class="nowrap small hide-sm">{fmtTime(e.ts)}</td>
                <td class="hide-sm ql-client">
                  {#if e.clientName}
                    <div class="client-label break">{e.clientName}</div>
                    <div class="client-ip mono small muted">{e.client || '—'}</div>
                  {:else}
                    <div class="client-ip mono">{e.client || '—'}</div>
                  {/if}
                </td>
                <td class="break mono ql-name">
                  {e.name || '—'}
                  {#if e.clientName || e.client}
                    <div class="ql-mobile-client">
                      {e.clientName ? `${e.clientName} (${e.client})` : e.client}
                    </div>
                  {/if}
                </td>
                <td class="nowrap hide-sm">{e.qtype || '—'}</td>
                <td class="nowrap small hide-sm">{fmtRcode(e.rcode)}</td>
                <td class="hide-sm">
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
                <td class="reason-cell hide-sm">
                  {#if e.reason}
                    <span class="badge badge-muted reason-badge" style="font-weight: 600">
                      {fmtReason(e.reason, serviceNames)}
                    </span>
                  {:else}
                    <span class="muted">—</span>
                  {/if}
                </td>
                <td class="num hide-sm">{fmtLatencyMs(e.latencyUs)}</td>
                <td class="nowrap">
                  {#if domain}
                    <div class="row-actions">
                      <button
                        type="button"
                        class="btn btn-sm action-btn action-block"
                        aria-label={`Block ${domain}`}
                        title={`Block ${domain}`}
                        onclick={() => openRuleDialog('block', e)}
                      >
                        <Icon name="ban" size={13} />
                        Block
                      </button>
                      <button
                        type="button"
                        class="btn btn-sm action-btn action-allow"
                        aria-label={`Allow ${domain}`}
                        title={`Allow ${domain}`}
                        onclick={() => openRuleDialog('allow', e)}
                      >
                        <Icon name="check" size={13} />
                        Allow
                      </button>
                    </div>
                  {:else}
                    <span class="muted">—</span>
                  {/if}
                </td>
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

{#if ruleDialog}
  <Modal
    labelledBy="ql-rule-title"
    describedBy="ql-rule-desc"
    initialFocus={ruleInput}
    onclose={closeRuleDialog}
  >
    <form onsubmit={saveRule} class="stack" style="gap: 0.9rem" novalidate>
        <div>
          <h2 id="ql-rule-title">
            {ruleDialog.kind === 'allow' ? 'Allow domain' : 'Block domain'}
          </h2>
          <p id="ql-rule-desc" class="small muted" style="margin-top: 0.25rem">
            {#if ruleDialog.kind === 'allow'}
              Creates an <code>@@</code> exception rule for this domain and its subdomains. Allow
              rules win over ordinary block rules and blocklists.
            {:else}
              Creates a block rule for this domain and its subdomains.
            {/if}
            You can edit the rule text to use a wildcard, regular expression or modifiers.
          </p>
        </div>

        <dl class="rule-context">
          <div>
            <dt>Domain</dt>
            <dd class="mono break">{ruleDialog.domain}</dd>
          </div>
          <div>
            <dt>Client</dt>
            <dd class="break">
              {#if ruleDialog.entry?.clientName}
                <div>{ruleDialog.entry.clientName}</div>
              {/if}
              <div class="mono">{ruleDialog.entry?.client || '—'}</div>
            </dd>
          </div>
          <div>
            <dt>Result</dt>
            <dd>
              {ruleDialog.entry?.blocked ? 'Blocked' : 'Forwarded'}
              {#if ruleDialog.entry?.reason}
                <span class="muted">· {fmtReason(ruleDialog.entry.reason, serviceNames)}</span>
              {/if}
            </dd>
          </div>
        </dl>

        <label class="field">
          <span>Rule text</span>
          <input
            bind:this={ruleInput}
            type="text"
            class="mono-input"
            name="ruleText"
            spellcheck="false"
            autocomplete="off"
            aria-label="Rule text"
            aria-invalid={ruleError ? 'true' : undefined}
            aria-describedby={ruleError ? 'ql-rule-error' : undefined}
            bind:value={ruleText}
            disabled={ruleSaving}
          />
        </label>

        {#if ruleError}
          <div id="ql-rule-error" class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span class="break">{ruleError}</span>
          </div>
        {/if}

        <div class="dialog-foot">
          <button type="button" class="btn" onclick={closeRuleDialog} disabled={ruleSaving}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={ruleSaving}>
            <Icon
              name={ruleSaving ? 'refresh' : 'check'}
              size={15}
              class={ruleSaving ? 'spin' : ''}
            />
            {ruleSaving ? 'Saving…' : 'Save rule'}
          </button>
        </div>
    </form>
  </Modal>
{/if}

<style>
  .table-wrap table.wide th,
  .table-wrap table.wide td {
    padding-left: 0.5rem;
    padding-right: 0.5rem;
  }

  .ql-name {
    min-width: 7.5rem;
  }

  .ql-client {
    min-width: 8.5rem;
  }

  .ql-mobile-client {
    display: none;
    margin-top: 0.15rem;
    font-family: var(--sans);
    font-size: 0.72rem;
    font-weight: 500;
    color: var(--muted);
    overflow-wrap: anywhere;
  }

  .client-label {
    font-weight: 600;
    line-height: 1.3;
  }

  .client-ip {
    white-space: nowrap;
  }

  @media (max-width: 640px) {
    .ql-name {
      min-width: 0;
    }

    .ql-mobile-client {
      display: block;
    }
  }

  .row-actions {
    display: flex;
    align-items: center;
    gap: 0.3rem;
  }

  .action-btn {
    min-height: 1.7rem;
    padding: 0.12rem 0.38rem;
    gap: 0.2rem;
    font-size: 0.7rem;
  }

  .action-block {
    color: var(--danger);
  }

  .action-block:hover:not(:disabled) {
    background: var(--danger-soft);
    border-color: color-mix(in srgb, var(--danger) 34%, var(--border));
    color: var(--danger);
  }

  .action-allow {
    color: var(--ok);
  }

  .action-allow:hover:not(:disabled) {
    background: var(--ok-soft);
    border-color: color-mix(in srgb, var(--ok) 34%, var(--border));
    color: var(--ok);
  }

  .mono-input {
    font-family: var(--mono);
  }

  .rule-context {
    margin: 0;
    padding: 0.6rem 0.75rem;
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
    background: var(--surface-2);
    border: 1px solid var(--border-soft);
    border-radius: 11px;
  }

  .rule-context > div {
    display: grid;
    grid-template-columns: 4.2rem minmax(0, 1fr);
    gap: 0.5rem;
    align-items: baseline;
    font-size: 0.8rem;
  }

  .rule-context dt {
    color: var(--muted);
    font-weight: 550;
  }

  .rule-context dd {
    margin: 0;
    min-width: 0;
  }
</style>
