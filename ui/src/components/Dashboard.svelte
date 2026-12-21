<script>
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import {
    fmtInt,
    fmtLatencyMs,
    fmtPercent,
    fmtRcode,
    fmtTime,
    fmtUptime,
  } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';
  import BarChart from './BarChart.svelte';

  const meta = sectionById('dashboard');

  let { update = null, updateChecking = false, updateError = '', oncheck = null } = $props();

  let status = $state(null);
  let recent = $state({ total: 0, entries: [] });
  let stats = $state({ days: [], topBlocked: [], topQueried: [], topClients: [] });
  let statsLoaded = $state(false);
  let logLoaded = $state(false);
  let loading = $state(true);
  let error = $state('');
  let seq = 0;
  let autoTimer = null;
  let autoBusy = false;
  const AUTO_REFRESH_MS = 15_000;

  function onVisibilityChange() {
    if (document.visibilityState === 'visible') load({ silent: true });
  }

  // Each section renders as soon as its request settles; the 7-day stats
  // aggregation reads the compact rollup tables, so silent auto-refresh is cheap.
  async function load({ silent = false } = {}) {
    if (silent) {
      if (loading || autoBusy || document.visibilityState === 'hidden') return;
      autoBusy = true;
    } else {
      loading = true;
      error = '';
    }
    const mine = ++seq;
    async function apply(request, onOk, onDone) {
      try {
        const value = await request;
        if (mine === seq) onOk(value);
      } catch (e) {
        if (mine === seq && !silent && !error) error = e.message;
      } finally {
        if (mine === seq && onDone) onDone();
      }
    }
    await Promise.all([
      apply(api.status(), (value) => (status = value)),
      apply(
        api.queryLog({ limit: 20, offset: 0 }),
        (value) => (recent = value),
        () => (logLoaded = true),
      ),
      apply(
        api.stats(7),
        (value) => (stats = value),
        () => (statsLoaded = true),
      ),
    ]);
    if (silent) {
      autoBusy = false;
    } else if (mine === seq) {
      loading = false;
    }
  }

  onMount(() => {
    load();
    autoTimer = setInterval(() => load({ silent: true }), AUTO_REFRESH_MS);
    document.addEventListener('visibilitychange', onVisibilityChange);
  });

  onDestroy(() => {
    if (autoTimer) clearInterval(autoTimer);
    document.removeEventListener('visibilitychange', onVisibilityChange);
  });

  let lookups = $derived((status?.cacheHits ?? 0) + (status?.cacheMisses ?? 0));
  const maxTop = (list) => Math.max(1, ...list.map((item) => Number(item.count) || 0));
</script>

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <button class="btn" onclick={() => load()} disabled={loading} title="Auto-refreshes every 15 seconds">
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Refreshing…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load the dashboard: {error}</div>
  {/if}

  {#if loading && !status}
    <p class="loading" aria-live="polite">Loading status…</p>
  {:else if status}
    <div class="cards">
      <div class="card stat-card stat-card-hero">
        <div class="stat-top">
          <span class="stat-icon"><Icon name="activity" size={15} /></span>
          <span class="stat-label">Queries</span>
        </div>
        <div class="stat-value">{fmtInt(status.queriesTotal)}</div>
        <div class="stat-sub">all time</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon danger"><Icon name="ban" size={15} /></span>
          <span class="stat-label">Blocked</span>
        </div>
        <div class="stat-value">{fmtInt(status.queriesBlocked)}</div>
        <div class="stat-sub">
          {fmtPercent(status.queriesBlocked, status.queriesTotal)} of queries
        </div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon ok"><Icon name="gauge" size={15} /></span>
          <span class="stat-label">Cache hit ratio</span>
        </div>
        <div class="stat-value">{fmtPercent(status.cacheHits, lookups)}</div>
        <div class="stat-sub">
          {fmtInt(status.cacheHits)} hits / {fmtInt(status.cacheMisses)} misses
        </div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon neutral"><Icon name="database" size={15} /></span>
          <span class="stat-label">Cache entries</span>
        </div>
        <div class="stat-value">{fmtInt(status.cacheEntries)}</div>
        <div class="stat-sub">of {fmtInt(status.cacheCapacity)} capacity</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon"><Icon name="layers" size={15} /></span>
          <span class="stat-label">Lists</span>
        </div>
        <div class="stat-value">{fmtInt(status.listCount)}</div>
        <div class="stat-sub">subscriptions</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon"><Icon name="clients" size={15} /></span>
          <span class="stat-label">Clients</span>
        </div>
        <div class="stat-value">{fmtInt(status.clientCount)}</div>
        <div class="stat-sub">configured</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon neutral"><Icon name="clock" size={15} /></span>
          <span class="stat-label">Uptime</span>
        </div>
        <div class="stat-value">{fmtUptime(status.uptimeSecs)}</div>
        <div class="stat-sub">{status.version ? `Ferrous ${status.version}` : 'version unknown'}</div>
      </div>
    </div>

    <div class="card update-card" class:is-available={update?.updateAvailable}>
      <div class="update-copy" aria-live="polite">
        <span
          class="stat-icon"
          class:ok={!updateError && update && !update.updateAvailable}
          class:danger={Boolean(updateError)}
        >
          <Icon
            name={updateError
              ? 'alert'
              : update?.updateAvailable
                ? 'arrow-up'
                : update
                  ? 'check'
                  : 'info'}
            size={15}
          />
        </span>
        <div class="update-text">
          {#if updateError}
            <strong>Could not check for updates</strong>
            <span class="small muted">{updateError}</span>
          {:else if update?.updateAvailable}
            <strong>Update available — Ferrous {update.latestVersion}</strong>
            <span class="small muted">
              Running v{update.currentVersion}. Update on the host with
              <code>sudo ferrous-update</code>.
            </span>
          {:else if update}
            <strong>Ferrous is up to date</strong>
            <span class="small muted">
              Running v{update.currentVersion}; the latest GitHub release is v{update.latestVersion}.
            </span>
          {:else}
            <strong>Version {status.version || 'unknown'}</strong>
            <span class="small muted">Check GitHub for a newer Ferrous release.</span>
          {/if}
        </div>
      </div>
      <div class="update-actions">
        {#if update?.updateAvailable && update.releaseUrl}
          <a class="btn btn-sm" href={update.releaseUrl} target="_blank" rel="noopener noreferrer">
            Release notes
          </a>
        {/if}
        {#if oncheck}
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => oncheck(true)}
            disabled={updateChecking}
          >
            <Icon name="refresh" size={14} class={updateChecking ? 'spin' : ''} />
            {updateChecking ? 'Checking…' : 'Check for updates'}
          </button>
        {/if}
      </div>
    </div>

    {#if !statsLoaded}
      <div class="card">
        <p class="loading" aria-live="polite">Loading statistics…</p>
      </div>
    {:else}
      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <h2>Last 7 days</h2>
            <span class="small muted">total vs blocked</span>
          </div>
          {#if stats.days.length === 0}
            <p class="empty">No daily statistics yet.</p>
          {:else}
            <BarChart days={stats.days} />
          {/if}
        </div>

        <div class="card">
          <div class="card-head">
            <h2>Top blocked</h2>
            <span class="small muted">7 days</span>
          </div>
          {#if stats.topBlocked.length === 0}
            <p class="empty">Nothing blocked in the last 7 days.</p>
          {:else}
            <ul class="top-list">
              {#each stats.topBlocked.slice(0, 5) as item, i (item.key + i)}
                <li>
                  <span class="top-key">{item.key || '—'}</span>
                  <span class="top-count">{fmtInt(item.count)}</span>
                  <span class="top-meter" aria-hidden="true">
                    <span style={`width: ${(item.count / maxTop(stats.topBlocked)) * 100}%`}></span>
                  </span>
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <h2>Top queried</h2>
            <span class="small muted">7 days</span>
          </div>
          {#if (stats.topQueried ?? []).length === 0}
            <p class="empty">No queries in the last 7 days.</p>
          {:else}
            <ul class="top-list">
              {#each stats.topQueried as item, i (item.key + i)}
                <li>
                  <span class="top-key">{item.key || '—'}</span>
                  <span class="top-count">{fmtInt(item.count)}</span>
                  <span class="top-meter" aria-hidden="true">
                    <span style={`width: ${(item.count / maxTop(stats.topQueried)) * 100}%`}></span>
                  </span>
                </li>
              {/each}
            </ul>
          {/if}
        </div>

        <div class="card">
          <div class="card-head">
            <h2>Top clients</h2>
            <span class="small muted">7 days</span>
          </div>
          {#if stats.topClients.length === 0}
            <p class="empty">No client activity in the last 7 days.</p>
          {:else}
            <ul class="top-list">
              {#each stats.topClients.slice(0, 5) as item, i (item.key + i)}
                <li>
                  <span class="top-key" title={item.label ? item.key : undefined}>
                    {item.label || item.key || '—'}
                    {#if item.label && item.key}
                      <span class="top-ip mono">{item.key}</span>
                    {/if}
                  </span>
                  <span class="top-count">{fmtInt(item.count)}</span>
                  <span class="top-meter" aria-hidden="true">
                    <span style={`width: ${(item.count / maxTop(stats.topClients)) * 100}%`}></span>
                  </span>
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      </div>
    {/if}
  {/if}

  <div class="card">
    <div class="card-head">
      <h2>Recent queries</h2>
      <span class="small muted">last 20</span>
    </div>
    {#if !logLoaded}
      <p class="loading" aria-live="polite">Loading recent queries…</p>
    {:else if recent.entries.length === 0}
      <p class="empty">No queries logged yet.</p>
    {:else}
      <div class="table-wrap">
        <table class="wide">
          <thead>
            <tr>
              <th>Time</th>
              <th>Client</th>
              <th>Name</th>
              <th>Type</th>
              <th>Result</th>
              <th class="num">Latency</th>
            </tr>
          </thead>
          <tbody>
            {#each recent.entries as e, i (i)}
              <tr>
                <td class="nowrap small">{fmtTime(e.ts)}</td>
                <td>
                  {#if e.clientName}
                    <div class="client-label break">{e.clientName}</div>
                    <div class="mono small muted client-ip">{e.client || '—'}</div>
                  {:else}
                    <span class="mono client-ip">{e.client || '—'}</span>
                  {/if}
                </td>
                <td class="break mono">{e.name || '—'}</td>
                <td class="nowrap">{e.qtype || '—'}</td>
                <td class="nowrap">
                  <span class="badge {e.blocked ? 'badge-blocked' : 'badge-allowed'}">
                    {e.blocked ? 'Blocked' : fmtRcode(e.rcode)}
                  </span>
                </td>
                <td class="num">{fmtLatencyMs(e.latencyUs)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>
