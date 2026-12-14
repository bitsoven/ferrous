<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import {
    fmtInt,
    fmtLatencyMs,
    fmtPercent,
    fmtRcode,
    fmtTime,
    fmtUptime,
  } from '../lib/format.js';
  import BarChart from './BarChart.svelte';

  let status = $state(null);
  let recent = $state({ total: 0, entries: [] });
  let stats = $state({ days: [], topBlocked: [], topClients: [] });
  let loading = $state(true);
  let error = $state('');

  async function load() {
    loading = true;
    error = '';
    try {
      const [s, log, st] = await Promise.all([
        api.status(),
        api.queryLog({ limit: 20, offset: 0 }),
        api.stats(7),
      ]);
      status = s;
      recent = log;
      stats = st;
    } catch (e) {
      error = e.message;
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
  });

  let lookups = $derived((status?.cacheHits ?? 0) + (status?.cacheMisses ?? 0));
</script>

<div class="stack">
  <div class="row spread">
    <h2>Dashboard</h2>
    <button class="btn" onclick={load} disabled={loading}>
      {loading ? 'Refreshing…' : 'Refresh'}
    </button>
  </div>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load the dashboard: {error}</div>
  {/if}

  {#if loading && !status}
    <p class="loading" aria-live="polite">Loading status…</p>
  {:else if status}
    <div class="cards">
      <div class="card">
        <div class="stat-label">Queries</div>
        <div class="stat-value">{fmtInt(status.queriesTotal)}</div>
        <div class="stat-sub">all time</div>
      </div>
      <div class="card">
        <div class="stat-label">Blocked</div>
        <div class="stat-value">{fmtInt(status.queriesBlocked)}</div>
        <div class="stat-sub">
          {fmtPercent(status.queriesBlocked, status.queriesTotal)} of queries
        </div>
      </div>
      <div class="card">
        <div class="stat-label">Cache hit ratio</div>
        <div class="stat-value">{fmtPercent(status.cacheHits, lookups)}</div>
        <div class="stat-sub">
          {fmtInt(status.cacheHits)} hits / {fmtInt(status.cacheMisses)} misses
        </div>
      </div>
      <div class="card">
        <div class="stat-label">Cache entries</div>
        <div class="stat-value">{fmtInt(status.cacheEntries)}</div>
        <div class="stat-sub">of {fmtInt(status.cacheCapacity)} capacity</div>
      </div>
      <div class="card">
        <div class="stat-label">Lists</div>
        <div class="stat-value">{fmtInt(status.listCount)}</div>
        <div class="stat-sub">subscriptions</div>
      </div>
      <div class="card">
        <div class="stat-label">Clients</div>
        <div class="stat-value">{fmtInt(status.clientCount)}</div>
        <div class="stat-sub">configured</div>
      </div>
      <div class="card">
        <div class="stat-label">Uptime</div>
        <div class="stat-value">{fmtUptime(status.uptimeSecs)}</div>
        <div class="stat-sub">{status.version ? `Ferrous ${status.version}` : 'version unknown'}</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h3>Last 7 days</h3>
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
          <h3>Top blocked</h3>
          <span class="small muted">7 days</span>
        </div>
        {#if stats.topBlocked.length === 0}
          <p class="empty">Nothing blocked in the last 7 days.</p>
        {:else}
          <ul class="top-list">
            {#each stats.topBlocked.slice(0, 5) as item (item.key)}
              <li>
                <span class="top-key">{item.key || '—'}</span>
                <span class="top-count">{fmtInt(item.count)}</span>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
    </div>
  {/if}

  <div class="card">
    <div class="card-head">
      <h3>Recent queries</h3>
      <span class="small muted">last 20</span>
    </div>
    {#if loading && !status}
      <p class="loading">Loading…</p>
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
                <td class="nowrap mono">{e.client || '—'}</td>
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
