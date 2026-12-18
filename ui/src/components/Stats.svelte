<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtDate, fmtInt, fmtPercent } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';
  import BarChart from './BarChart.svelte';

  const meta = sectionById('stats');

  let range = $state(7);
  let stats = $state({ days: [], topBlocked: [], topClients: [] });
  let loading = $state(true);
  let error = $state('');
  let seq = 0;

  async function load(days = range) {
    const mine = ++seq;
    loading = true;
    error = '';
    try {
      const res = await api.stats(days);
      if (mine !== seq) return;
      stats = res;
    } catch (e) {
      if (mine !== seq) return;
      error = e.message;
    } finally {
      if (mine === seq) loading = false;
    }
  }

  onMount(() => {
    load(range);
  });

  function pick(days) {
    if (range === days) return;
    range = days;
    load(days);
  }

  let totals = $derived(
    stats.days.reduce(
      (acc, d) => ({ total: acc.total + d.total, blocked: acc.blocked + d.blocked }),
      { total: 0, blocked: 0 },
    ),
  );
  let maxTop = (items) => Math.max(1, ...items.map((i) => i.count));
</script>

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <div class="seg" role="group" aria-label="Time range">
        <button type="button" aria-pressed={range === 7} onclick={() => pick(7)}>7 days</button>
        <button type="button" aria-pressed={range === 30} onclick={() => pick(30)}>30 days</button>
      </div>
      <button class="btn" onclick={() => load(range)} disabled={loading}>
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Loading…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load statistics: {error}</div>
  {/if}

  {#if loading && stats.days.length === 0}
    <p class="loading" aria-live="polite">Loading statistics…</p>
  {:else}
    <div class="cards cards-3">
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon"><Icon name="activity" size={15} /></span>
          <span class="stat-label">Total queries</span>
        </div>
        <div class="stat-value">{fmtInt(totals.total)}</div>
        <div class="stat-sub">last {range} days</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon danger"><Icon name="ban" size={15} /></span>
          <span class="stat-label">Blocked</span>
        </div>
        <div class="stat-value">{fmtInt(totals.blocked)}</div>
        <div class="stat-sub">last {range} days</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon ok"><Icon name="gauge" size={15} /></span>
          <span class="stat-label">Block rate</span>
        </div>
        <div class="stat-value">{fmtPercent(totals.blocked, totals.total)}</div>
        <div class="stat-sub">of all queries in range</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2>Daily queries: total vs blocked</h2>
        <span class="small muted">
          {fmtInt(totals.total)} queries, {fmtInt(totals.blocked)} blocked
          ({fmtPercent(totals.blocked, totals.total)})
        </span>
      </div>
      {#if stats.days.length === 0}
        <p class="empty">No daily statistics for this period yet.</p>
      {:else}
        <BarChart days={stats.days} labelEvery={range === 30 ? 5 : 1} />
        <div class="table-wrap" style="margin-top: 0.85rem">
          <table>
            <thead>
              <tr>
                <th>Date</th>
                <th class="num">Total</th>
                <th class="num">Blocked</th>
                <th class="num">Blocked %</th>
              </tr>
            </thead>
            <tbody>
              {#each stats.days as d (d.date)}
                <tr>
                  <td class="nowrap">{fmtDate(d.date)}</td>
                  <td class="num">{fmtInt(d.total)}</td>
                  <td class="num">{fmtInt(d.blocked)}</td>
                  <td class="num">{fmtPercent(d.blocked, d.total)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>Top blocked domains</h2>
          <span class="small muted">last {range} days</span>
        </div>
        {#if stats.topBlocked.length === 0}
          <p class="empty">No blocked queries in this period.</p>
        {:else}
          <ul class="top-list">
            {#each stats.topBlocked as item, i (item.key + i)}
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

      <div class="card">
        <div class="card-head">
          <h2>Top clients</h2>
          <span class="small muted">last {range} days</span>
        </div>
        {#if stats.topClients.length === 0}
          <p class="empty">No client activity in this period.</p>
        {:else}
          <ul class="top-list">
            {#each stats.topClients as item, i (item.key + i)}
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
</div>
