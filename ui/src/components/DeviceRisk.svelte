<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtDate, fmtInt, fmtShortDateTime, fmtTime } from '../lib/format.js';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';

  let { device, displayName, onclose } = $props();

  let days = $state(7);
  let risk = $state(null);
  let loading = $state(true);
  let error = $state('');
  let seq = 0;

  async function load(nextDays = days) {
    const mine = ++seq;
    days = nextDays;
    loading = true;
    error = '';
    try {
      const result = await api.deviceRisk(device.key, nextDays);
      if (mine === seq) risk = result;
    } catch (e) {
      if (mine === seq) error = e.message || 'Could not load device risk.';
    } finally {
      if (mine === seq) loading = false;
    }
  }

  onMount(() => {
    load(7);
  });

  let riskyAllowed = $derived(risk ? Math.max(0, risk.riskyQueries - risk.riskyBlocked) : 0);
  let allowedTotal = $derived(risk ? Math.max(0, risk.totalQueries - risk.blockedQueries) : 0);
  let hasRisk = $derived(Boolean(risk && (risk.riskyQueries > 0 || risk.newDomains.length > 0)));
</script>

<Modal labelledBy="device-risk-title" size="wide" onclose={onclose}>
  <div class="stack risk-report">
    <div class="risk-head">
      <div class="risk-title">
        <h2 id="device-risk-title">Device risk</h2>
        <p class="small muted break">
          {displayName(device)}{#if device.ip} · <span class="mono">{device.ip}</span>{/if}
        </p>
      </div>
      <div class="row risk-actions">
        <div class="seg" role="group" aria-label="Risk report range">
          <button type="button" aria-pressed={days === 7} onclick={() => load(7)} disabled={loading}>
            7 days
          </button>
          <button type="button" aria-pressed={days === 30} onclick={() => load(30)} disabled={loading}>
            30 days
          </button>
        </div>
        <button type="button" class="btn btn-sm" onclick={() => load(days)} disabled={loading}>
          <Icon name="refresh" size={13} class={loading ? 'spin' : ''} />
          {loading ? 'Loading…' : 'Refresh'}
        </button>
        <button type="button" class="btn btn-sm" onclick={onclose}>Close</button>
      </div>
    </div>

    {#if error}
      <div class="alert alert-error" role="alert">{error}</div>
    {/if}

    {#if loading && !risk}
      <p class="loading" aria-live="polite">Loading device risk…</p>
    {:else if risk}
      <p class="small muted risk-scope">
        Domain-level DNS view for the last {days} days. It shows what this device looked up,
        not page content, and categories other than ads, tracking and social count as risk.
      </p>

      {#if risk.spike}
        <div class="risk-spike" role="status">
          <Icon name="activity" size={15} />
          <span>
            Traffic spike on <strong>{fmtDate(risk.spike.date)}</strong>: {fmtInt(risk.spike.total)}
            queries vs {fmtInt(risk.spike.baseline)} daily average.
          </span>
        </div>
      {/if}

      <div class="risk-stats">
        <div class="risk-stat">
          <span class="stat-label">Queries</span>
          <span class="risk-value">{fmtInt(risk.totalQueries)}</span>
          <span class="small muted">{fmtInt(allowedTotal)} allowed · {fmtInt(risk.blockedQueries)} blocked</span>
        </div>
        <div class="risk-stat">
          <span class="stat-label">Risky queries</span>
          <span class="risk-value">{fmtInt(risk.riskyQueries)}</span>
          <span class="small muted">matched risky categories</span>
        </div>
        <div class="risk-stat risk-stat-warn">
          <span class="stat-label">Risky allowed</span>
          <span class="risk-value">{fmtInt(riskyAllowed)}</span>
          <span class="small muted">reached the network</span>
        </div>
        <div class="risk-stat risk-stat-danger">
          <span class="stat-label">Risky blocked</span>
          <span class="risk-value">{fmtInt(risk.riskyBlocked)}</span>
          <span class="small muted">stopped by filtering</span>
        </div>
      </div>

      {#if !hasRisk}
        <p class="empty">No risky categories or new domains in this period.</p>
      {/if}

      <div class="risk-section">
        <div class="card-head">
          <h3>Risk categories</h3>
          <span class="small muted">{days} days</span>
        </div>
        {#if risk.categories.length === 0}
          <p class="empty">No categorized queries in this period.</p>
        {:else}
          <div class="table-wrap">
            <table class="wide table-compact risk-table">
              <thead>
                <tr>
                  <th>Category</th>
                  <th>Signal</th>
                  <th class="num">Queries</th>
                  <th class="num">Allowed</th>
                  <th class="num">Blocked</th>
                  <th class="hide-sm">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {#each risk.categories as category (category.category)}
                  <tr>
                    <td><span class="chip">{category.category}</span></td>
                    <td>
                      <span class="badge {category.risky ? 'badge-warn' : 'badge-muted'}">
                        {category.risky ? 'Risk' : 'Routine'}
                      </span>
                    </td>
                    <td class="num">{fmtInt(category.queries)}</td>
                    <td class="num">{fmtInt(category.allowed)}</td>
                    <td class="num">{fmtInt(category.blocked)}</td>
                    <td class="hide-sm nowrap small">{fmtShortDateTime(category.lastSeenUnix)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>

      <div class="risk-section">
        <div class="card-head">
          <h3>Risky domains</h3>
          <span class="small muted">Top {risk.riskyDomains.length}</span>
        </div>
        {#if risk.riskyDomains.length === 0}
          <p class="empty">No domains matched a risky category in this period.</p>
        {:else}
          <div class="table-wrap">
            <table class="wide table-compact risk-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Category</th>
                  <th class="num">Allowed</th>
                  <th class="num">Blocked</th>
                  <th class="num">Queries</th>
                </tr>
              </thead>
              <tbody>
                {#each risk.riskyDomains as row (row.domain + row.category)}
                  <tr>
                    <td class="break">
                      {row.domain}
                      {#if row.newInPeriod}<span class="badge badge-info">New</span>{/if}
                    </td>
                    <td><span class="chip">{row.category || 'uncategorized'}</span></td>
                    <td class="num">{fmtInt(row.allowed)}</td>
                    <td class="num">{fmtInt(row.blocked)}</td>
                    <td class="num">{fmtInt(row.queries)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>

      <div class="risk-section">
        <div class="card-head">
          <h3>New domains</h3>
          <span class="small muted">First seen in this period</span>
        </div>
        {#if risk.newDomains.length === 0}
          <p class="empty">No newly seen domains in this period.</p>
        {:else}
          <div class="table-wrap">
            <table class="wide table-compact risk-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Category</th>
                  <th class="num">Queries</th>
                  <th class="hide-sm">First seen</th>
                </tr>
              </thead>
              <tbody>
                {#each risk.newDomains as row (row.domain)}
                  <tr>
                    <td class="break">{row.domain}</td>
                    <td>
                      {#if row.category}
                        <span class="chip">{row.category}</span>
                      {:else}
                        <span class="muted">—</span>
                      {/if}
                    </td>
                    <td class="num">{fmtInt(row.queries)}</td>
                    <td class="hide-sm nowrap small">{fmtShortDateTime(row.firstSeenUnix)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>

      <div class="risk-section">
        <div class="card-head">
          <h3>Recent risky queries</h3>
          <span class="small muted">{risk.recentRisky.length} shown</span>
        </div>
        {#if risk.recentRisky.length === 0}
          <p class="empty">No risky queries in this period.</p>
        {:else}
          <div class="table-wrap">
            <table class="wide table-compact risk-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Domain</th>
                  <th>Category</th>
                  <th>Result</th>
                </tr>
              </thead>
              <tbody>
                {#each risk.recentRisky as row (row.tsUnix + row.domain)}
                  <tr>
                    <td class="nowrap small">{fmtTime(row.tsUnix)}</td>
                    <td class="break">{row.domain}</td>
                    <td><span class="chip">{row.category}</span></td>
                    <td>
                      <span class="badge {row.blocked ? 'badge-blocked' : 'badge-allowed'}">
                        {row.blocked ? 'Blocked' : 'Allowed'}
                      </span>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>

    {/if}
  </div>
</Modal>

<style>
  .risk-report {
    gap: 0.9rem;
    min-width: 0;
  }

  .risk-head {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: 0.65rem 0.9rem;
  }

  .risk-title {
    min-width: 0;
  }

  .risk-actions {
    gap: 0.4rem;
  }

  .risk-scope {
    margin-top: -0.35rem;
  }

  .risk-spike {
    display: flex;
    align-items: flex-start;
    gap: 0.5rem;
    padding: 0.65rem 0.75rem;
    border: 1px solid color-mix(in srgb, var(--warn) 42%, var(--border));
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--text);
    font-size: 0.85rem;
  }

  .risk-stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.55rem;
  }

  .risk-stat {
    display: flex;
    flex-direction: column;
    gap: 0.15rem;
    min-width: 0;
    padding: 0.65rem 0.7rem;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
  }

  .risk-stat-warn {
    border-color: color-mix(in srgb, var(--warn) 35%, var(--border));
  }

  .risk-stat-danger {
    border-color: color-mix(in srgb, var(--danger) 35%, var(--border));
  }

  .risk-value {
    font-size: 1.25rem;
    font-weight: 700;
    line-height: 1.15;
    font-variant-numeric: tabular-nums;
  }

  .risk-section {
    min-width: 0;
  }

  .risk-section .card-head {
    margin-bottom: 0.45rem;
  }

  .risk-section h3 {
    font-size: 0.95rem;
    letter-spacing: -0.01em;
  }

  .risk-table {
    font-size: 0.82rem;
  }

  .risk-table th,
  .risk-table td {
    padding: 0.45rem 0.5rem;
    vertical-align: middle;
  }

  .risk-table .badge {
    margin-left: 0.3rem;
  }

  @media (max-width: 620px) {
    .risk-stats {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
</style>
