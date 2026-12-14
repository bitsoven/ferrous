<script>
  import { fmtDate, fmtInt } from '../lib/format.js';

  // days: [{date, total, blocked}], labelEvery controls which x labels are drawn.
  let { days = [], labelEvery = 1 } = $props();

  let max = $derived(Math.max(1, ...days.map((d) => Math.max(d.total, d.blocked))));
  let pct = (v) => `${Math.min(100, Math.max(0, ((Number(v) || 0) / max) * 100))}%`;
  let blockedPct = (d) => {
    const total = Number(d.total) || 0;
    if (total <= 0) return '0%';
    return `${Math.min(100, Math.max(0, ((Number(d.blocked) || 0) / total) * 100))}%`;
  };
  let showLabel = (i) =>
    labelEvery <= 1 || i === 0 || i === days.length - 1 || i % labelEvery === 0;
</script>

<div class="chart">
  <div
    class="bars"
    class:bars-dense={days.length > 14}
    role="img"
    aria-label="Daily queries, total versus blocked"
  >
    {#each days as d, i (d.date + i)}
      <div
        class="bar-col"
        title={`${d.date}: ${fmtInt(d.total)} queries, ${fmtInt(d.blocked)} blocked`}
      >
        <span class="bar-tip" aria-hidden="true">
          <strong>{fmtInt(d.total)}</strong> queries · <strong>{fmtInt(d.blocked)}</strong> blocked<br />
          {fmtDate(d.date)}
        </span>
        <div class="bar-track">
          <div class="bar-stack" style={`height: ${pct(d.total)}`}>
            {#if d.blocked > 0}
              <div class="bar-blocked" style={`height: ${blockedPct(d)}`}></div>
            {/if}
          </div>
        </div>
        <div class="bar-label">{showLabel(i) ? fmtDate(d.date) : '\u00a0'}</div>
      </div>
    {/each}
  </div>
  <div class="legend" aria-hidden="true">
    <span><i class="legend-total"></i>Total</span>
    <span><i class="legend-blocked"></i>Blocked</span>
  </div>
</div>
