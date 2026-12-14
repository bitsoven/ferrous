<script>
  import { fmtDate, fmtInt } from '../lib/format.js';

  // days: [{date, total, blocked}], labelEvery controls which x labels are drawn.
  let { days = [], labelEvery = 1 } = $props();

  let max = $derived(Math.max(1, ...days.map((d) => Math.max(d.total, d.blocked))));
  let pct = (v) => `${Math.min(100, Math.max(0, (Number(v) || 0) / max * 100))}%`;
  let showLabel = (i) =>
    labelEvery <= 1 || i === 0 || i === days.length - 1 || i % labelEvery === 0;
</script>

<div class="bars" role="img" aria-label="Daily queries, total versus blocked">
  {#each days as d, i (d.date + i)}
    <div
      class="bar-col"
      title={`${d.date}: ${fmtInt(d.total)} queries, ${fmtInt(d.blocked)} blocked`}
    >
      <div class="bar-track">
        <div class="bar-total" style={`height: ${pct(d.total)}`}></div>
        {#if d.blocked > 0}
          <div class="bar-blocked" style={`height: ${pct(d.blocked)}`}></div>
        {/if}
      </div>
      <div class="bar-label">{showLabel(i) ? fmtDate(d.date) : '\u00a0'}</div>
    </div>
  {/each}
</div>
<div class="legend" aria-hidden="true">
  <span><i style="background: color-mix(in srgb, var(--accent) 45%, transparent)"></i>Total</span>
  <span><i style="background: var(--danger)"></i>Blocked</span>
</div>
