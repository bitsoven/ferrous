<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt, fmtTime } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('guardian');

  let guardian = $state(null);
  let pending = $state([]);
  let all = $state([]);
  let loading = $state(true);
  let error = $state('');
  let toggleError = $state('');
  let toggleBusy = $state(false);
  let listError = $state('');
  let requestErrors = $state({});
  let requestBusy = $state({});
  let loaded = $state(false);

  async function load() {
    loading = true;
    error = '';
    try {
      const [g, p, a] = await Promise.all([
        api.guardian(),
        api.timeRequests('pending'),
        api.timeRequests('all'),
      ]);
      guardian = g;
      pending = p;
      all = a;
      loaded = true;
    } catch (e) {
      error = e.message;
    } finally {
      loading = false;
    }
  }

  async function reloadRequests() {
    listError = '';
    try {
      const [p, a] = await Promise.all([api.timeRequests('pending'), api.timeRequests('all')]);
      pending = p;
      all = a;
    } catch (e) {
      listError = e.message;
    }
  }

  onMount(() => {
    load();
  });

  let recent = $derived(
    all
      .filter((r) => r.status !== 'pending')
      .slice()
      .sort(
        (a, b) =>
          (Number(b.decidedUnix) || Number(b.createdUnix) || 0) -
          (Number(a.decidedUnix) || Number(a.createdUnix) || 0),
      )
      .slice(0, 10),
  );

  async function toggleHousehold() {
    if (!guardian) return;
    const next = !guardian.householdPaused;
    toggleError = '';
    toggleBusy = true;
    try {
      guardian = await api.updateGuardian({ householdPaused: next });
    } catch (e) {
      toggleError = e.message;
    } finally {
      toggleBusy = false;
    }
  }

  async function decide(req, approve) {
    requestErrors = { ...requestErrors, [req.id]: '' };
    requestBusy = { ...requestBusy, [req.id]: approve ? 'approve' : 'deny' };
    try {
      if (approve) await api.approveTimeRequest(req.id);
      else await api.denyTimeRequest(req.id);
      await reloadRequests();
    } catch (e) {
      requestErrors = { ...requestErrors, [req.id]: e.message };
    } finally {
      requestBusy = { ...requestBusy, [req.id]: '' };
    }
  }

  function statusLabel(status) {
    if (!status) return '—';
    return status.charAt(0).toUpperCase() + status.slice(1);
  }
</script>

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <button class="btn" onclick={load} disabled={loading}>
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Refreshing…' : 'Reload'}
      </button>
    {/snippet}
  </PageHeader>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load Guardian: {error}</div>
  {/if}

  {#if loading && !loaded}
    <p class="loading" aria-live="polite">Loading Guardian settings…</p>
  {:else if loaded}
    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>Household pause</h2>
          {#if guardian}
            <span class="badge {guardian.householdPaused ? 'badge-blocked' : 'badge-allowed'}">
              {guardian.householdPaused ? 'Paused' : 'Active'}
            </span>
          {/if}
        </div>
        {#if guardian}
          <p>
            {#if guardian.householdPaused}
              Household is paused: all DNS filtering is off for every device until you resume.
            {:else}
              Household is active: filtering and quotas apply normally.
            {/if}
          </p>
          <div class="row" style="margin-top: 0.75rem">
            <button
              class="btn {guardian.householdPaused ? 'btn-primary' : 'btn-danger'}"
              aria-pressed={guardian.householdPaused}
              disabled={toggleBusy}
              onclick={toggleHousehold}
            >
              {toggleBusy
                ? 'Updating…'
                : guardian.householdPaused
                  ? 'Resume everything'
                  : 'Pause everything'}
            </button>
          </div>
          {#if toggleError}
            <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">
              {toggleError}
            </div>
          {/if}
        {/if}
      </div>

      <div class="card">
        <div class="card-head">
          <h2>Alerts</h2>
        </div>
        {#if guardian}
          <div class="stack" style="gap: 0.7rem">
            <div>
              <div class="stat-label">Alert categories</div>
              {#if guardian.alertCategories.length === 0}
                <p class="small muted" style="margin-top: 0.25rem">No alert categories configured.</p>
              {:else}
                <div class="chips" style="margin-top: 0.35rem">
                  {#each guardian.alertCategories as c (c)}
                    <span class="chip">{c}</span>
                  {/each}
                </div>
              {/if}
            </div>
            <div>
              <div class="stat-label">Alert webhook</div>
              <p style="margin-top: 0.3rem">
                <span class="badge {guardian.alertWebhookConfigured ? 'badge-allowed' : 'badge-muted'}">
                  {guardian.alertWebhookConfigured ? 'Configured' : 'Not configured'}
                </span>
              </p>
            </div>
          </div>
        {/if}
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2>Pending time requests</h2>
        <button class="btn btn-sm" onclick={reloadRequests} disabled={loading}>
          <Icon name="refresh" size={13} class={loading ? 'spin' : ''} />
          {loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>
      {#if listError}
        <div class="alert alert-error" role="alert" style="margin-bottom: 0.75rem">{listError}</div>
      {/if}
      {#if pending.length === 0}
        <p class="empty">No pending time requests.</p>
      {:else}
        <div class="table-wrap">
          <table class="wide" style="min-width: 640px">
            <thead>
              <tr>
                <th>Requested</th>
                <th>Client</th>
                <th>Category</th>
                <th class="num">Minutes</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each pending as r (r.id)}
                <tr>
                  <td class="nowrap small">
                    {fmtTime(r.createdUnix)}
                    {#if requestErrors[r.id]}
                      <div class="alert alert-error small" role="alert" style="margin-top: 0.4rem">
                        {requestErrors[r.id]}
                      </div>
                    {/if}
                  </td>
                  <td>
                    <div class="break" style="font-weight: 600">{r.clientName || '—'}</div>
                    {#if r.clientIp}
                      <div class="small muted mono">{r.clientIp}</div>
                    {/if}
                  </td>
                  <td><span class="chip">{r.category || '—'}</span></td>
                  <td class="num">{fmtInt(r.minutes)} min</td>
                  <td>
                    <div class="btn-row">
                      <button
                        class="btn btn-sm btn-primary"
                        disabled={Boolean(requestBusy[r.id])}
                        aria-label={`Approve ${r.minutes} minutes of ${r.category} for ${r.clientName || r.clientIp}`}
                        onclick={() => decide(r, true)}
                      >
                        {#if requestBusy[r.id] !== 'approve'}<Icon name="check" size={13} />{/if}
                        {requestBusy[r.id] === 'approve' ? 'Approving…' : 'Approve'}
                      </button>
                      <button
                        class="btn btn-sm btn-danger"
                        disabled={Boolean(requestBusy[r.id])}
                        aria-label={`Deny request from ${r.clientName || r.clientIp}`}
                        onclick={() => decide(r, false)}
                      >
                        {#if requestBusy[r.id] !== 'deny'}<Icon name="x" size={13} />{/if}
                        {requestBusy[r.id] === 'deny' ? 'Denying…' : 'Deny'}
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
        <h2>Recent decisions</h2>
        <span class="small muted">Last 10</span>
      </div>
      {#if recent.length === 0}
        <p class="empty">No decisions yet.</p>
      {:else}
        <div class="table-wrap">
          <table class="wide" style="min-width: 560px">
            <thead>
              <tr>
                <th>Decided</th>
                <th>Client</th>
                <th>Category</th>
                <th class="num">Minutes</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {#each recent as r (r.id)}
                <tr>
                  <td class="nowrap small">{fmtTime(r.decidedUnix ?? r.createdUnix)}</td>
                  <td>
                    <div class="break">{r.clientName || '—'}</div>
                    {#if r.clientIp}
                      <div class="small muted mono">{r.clientIp}</div>
                    {/if}
                  </td>
                  <td><span class="chip">{r.category || '—'}</span></td>
                  <td class="num">{fmtInt(r.minutes)} min</td>
                  <td>
                    <span class="badge {r.status === 'approved' ? 'badge-allowed' : 'badge-blocked'}">
                      {statusLabel(r.status)}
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
