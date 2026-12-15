<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt, fmtClock, fmtSchedule } from '../lib/format.js';
  import { categoryLabel, categoryIcon, categoryTone, monogram } from '../lib/serviceMeta.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('services');
  const DAY_NAMES = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const ALL_DAYS = [true, true, true, true, true, true, true];

  let services = $state([]);
  let loading = $state(true);
  let loaded = $state(false);
  let error = $state('');
  let busyId = $state(null);
  let rowErrors = $state({});
  // Remembers a service's schedule while it is switched off so turning it back on restores it.
  let rememberedSchedules = $state({});

  let query = $state('');
  let activeCategory = $state('all');

  // Schedule modal state.
  let schedService = $state(null);
  let schedMode = $state('always'); // always | custom
  let schedDays = $state([...ALL_DAYS]);
  let schedStart = $state('08:00');
  let schedEnd = $state('20:00');
  let schedError = $state('');
  let schedSaving = $state(false);
  let schedFirstInput = $state(null);

  function maskToDays(mask) {
    const m = Number(mask) || 0;
    return DAY_NAMES.map((_, i) => Boolean(m & (1 << i)));
  }

  // Bit 0 = Mon ... bit 6 = Sun.
  function daysToMask(days) {
    return days.reduce((m, on, i) => (on ? m | (1 << i) : m), 0);
  }

  // "HH:MM" -> minutes since midnight (0..1439), or null when empty/invalid.
  function parseClock(value) {
    const m = /^(\d{1,2}):(\d{2})$/.exec(String(value ?? '').trim());
    if (!m) return null;
    const h = Number(m[1]);
    const min = Number(m[2]);
    if (h > 23 || min > 59) return null;
    return h * 60 + min;
  }

  function enabledPayload(list) {
    return list
      .filter((s) => s.enabled)
      .map((s) => ({
        id: s.id,
        schedule: s.schedule
          ? {
              daysMask: s.schedule.daysMask,
              startMinute: s.schedule.startMinute,
              endMinute: s.schedule.endMinute,
            }
          : null,
      }));
  }

  async function load() {
    loading = true;
    error = '';
    try {
      services = await api.services();
      loaded = true;
      rowErrors = {};
    } catch (e) {
      error = e.message || 'Could not load blocked services.';
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
  });

  let enabledCount = $derived(services.filter((s) => s.enabled).length);

  let categories = $derived.by(() => {
    const counts = new Map();
    for (const s of services) {
      const id = s.category || 'other';
      counts.set(id, (counts.get(id) || 0) + 1);
    }
    return [...counts.entries()]
      .map(([id, count]) => ({ id, label: categoryLabel(id), count }))
      .sort((a, b) => a.label.localeCompare(b.label));
  });

  let currentCategory = $derived(
    activeCategory === 'all' || categories.some((c) => c.id === activeCategory)
      ? activeCategory
      : 'all',
  );

  let filtered = $derived.by(() => {
    const needle = query.trim().toLowerCase();
    return services.filter((s) => {
      if (currentCategory !== 'all' && (s.category || 'other') !== currentCategory) return false;
      if (!needle) return true;
      return [s.name, s.id, s.category, categoryLabel(s.category)].some((v) =>
        String(v ?? '').toLowerCase().includes(needle),
      );
    });
  });

  let groups = $derived.by(() => {
    const byCat = new Map();
    for (const s of filtered) {
      const id = s.category || 'other';
      if (!byCat.has(id)) byCat.set(id, []);
      byCat.get(id).push(s);
    }
    return [...byCat.entries()]
      .map(([id, items]) => ({
        id,
        label: categoryLabel(id),
        items: items
          .slice()
          .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' })),
      }))
      .sort((a, b) => a.label.localeCompare(b.label));
  });

  let hasFilters = $derived(Boolean(query.trim()) || currentCategory !== 'all');

  function clearFilters() {
    query = '';
    activeCategory = 'all';
  }

  // ----- Toggle -----

  async function toggleService(svc) {
    if (busyId !== null) return;
    const nextOn = !svc.enabled;
    const id = svc.id;
    rowErrors = { ...rowErrors, [id]: '' };

    if (!nextOn) {
      rememberedSchedules = { ...rememberedSchedules, [id]: svc.schedule };
    }
    const restored = rememberedSchedules[id] ?? null;
    const next = services.map((s) =>
      s.id === id
        ? { ...s, enabled: nextOn, schedule: nextOn ? restored : null }
        : s,
    );

    busyId = id;
    try {
      const updated = await api.setServices(enabledPayload(next));
      services = updated;
    } catch (e) {
      rowErrors = { ...rowErrors, [id]: e.message || 'Could not update blocked services.' };
    } finally {
      busyId = null;
    }
  }

  // ----- Schedule modal -----

  function openSchedule(svc) {
    if (!svc.enabled || busyId !== null) return;
    schedService = svc;
    schedError = '';
    schedSaving = false;
    if (svc.schedule) {
      schedMode = 'custom';
      schedDays = maskToDays(svc.schedule.daysMask);
      schedStart = fmtClock(svc.schedule.startMinute);
      schedEnd = fmtClock(svc.schedule.endMinute); // 1440 -> "00:00" in the time input
    } else {
      schedMode = 'always';
      schedDays = [...ALL_DAYS];
      schedStart = '08:00';
      schedEnd = '20:00';
    }
  }

  function closeSchedule() {
    if (schedSaving) return;
    schedService = null;
    schedError = '';
  }

  let schedWrap = $derived.by(() => {
    if (!schedService || schedMode !== 'custom') return false;
    const start = parseClock(schedStart);
    const end = parseClock(schedEnd);
    if (start === null || end === null) return false;
    return start > (end === 0 ? 1440 : end);
  });

  function buildSchedule() {
    if (schedMode === 'always') return { schedule: null };
    const daysMask = daysToMask(schedDays);
    if (daysMask === 0) return { error: 'Pick at least one day.' };
    if (!schedStart || !schedEnd) return { error: 'Enter a start time and an end time.' };
    const startMinute = parseClock(schedStart);
    const endRaw = parseClock(schedEnd);
    if (startMinute === null || endRaw === null) {
      return { error: 'Enter valid start and end times.' };
    }
    // The time input cannot express 24:00, so an end of 00:00 means midnight at the end of the day.
    const endMinute = endRaw === 0 ? 1440 : endRaw;
    if (startMinute === endMinute) {
      return { error: 'Start and end time must be different.' };
    }
    return { schedule: { daysMask, startMinute, endMinute } };
  }

  async function applySchedule(event) {
    event.preventDefault();
    if (!schedService || schedSaving) return;
    schedError = '';
    const built = buildSchedule();
    if (built.error) {
      schedError = built.error;
      return;
    }
    const id = schedService.id;
    const next = services.map((s) =>
      s.id === id ? { ...s, enabled: true, schedule: built.schedule } : s,
    );

    schedSaving = true;
    try {
      const updated = await api.setServices(enabledPayload(next));
      services = updated;
      rememberedSchedules = { ...rememberedSchedules, [id]: built.schedule };
      rowErrors = { ...rowErrors, [id]: '' };
      schedService = null;
    } catch (e) {
      schedError = e.message || 'Could not save the schedule.';
    } finally {
      schedSaving = false;
    }
  }

  function onKeydown(event) {
    if (event.key === 'Escape' && schedService) {
      event.preventDefault();
      closeSchedule();
    }
  }

  $effect(() => {
    if (schedService) schedFirstInput?.focus();
  });
</script>

<svelte:window onkeydown={onKeydown} />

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
      Blocking a service blocks all of its domains for every client unless a client has its own
      custom set on the <strong>Clients</strong> page. Changes apply immediately.
    </span>
  </p>

  {#if error}
    <div class="alert alert-error" role="alert">
      <span>Could not load blocked services: {error}</span>
      {#if !loaded}
        <button type="button" class="btn btn-sm" style="margin-left: auto" onclick={load} disabled={loading}>
          Retry
        </button>
      {/if}
    </div>
  {/if}

  {#if loading && !loaded}
    <div class="card">
      <p class="loading" aria-live="polite">Loading blocked services…</p>
    </div>
  {:else if loaded}
    {#if services.length === 0}
      <div class="card">
        <div class="empty">
          <p><strong>No blockable services are available.</strong></p>
          <p>This Ferrous build did not report any services to block.</p>
        </div>
      </div>
    {:else}
      <div class="card">
        <div class="filter-row">
          <span class="search-field">
            <Icon name="search" size={16} />
            <input
              type="search"
              placeholder="Search services…"
              aria-label="Search services"
              autocomplete="off"
              bind:value={query}
            />
          </span>
          <div class="cat-chips" role="group" aria-label="Filter by category">
            <button
              type="button"
              class="cat-chip"
              aria-pressed={currentCategory === 'all'}
              onclick={() => (activeCategory = 'all')}
            >
              All <span class="cat-count">{services.length}</span>
            </button>
            {#each categories as c (c.id)}
              <button
                type="button"
                class="cat-chip"
                aria-pressed={currentCategory === c.id}
                onclick={() => (activeCategory = c.id)}
              >
                {c.label} <span class="cat-count">{c.count}</span>
              </button>
            {/each}
          </div>
          <span class="small muted nowrap" aria-live="polite">
            {fmtInt(enabledCount)} of {fmtInt(services.length)} enabled
          </span>
        </div>
      </div>

      {#if filtered.length === 0}
        <div class="card">
          <div class="empty">
            <p>No services match your filters.</p>
            {#if hasFilters}
              <button type="button" class="btn btn-sm" onclick={clearFilters}>Clear filters</button>
            {/if}
          </div>
        </div>
      {:else}
        {#each groups as group (group.id)}
          <section class="svc-group" aria-labelledby={`svc-group-${group.id}`}>
            <div class="svc-group-head">
              <h2 id={`svc-group-${group.id}`}>{group.label}</h2>
              <span class="small muted">
                {group.items.filter((s) => s.enabled).length} of {group.items.length} enabled
              </span>
            </div>
            <div class="svc-grid">
              {#each group.items as s (s.id)}
                {@const on = s.enabled}
                <article class="card svc-card" class:is-on={on} class:is-off={!on}>
                  <div class="svc-top">
                    <span class="svc-tile {categoryTone(s.category)}" aria-hidden="true">
                      {monogram(s.name)}
                    </span>
                    <div class="svc-info">
                      <h3 class="svc-name break">{s.name}</h3>
                      <div class="svc-meta">
                        <Icon name={categoryIcon(s.category)} size={13} />
                        <span>{categoryLabel(s.category)}</span>
                        <span aria-hidden="true">·</span>
                        <span>{fmtInt(s.domainCount)} {s.domainCount === 1 ? 'domain' : 'domains'}</span>
                      </div>
                    </div>
                    <button
                      type="button"
                      class="switch"
                      role="switch"
                      aria-checked={on}
                      aria-label={`Block ${s.name}`}
                      aria-busy={busyId === s.id}
                      disabled={busyId !== null}
                      onclick={() => toggleService(s)}
                    ></button>
                  </div>
                  <div class="svc-foot">
                    <span class="svc-sched" class:muted={!on}>
                      <Icon name={on ? (s.schedule ? 'clock' : 'shield') : 'ban'} size={14} />
                      <span class="break">
                        {#if !on}
                          Not blocked
                        {:else if s.schedule}
                          {fmtSchedule(s.schedule)}
                        {:else}
                          Always on
                        {/if}
                      </span>
                    </span>
                    <button
                      type="button"
                      class="btn btn-sm"
                      disabled={busyId !== null || !on}
                      title={on
                        ? 'Choose when this service is blocked'
                        : 'Turn the service on to set a schedule'}
                      aria-label={`Schedule for ${s.name}`}
                      onclick={() => openSchedule(s)}
                    >
                      <Icon name="clock" size={13} />Schedule
                    </button>
                  </div>
                  {#if rowErrors[s.id]}
                    <div class="alert alert-error small" role="alert">{rowErrors[s.id]}</div>
                  {/if}
                </article>
              {/each}
            </div>
          </section>
        {/each}
      {/if}
    {/if}
  {/if}
</div>

{#if schedService}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) closeSchedule();
    }}
  >
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="svc-sched-title">
      <form onsubmit={applySchedule} class="stack" style="gap: 0.9rem" novalidate>
        <div>
          <h2 id="svc-sched-title">Schedule: {schedService.name}</h2>
          <p class="small muted" style="margin-top: 0.25rem">
            Choose when {schedService.name} is blocked. Times use local time.
          </p>
        </div>

        {#if schedError}
          <div class="alert alert-error" role="alert">{schedError}</div>
        {/if}

        <div class="field">
          <span id="sched-mode-label">Blocking window</span>
          <div class="radio-seg" role="radiogroup" aria-labelledby="sched-mode-label">
            <label class="radio-seg-opt">
              <input
                bind:this={schedFirstInput}
                type="radio"
                name="sched-mode"
                value="always"
                bind:group={schedMode}
                disabled={schedSaving}
              />
              <span>Always on</span>
            </label>
            <label class="radio-seg-opt">
              <input
                type="radio"
                name="sched-mode"
                value="custom"
                bind:group={schedMode}
                disabled={schedSaving}
              />
              <span>Custom schedule</span>
            </label>
          </div>
        </div>

        {#if schedMode === 'custom'}
          <div class="field">
            <span id="sched-days-label">Days</span>
            <div class="weekdays" role="group" aria-labelledby="sched-days-label">
              {#each DAY_NAMES as day, i (day)}
                <label class="check small">
                  <input type="checkbox" bind:checked={schedDays[i]} disabled={schedSaving} />
                  <span>{day}</span>
                </label>
              {/each}
            </div>
          </div>
          <div class="time-grid">
            <label class="field">
              <span>Start</span>
              <input
                type="time"
                name="sched-start"
                bind:value={schedStart}
                disabled={schedSaving}
                required
              />
            </label>
            <label class="field">
              <span>End</span>
              <input
                type="time"
                name="sched-end"
                bind:value={schedEnd}
                disabled={schedSaving}
                required
              />
            </label>
          </div>
          {#if schedWrap}
            <p class="small muted" style="margin: 0">This window wraps past midnight and ends the next day.</p>
          {/if}
          <p class="small muted" style="margin: 0">
            An end earlier than the start wraps to the next day; 00:00 as the end means midnight at
            the end of the day.
          </p>
        {:else}
          <p class="small muted" style="margin: 0">The service stays blocked all day, every day.</p>
        {/if}

        <div class="dialog-foot">
          <button type="button" class="btn" onclick={closeSchedule} disabled={schedSaving}>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled={schedSaving}>
            {schedSaving ? 'Saving…' : 'Apply'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
