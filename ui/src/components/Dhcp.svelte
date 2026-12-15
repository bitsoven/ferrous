<script>
  import { onMount } from 'svelte';
  import { dhcpApi } from '../lib/apiDhcp.js';
  import { fmtTime, fmtUptime } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';
  import Switch from '../lib/Switch.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('dhcp');
  const DEFAULT_LEASE = 86400;
  const MAX_DNS = 8;

  let view = $state(null);
  let leases = $state([]);
  let statics = $state([]);
  let loaded = $state(false);
  let loading = $state(true);
  let refreshing = $state(false);
  let loadError = $state('');
  let auxError = $state('');

  let form = $state(emptyForm());
  let saving = $state(false);
  let saveError = $state('');
  let saveOk = $state('');

  let modalOpen = $state(false);
  let modalId = $state(null);
  let modal = $state({ mac: '', ip: '', hostname: '' });
  let modalError = $state('');
  let modalSaving = $state(false);
  let macInput = $state(null);

  let deleteBusy = $state(null);
  let rowErrors = $state({});

  function emptyForm() {
    return {
      enabled: false,
      listen: '0.0.0.0:67',
      rangeStart: '',
      rangeEnd: '',
      subnetMask: '255.255.255.0',
      gateway: '',
      leaseTimeSecs: DEFAULT_LEASE,
      dnsServers: [],
    };
  }

  function applyForm(v) {
    form = {
      enabled: Boolean(v.enabled),
      listen: v.listen ?? '',
      rangeStart: v.rangeStart ?? '',
      rangeEnd: v.rangeEnd ?? '',
      subnetMask: v.subnetMask ?? '',
      gateway: v.gateway ?? '',
      leaseTimeSecs: v.leaseTimeSecs ?? DEFAULT_LEASE,
      dnsServers: Array.isArray(v.dnsServers) ? [...v.dnsServers] : [],
    };
  }

  function applySnapshot([v, l, s], syncForm) {
    view = v;
    leases = l;
    statics = s;
    if (syncForm) applyForm(v);
  }

  const fetchAll = () => Promise.all([dhcpApi.settings(), dhcpApi.leases(), dhcpApi.staticLeases()]);

  async function loadInitial() {
    loading = true;
    loadError = '';
    auxError = '';
    try {
      applySnapshot(await fetchAll(), true);
      loaded = true;
    } catch (e) {
      loadError = e.message || 'Could not load DHCP state.';
    } finally {
      loading = false;
    }
  }

  // Refresh reloads settings, active leases and static reservations together.
  async function reloadAll() {
    if (loading || refreshing) return;
    refreshing = true;
    loadError = '';
    auxError = '';
    try {
      applySnapshot(await fetchAll(), true);
      loaded = true;
    } catch (e) {
      loadError = e.message || 'Could not load DHCP state.';
    } finally {
      refreshing = false;
    }
  }

  // Pull live state after a mutation; keep the editor untouched and tolerate partial failures.
  async function refreshDynamic() {
    auxError = '';
    const [v, l, s] = await Promise.allSettled([
      dhcpApi.settings(),
      dhcpApi.leases(),
      dhcpApi.staticLeases(),
    ]);
    if (v.status === 'fulfilled') view = v.value;
    if (l.status === 'fulfilled') leases = l.value;
    if (s.status === 'fulfilled') statics = s.value;
    const failed = [v, l, s].find((r) => r.status === 'rejected');
    if (failed) auxError = failed.reason?.message || 'Could not refresh DHCP state.';
  }

  onMount(() => {
    loadInitial();
  });

  const status = $derived.by(() => {
    if (!view) return { label: 'Unknown', kind: 'neutral', sub: '' };
    if (view.enabled && view.running) {
      return { label: 'Running', kind: 'ok', sub: `Listening on ${view.listen}` };
    }
    if (view.enabled) {
      return {
        label: 'Enabled but not running',
        kind: 'warn',
        sub: 'The UDP socket is not bound.',
      };
    }
    return { label: 'Disabled', kind: 'neutral', sub: 'Saved settings are turned off.' };
  });

  const poolSummary = $derived.by(() => {
    if (!view) return '';
    const start = view.rangeStart;
    const end = view.rangeEnd;
    const parts = [`Mask ${view.subnetMask || '—'}`];
    if (view.gateway) parts.push(`Gateway ${view.gateway}`);
    return { range: start && end ? `${start} – ${end}` : 'Not configured', sub: parts.join(' · ') };
  });

  const leaseHint = $derived.by(() => {
    const base = 'Lease duration in seconds (60–604800).';
    const raw = form.leaseTimeSecs;
    if (String(raw ?? '').trim() === '') return base;
    const n = Number(raw);
    if (!Number.isFinite(n) || n <= 0) return base;
    const whole = Math.floor(n);
    return `${base} ${whole}s = ${fmtUptime(whole)}`;
  });

  const enabledMissing = $derived.by(() => {
    if (!form.enabled) return [];
    const missing = [];
    if (!String(form.rangeStart ?? '').trim()) missing.push('range start');
    if (!String(form.rangeEnd ?? '').trim()) missing.push('range end');
    if (!String(form.gateway ?? '').trim()) missing.push('gateway');
    return missing;
  });

  function toLeaseSecs(raw) {
    const s = String(raw ?? '').trim();
    if (s === '') return 0;
    const n = Number(s);
    return Number.isFinite(n) ? Math.trunc(n) : 0;
  }

  async function saveSettings(event) {
    event?.preventDefault();
    if (saving) return;
    saveError = '';
    saveOk = '';
    saving = true;
    try {
      const updated = await dhcpApi.updateSettings({
        enabled: Boolean(form.enabled),
        listen: String(form.listen ?? '').trim(),
        rangeStart: String(form.rangeStart ?? '').trim(),
        rangeEnd: String(form.rangeEnd ?? '').trim(),
        subnetMask: String(form.subnetMask ?? '').trim(),
        gateway: String(form.gateway ?? '').trim(),
        leaseTimeSecs: toLeaseSecs(form.leaseTimeSecs),
        dnsServers: (form.dnsServers ?? []).map((s) => String(s ?? '').trim()).filter(Boolean),
      });
      view = updated;
      applyForm(updated);
      saveOk = updated.enabled
        ? 'Settings saved.'
        : 'Settings saved. The DHCP server is disabled.';
      await refreshDynamic();
    } catch (e) {
      // Keep the user's edits so they can fix the highlighted problem and retry.
      saveError = e.message || 'Could not save DHCP settings.';
    } finally {
      saving = false;
    }
  }

  function resetForm() {
    if (!view) return;
    applyForm(view);
    saveError = '';
    saveOk = '';
  }

  function addDns() {
    if (form.dnsServers.length >= MAX_DNS) return;
    form.dnsServers = [...form.dnsServers, ''];
  }

  function removeDns(index) {
    form.dnsServers = form.dnsServers.filter((_, i) => i !== index);
  }

  function openAdd() {
    modalId = null;
    modal = { mac: '', ip: '', hostname: '' };
    modalError = '';
    modalOpen = true;
  }

  function openEdit(s) {
    modalId = s.id;
    modal = { mac: s.mac ?? '', ip: s.ip ?? '', hostname: s.hostname ?? '' };
    modalError = '';
    modalOpen = true;
  }

  function closeModal() {
    if (modalSaving) return;
    modalOpen = false;
    modalError = '';
  }

  async function submitModal(event) {
    event.preventDefault();
    if (modalSaving) return;
    modalError = '';
    const body = {
      mac: String(modal.mac ?? '').trim(),
      ip: String(modal.ip ?? '').trim(),
      hostname: String(modal.hostname ?? '').trim() || null,
    };
    if (!body.mac) {
      modalError = 'MAC address is required.';
      return;
    }
    if (!body.ip) {
      modalError = 'IP address is required.';
      return;
    }
    modalSaving = true;
    try {
      if (modalId === null) await dhcpApi.addStaticLease(body);
      else await dhcpApi.updateStaticLease(modalId, body);
      modalOpen = false;
      modalError = '';
      await refreshDynamic();
    } catch (e) {
      modalError = e.message || 'Could not save static lease.';
    } finally {
      modalSaving = false;
    }
  }

  async function removeStatic(s) {
    if (deleteBusy !== null) return;
    const label = s.hostname ? `${s.hostname} (${s.ip})` : s.ip;
    if (!confirm(`Delete the static lease for ${label}? The device will fall back to a dynamic address on its next request.`)) {
      return;
    }
    rowErrors = { ...rowErrors, [s.id]: '' };
    deleteBusy = s.id;
    try {
      await dhcpApi.deleteStaticLease(s.id);
      statics = statics.filter((x) => x.id !== s.id);
      await refreshDynamic();
    } catch (e) {
      rowErrors = { ...rowErrors, [s.id]: e.message || 'Could not delete static lease.' };
    } finally {
      deleteBusy = null;
    }
  }
</script>

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <button class="btn" onclick={reloadAll} disabled={loading || refreshing}>
        <Icon name="refresh" size={15} class={loading || refreshing ? 'spin' : ''} />
        {loading || refreshing ? 'Refreshing…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  {#if loadError}
    <div class="alert alert-error" role="alert">
      <Icon name="alert" size={16} />
      <span>Could not load DHCP state: {loadError}</span>
    </div>
  {/if}

  {#if loading && !loaded}
    <p class="loading" aria-live="polite">Loading DHCP settings…</p>
  {:else if loaded && view}
    {#if auxError}
      <div class="alert alert-error" role="alert">
        <Icon name="alert" size={16} />
        <span>Could not refresh DHCP state: {auxError}</span>
      </div>
    {/if}

    <div class="card dhcp-summary">
      <div class="summary-tile">
        <span class="stat-icon {status.kind}"><Icon name="server" size={15} /></span>
        <div class="summary-body">
          <div class="stat-label">Server status</div>
          <div class="summary-value status-{status.kind}">
            {#if status.kind === 'ok'}<Icon name="check" size={16} />{/if}
            {#if status.kind === 'warn'}<Icon name="alert" size={16} />{/if}
            {#if status.kind === 'neutral'}<Icon name="ban" size={15} />{/if}
            <span>{status.label}</span>
          </div>
          <div class="stat-sub">{status.sub}</div>
        </div>
      </div>

      <div class="summary-tile">
        <span class="stat-icon"><Icon name="clock" size={15} /></span>
        <div class="summary-body">
          <div class="stat-label">Active leases</div>
          <div class="summary-value count-value">{view.activeLeases}</div>
          <div class="stat-sub">Unexpired dynamic and assigned static leases</div>
        </div>
      </div>

      <div class="summary-tile">
        <span class="stat-icon neutral"><Icon name="globe" size={15} /></span>
        <div class="summary-body">
          <div class="stat-label">Address pool</div>
          <div class="summary-value pool-value mono">{poolSummary.range}</div>
          <div class="stat-sub">{poolSummary.sub}</div>
        </div>
      </div>
    </div>

    {#if view.enabled && !view.running}
      <div class="alert alert-warn" role="alert">
        <Icon name="alert" size={16} />
        <span>
          The DHCP server is enabled but not listening. Check the listen address, port 67
          permissions/CAP_NET_BIND_SERVICE and that nothing else uses port 67.
        </span>
      </div>
    {/if}

    <div class="card">
      <div class="card-head">
        <h2>Settings</h2>
        <span class="badge {view.enabled ? 'badge-allowed' : 'badge-muted'}">
          {view.enabled ? 'Enabled' : 'Disabled'}
        </span>
      </div>

      {#if saveError}
        <div class="alert alert-error notice" role="alert">
          <Icon name="alert" size={16} />
          <span>{saveError}</span>
        </div>
      {/if}
      {#if saveOk}
        <div class="alert alert-ok notice" role="status">
          <Icon name="check" size={16} />
          <span>{saveOk}</span>
        </div>
      {/if}

      <form class="dhcp-form" onsubmit={saveSettings} novalidate>
        <div class="toggle-row">
          <Switch
            checked={form.enabled}
            labelledby="dhcp-enabled-label"
            describedby="dhcp-enabled-hint"
            disabled={saving}
            onchange={(next) => (form.enabled = next)}
          />
          <div class="toggle-copy">
            <strong id="dhcp-enabled-label">Enable DHCP server</strong>
            <p id="dhcp-enabled-hint" class="small muted">
              Only enable if this device should be your network's DHCP server. Disable any other
              DHCP server on the LAN first.
            </p>
          </div>
        </div>

        <div class="fields-grid">
          <label class="field">
            <span>Listen address <span class="req" aria-hidden="true">*</span></span>
            <input
              type="text"
              name="listen"
              placeholder="0.0.0.0:67"
              autocomplete="off"
              spellcheck="false"
              required
              disabled={saving}
              bind:value={form.listen}
            />
            <p class="small muted hint">IPv4 ADDR:PORT to bind. Port 67 is the standard DHCP port.</p>
          </label>

          <label class="field">
            <span>Subnet mask <span class="req" aria-hidden="true">*</span></span>
            <input
              type="text"
              name="subnetMask"
              placeholder="255.255.255.0"
              autocomplete="off"
              spellcheck="false"
              inputmode="decimal"
              required
              disabled={saving}
              bind:value={form.subnetMask}
            />
            <p class="small muted hint">Contiguous IPv4 mask between /1 and /30.</p>
          </label>

          <label class="field">
            <span>
              Range start {#if form.enabled}<span class="req" aria-hidden="true">*</span>{/if}
            </span>
            <input
              type="text"
              name="rangeStart"
              placeholder="192.168.1.100"
              autocomplete="off"
              spellcheck="false"
              inputmode="decimal"
              required={form.enabled}
              disabled={saving}
              bind:value={form.rangeStart}
            />
            <p class="small muted hint">First address handed out. Leave both range fields empty to skip the pool.</p>
          </label>

          <label class="field">
            <span>
              Range end {#if form.enabled}<span class="req" aria-hidden="true">*</span>{/if}
            </span>
            <input
              type="text"
              name="rangeEnd"
              placeholder="192.168.1.200"
              autocomplete="off"
              spellcheck="false"
              inputmode="decimal"
              required={form.enabled}
              disabled={saving}
              bind:value={form.rangeEnd}
            />
            <p class="small muted hint">Last address in the pool (same subnet, up to 65,536 addresses).</p>
          </label>

          <label class="field">
            <span>
              Gateway {#if form.enabled}<span class="req" aria-hidden="true">*</span>{/if}
            </span>
            <input
              type="text"
              name="gateway"
              placeholder="192.168.1.1"
              autocomplete="off"
              spellcheck="false"
              inputmode="decimal"
              required={form.enabled}
              disabled={saving}
              bind:value={form.gateway}
            />
            <p class="small muted hint">Router address in the same subnet, outside the address pool.</p>
          </label>

          <label class="field">
            <span>Lease time (seconds)</span>
            <input
              type="number"
              name="leaseTimeSecs"
              min="60"
              max="604800"
              step="1"
              inputmode="numeric"
              disabled={saving}
              bind:value={form.leaseTimeSecs}
            />
            <p class="small muted hint">{leaseHint}</p>
          </label>
        </div>

        <div class="field dns-field" role="group" aria-labelledby="dhcp-dns-label">
          <span id="dhcp-dns-label">DNS servers (optional)</span>
          {#if form.dnsServers.length > 0}
            <div class="dns-rows">
              {#each form.dnsServers as _, i}
                <div class="dns-row">
                  <input
                    type="text"
                    placeholder="1.1.1.1"
                    autocomplete="off"
                    spellcheck="false"
                    inputmode="decimal"
                    aria-label={`DNS server ${i + 1}`}
                    disabled={saving}
                    bind:value={form.dnsServers[i]}
                  />
                  <button
                    type="button"
                    class="btn btn-sm btn-icon"
                    aria-label={`Remove DNS server ${i + 1}`}
                    disabled={saving}
                    onclick={() => removeDns(i)}
                  >
                    <Icon name="trash" size={14} />
                  </button>
                </div>
              {/each}
            </div>
          {/if}
          <div class="row dns-actions">
            <button
              type="button"
              class="btn btn-sm"
              disabled={saving || form.dnsServers.length >= MAX_DNS}
              onclick={addDns}
            >
              <Icon name="plus" size={13} />
              Add DNS server
            </button>
            <span class="small muted">
              Leave empty to advertise this Ferrous server's IP. Up to {MAX_DNS} unicast IPv4
              addresses.
            </span>
          </div>
        </div>

        {#if enabledMissing.length > 0}
          <div class="alert alert-info">
            <Icon name="info" size={16} />
            <span>
              To enable DHCP, also fill in {enabledMissing.join(', ')} before saving.
            </span>
          </div>
        {/if}

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" disabled={saving}>
            {#if saving}
              <Icon name="refresh" size={14} class="spin" />
              Saving…
            {:else}
              <Icon name="check" size={14} />
              Save changes
            {/if}
          </button>
          <button type="button" class="btn" disabled={saving} onclick={resetForm}>
            Reset
          </button>
        </div>
      </form>
    </div>

    <div class="card">
      <div class="card-head">
        <h2>Active leases</h2>
        <span class="small muted">
          {leases.length} {leases.length === 1 ? 'lease' : 'leases'}
        </span>
      </div>
      {#if leases.length === 0}
        <p class="empty">
          No active leases yet. Devices will appear here after they receive an address from this
          server.
        </p>
      {:else}
        <div class="table-wrap">
          <table class="wide leases-table">
            <thead>
              <tr>
                <th>MAC</th>
                <th>IP</th>
                <th class="hide-sm">Hostname</th>
                <th>Expires</th>
              </tr>
            </thead>
            <tbody>
              {#each leases as l (l.mac)}
                <tr>
                  <td class="cell-mono nowrap">{l.mac}</td>
                  <td class="cell-mono nowrap">{l.ip}</td>
                  <td class="break hide-sm">{l.hostname || '—'}</td>
                  <td>
                    {#if l.static}
                      <div class="expires-cell">
                        <span class="badge badge-allowed">Static</span>
                        <span class="small muted">Never</span>
                      </div>
                    {:else if l.expiresUnix !== null}
                      <span class="nowrap">{fmtTime(l.expiresUnix)}</span>
                    {:else}
                      <span class="small muted">Never</span>
                    {/if}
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
        <h2>Static reservations</h2>
        <div class="row head-actions">
          <span class="small muted">
            {statics.length} {statics.length === 1 ? 'reservation' : 'reservations'}
          </span>
          <button type="button" class="btn btn-sm btn-primary" onclick={openAdd}>
            <Icon name="plus" size={13} />
            Add static lease
          </button>
        </div>
      </div>
      {#if statics.length === 0}
        <p class="empty">
          No static reservations yet. Reserve a fixed address for printers, servers or other
          devices that need one.
        </p>
      {:else}
        <div class="table-wrap">
          <table class="wide statics-table">
            <thead>
              <tr>
                <th>MAC</th>
                <th>IP</th>
                <th class="hide-sm">Hostname</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each statics as s (s.id)}
                <tr>
                  <td class="mac-cell">
                    <span class="cell-mono nowrap">{s.mac}</span>
                    {#if rowErrors[s.id]}
                      <div class="alert alert-error small row-error" role="alert">
                        <span>{rowErrors[s.id]}</span>
                      </div>
                    {/if}
                  </td>
                  <td class="cell-mono nowrap">{s.ip}</td>
                  <td class="break hide-sm">{s.hostname || '—'}</td>
                  <td>
                    <div class="row action-row">
                      <button
                        type="button"
                        class="btn btn-sm"
                        aria-label={`Edit static lease ${s.ip}`}
                        disabled={deleteBusy !== null}
                        onclick={() => openEdit(s)}
                      >
                        <Icon name="edit" size={13} />
                        Edit
                      </button>
                      <button
                        type="button"
                        class="btn btn-sm btn-danger"
                        aria-label={`Delete static lease ${s.ip}`}
                        disabled={deleteBusy !== null}
                        onclick={() => removeStatic(s)}
                      >
                        {#if deleteBusy !== s.id}<Icon name="trash" size={13} />{/if}
                        {deleteBusy === s.id ? 'Deleting…' : 'Delete'}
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
  {/if}
</div>

{#if modalOpen}
  <Modal labelledBy="dhcp-static-title" initialFocus={macInput} onclose={closeModal}>
      <h2 id="dhcp-static-title">
        {modalId === null ? 'Add static lease' : 'Edit static lease'}
      </h2>

      <form class="modal-form" onsubmit={submitModal} novalidate>
        <label class="field">
          <span>MAC address <span class="req" aria-hidden="true">*</span></span>
          <input
            bind:this={macInput}
            class="mono-input"
            type="text"
            name="mac"
            placeholder="aa:bb:cc:dd:ee:01"
            autocomplete="off"
            spellcheck="false"
            autocapitalize="none"
            disabled={modalSaving}
            bind:value={modal.mac}
          />
          <p class="small muted hint">
            Lowercase colon-separated MAC; must be a non-zero unicast address.
          </p>
        </label>

        <label class="field">
          <span>IP address <span class="req" aria-hidden="true">*</span></span>
          <input
            class="mono-input"
            type="text"
            name="ip"
            placeholder="192.168.50.20"
            autocomplete="off"
            spellcheck="false"
            inputmode="decimal"
            disabled={modalSaving}
            bind:value={modal.ip}
          />
          <p class="small muted hint">Unicast IPv4 address to reserve for this device.</p>
        </label>

        <label class="field">
          <span>Hostname (optional)</span>
          <input
            type="text"
            name="hostname"
            placeholder="printer"
            autocomplete="off"
            spellcheck="false"
            disabled={modalSaving}
            bind:value={modal.hostname}
          />
          <p class="small muted hint">Up to 63 characters, no spaces. Sent to the client as its name.</p>
        </label>

        {#if modalError}
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>{modalError}</span>
          </div>
        {/if}

        <div class="dialog-foot">
          <button type="button" class="btn" disabled={modalSaving} onclick={closeModal}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={modalSaving}>
            {#if modalSaving}
              <Icon name="refresh" size={14} class="spin" />
              Saving…
            {:else}
              <Icon name="check" size={14} />
              {modalId === null ? 'Add lease' : 'Save changes'}
            {/if}
          </button>
        </div>
      </form>
  </Modal>
{/if}

<style>
  .dhcp-summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 215px), 1fr));
    gap: 0.9rem 1.15rem;
  }

  .summary-tile {
    display: flex;
    align-items: flex-start;
    gap: 0.65rem;
    min-width: 0;
  }

  .summary-body {
    display: flex;
    flex-direction: column;
    gap: 0.12rem;
    min-width: 0;
  }

  .summary-value {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.35rem;
    font-family: var(--font-display);
    font-size: 1.08rem;
    font-weight: 700;
    line-height: 1.25;
    letter-spacing: -0.02em;
    overflow-wrap: anywhere;
  }

  .status-ok {
    color: var(--ok);
  }

  .status-warn {
    color: var(--warn);
  }

  .status-neutral {
    color: var(--text-2);
  }

  .count-value {
    font-size: 1.5rem;
    line-height: 1.12;
    font-variant-numeric: tabular-nums;
  }

  .pool-value {
    font-size: 0.86rem;
    font-weight: 650;
    letter-spacing: -0.01em;
  }

  .stat-icon.warn {
    color: var(--warn);
    background: var(--warn-soft);
    box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--warn) 20%, transparent);
  }

  .alert-warn {
    background: var(--warn-soft);
    border-color: color-mix(in srgb, var(--warn) 28%, transparent);
    color: var(--warn);
  }

  .notice {
    margin-bottom: 0.8rem;
  }

  .dhcp-form {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }

  .toggle-row {
    display: flex;
    align-items: flex-start;
    gap: 0.75rem;
    padding: 0.55rem 0.75rem;
    background: var(--field-bg);
    border: 1px solid var(--border);
    border-radius: 11px;
  }

  .toggle-row :global(.switch) {
    margin-top: 0.1rem;
  }

  .toggle-copy {
    display: flex;
    flex-direction: column;
    gap: 0.12rem;
    min-width: 0;
  }

  .toggle-copy strong {
    font-size: 0.92rem;
    font-weight: 650;
    letter-spacing: -0.01em;
  }

  .fields-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.6rem 0.8rem;
    align-items: start;
  }

  .req {
    color: var(--danger);
    font-weight: 700;
  }

  .hint {
    margin: 0;
    font-weight: 400;
    line-height: 1.4;
    color: var(--muted);
  }

  .field > input {
    width: 100%;
    min-width: 0;
  }

  .dns-field {
    gap: 0.45rem;
  }

  .dns-rows {
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
  }

  .dns-row {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    max-width: 26rem;
  }

  .dns-row input {
    flex: 1 1 auto;
    min-width: 0;
    width: 100%;
  }

  .dns-actions {
    gap: 0.4rem 0.65rem;
    align-items: center;
  }

  .dns-actions .small {
    flex: 1 1 14rem;
    line-height: 1.4;
  }

  .form-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
  }

  .head-actions {
    gap: 0.4rem 0.6rem;
    justify-content: space-between;
  }

  .expires-cell {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.35rem;
  }

  .mac-cell {
    min-width: 10.5rem;
  }

  .row-error {
    margin-top: 0.4rem;
    padding: 0.4rem 0.55rem;
    font-size: 0.8rem;
    min-width: 12rem;
    white-space: normal;
  }

  .action-row {
    flex-wrap: nowrap;
    gap: 0.35rem;
  }

  .leases-table {
    min-width: 540px;
  }

  .statics-table {
    min-width: 560px;
  }

  .modal-form {
    display: flex;
    flex-direction: column;
    gap: 0.8rem;
  }

  .modal-form .field > input {
    width: 100%;
  }

  .mono-input {
    font-family: var(--mono);
    letter-spacing: -0.01em;
  }

  @media (max-width: 640px) {
    .fields-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .table-wrap table.leases-table,
    .table-wrap table.statics-table {
      min-width: 0;
    }

    .table-wrap table.leases-table th,
    .table-wrap table.leases-table td,
    .table-wrap table.statics-table th,
    .table-wrap table.statics-table td {
      padding-left: 0.3rem;
      padding-right: 0.3rem;
    }

    .table-wrap table.statics-table .mac-cell,
    .table-wrap table.statics-table .cell-mono,
    .table-wrap table.leases-table .cell-mono {
      font-size: 0.72rem;
    }

    .table-wrap table.statics-table .action-row {
      flex-direction: column;
      align-items: stretch;
      gap: 0.3rem;
    }

    .table-wrap table.statics-table .action-row .btn {
      padding-left: 0.45rem;
      padding-right: 0.45rem;
      font-size: 0.78rem;
    }

    .mac-cell {
      min-width: 0;
    }

    .dns-row {
      max-width: none;
    }

    .form-actions .btn {
      flex: 1 1 auto;
    }

    .head-actions {
      width: 100%;
    }
  }
</style>
