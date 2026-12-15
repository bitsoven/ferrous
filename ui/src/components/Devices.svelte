<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { DEVICE_TYPES, deviceTypeLabel } from '../lib/deviceTypes.js';
  import { fmtInt, fmtPercent, fmtRelativeTime, fmtShortDateTime, fmtTime } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import DeviceIcon from '../lib/DeviceIcon.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('devices');

  let devices = $state([]);
  let loading = $state(true);
  let loaded = $state(false);
  let error = $state('');
  let notice = $state('');
  let query = $state('');

  // Edit modal state.
  let editDevice = $state(null);
  let editLabel = $state('');
  let editType = $state('');
  let editError = $state('');
  let editSaving = $state(false);
  let editFirstInput = $state(null);

  // Create-client modal state.
  let clientDevice = $state(null);
  let clientName = $state('');
  let clientError = $state('');
  let clientSaving = $state(false);
  let clientFirstInput = $state(null);

  function displayName(d) {
    return (
      d.label ||
      d.clientName ||
      d.wireguardPeerName ||
      d.hostname ||
      d.ip ||
      d.mac ||
      'Unknown device'
    );
  }

  function deviceSubtitle(d) {
    const name = displayName(d).toLowerCase();
    const out = [];
    if (d.hostname && d.hostname.toLowerCase() !== name) out.push({ text: d.hostname, mono: false });
    if (d.ip && d.ip.toLowerCase() !== name) out.push({ text: d.ip, mono: true });
    if (d.wireguardPeerName && d.wireguardPeerName.toLowerCase() !== name) {
      out.push({ text: `WireGuard peer: ${d.wireguardPeerName}`, mono: false });
    }
    return out;
  }

  function editPlaceholder(d) {
    return d.clientName || d.wireguardPeerName || d.hostname || d.ip || d.mac || 'Device label';
  }

  async function load() {
    loading = true;
    error = '';
    try {
      devices = await api.devices();
      loaded = true;
    } catch (e) {
      error = e.message || 'Could not load devices.';
    } finally {
      loading = false;
    }
  }

  function refresh() {
    notice = '';
    load();
  }

  onMount(() => {
    load();
  });

  let total = $derived(devices.length);
  let onlineCount = $derived(devices.filter((d) => d.online).length);
  let wgCount = $derived(devices.filter((d) => d.connection === 'wireguard').length);
  let lanCount = $derived(total - wgCount);

  let filtered = $derived.by(() => {
    const needle = query.trim().toLowerCase();
    const list = needle
      ? devices.filter((d) =>
          [
            d.label,
            d.hostname,
            d.ip,
            d.mac,
            d.vendor,
            d.clientName,
            d.wireguardPeerName,
            d.deviceType,
            deviceTypeLabel(d.deviceType),
          ].some((v) => v && String(v).toLowerCase().includes(needle)),
        )
      : devices;
    return list
      .slice()
      .sort(
        (a, b) =>
          Number(b.online) - Number(a.online) ||
          displayName(a).localeCompare(displayName(b), undefined, { sensitivity: 'base' }),
      );
  });

  // ----- Edit device -----

  function openEdit(d) {
    notice = '';
    editDevice = d;
    editLabel = d.label ?? '';
    editType = d.typeSource === 'user' ? d.deviceType : '';
    editError = '';
    editSaving = false;
  }

  function closeEdit() {
    if (editSaving) return;
    editDevice = null;
    editError = '';
  }

  async function saveEdit(event) {
    event.preventDefault();
    if (!editDevice || editSaving) return;
    editError = '';
    editSaving = true;
    const key = editDevice.key;
    try {
      const updated = await api.patchDevice(key, {
        label: editLabel.trim(),
        deviceType: editType,
      });
      if (updated && updated.key) {
        devices = devices.map((d) => (d.key === key ? updated : d));
      } else {
        await load();
      }
      editDevice = null;
    } catch (e) {
      editError = e.message || 'Could not save device.';
    } finally {
      editSaving = false;
    }
  }

  // ----- Create client from device -----

  function openCreateClient(d) {
    notice = '';
    clientDevice = d;
    clientName = d.label || d.clientName || d.hostname || d.ip || 'Device';
    clientError = '';
    clientSaving = false;
  }

  function closeCreateClient() {
    if (clientSaving) return;
    clientDevice = null;
    clientError = '';
  }

  async function createClient(event) {
    event.preventDefault();
    if (!clientDevice || clientSaving) return;
    clientError = '';
    const name = clientName.trim();
    if (!name) {
      clientError = 'Client name is required.';
      return;
    }
    clientSaving = true;
    try {
      const created = await api.addClient({ name, ip: clientDevice.ip, listIds: [] });
      const label = created?.name || name;
      clientDevice = null;
      await load();
      notice = `Created client “${label}” for this device. You can assign lists, quotas and blocked services on the Clients page.`;
    } catch (e) {
      clientError = e.message || 'Could not create client.';
    } finally {
      clientSaving = false;
    }
  }

  function onKeydown(event) {
    if (event.key !== 'Escape') return;
    if (clientDevice) {
      event.preventDefault();
      closeCreateClient();
    } else if (editDevice) {
      event.preventDefault();
      closeEdit();
    }
  }

  $effect(() => {
    if (editDevice) editFirstInput?.focus();
  });

  $effect(() => {
    if (clientDevice) clientFirstInput?.focus();
  });
</script>

<svelte:window onkeydown={onKeydown} />

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <button class="btn" onclick={refresh} disabled={loading}>
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Refreshing…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  {#if notice}
    <div class="alert alert-ok" role="status">{notice}</div>
  {/if}

  {#if error}
    <div class="alert alert-error" role="alert">
      <span>Could not load devices: {error}</span>
      {#if !loaded}
        <button type="button" class="btn btn-sm" style="margin-left: auto" onclick={load} disabled={loading}>
          Retry
        </button>
      {/if}
    </div>
  {/if}

  {#if loading && !loaded}
    <div class="card">
      <p class="loading" aria-live="polite">Loading devices…</p>
    </div>
  {:else if loaded}
    <div class="cards">
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon"><Icon name="devices" size={15} /></span>
          <span class="stat-label">Devices</span>
        </div>
        <div class="stat-value">{fmtInt(total)}</div>
        <div class="stat-sub">{fmtInt(onlineCount)} online · {fmtInt(total - onlineCount)} offline</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon ok"><Icon name="activity" size={15} /></span>
          <span class="stat-label">Online now</span>
        </div>
        <div class="stat-value">{fmtInt(onlineCount)}</div>
        <div class="stat-sub">{fmtPercent(onlineCount, total)} of devices</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon neutral"><Icon name="server" size={15} /></span>
          <span class="stat-label">LAN</span>
        </div>
        <div class="stat-value">{fmtInt(lanCount)}</div>
        <div class="stat-sub">on the local network</div>
      </div>
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-icon"><Icon name="wireguard" size={15} /></span>
          <span class="stat-label">WireGuard</span>
        </div>
        <div class="stat-value">{fmtInt(wgCount)}</div>
        <div class="stat-sub">over the VPN tunnel</div>
      </div>
    </div>

    <div class="card">
      <div class="filter-row">
        <span class="search-field">
          <Icon name="search" size={16} />
          <input
            type="search"
            placeholder="Search name, hostname, IP, MAC, vendor, client…"
            aria-label="Search devices"
            autocomplete="off"
            bind:value={query}
          />
        </span>
        <span class="small muted" aria-live="polite">
          {#if query.trim()}
            Showing {fmtInt(filtered.length)} of {fmtInt(total)} {total === 1 ? 'device' : 'devices'}
          {:else}
            {fmtInt(total)} {total === 1 ? 'device' : 'devices'}
          {/if}
        </span>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2>Discovered devices</h2>
        <span class="small muted">Online devices first</span>
      </div>

      {#if total === 0}
        <div class="empty">
          <p><strong>No devices discovered yet.</strong></p>
          <p>
            Devices show up here automatically from DHCP leases, DNS queries, LAN neighbour tables
            and WireGuard peers. Once one appears you can name it, set its type or turn it into a
            managed client.
          </p>
        </div>
      {:else if filtered.length === 0}
        <div class="empty">
          <p>No devices match “{query.trim()}”.</p>
          <button type="button" class="btn btn-sm" onclick={() => (query = '')}>Clear search</button>
        </div>
      {:else}
        <div class="table-wrap" aria-busy={loading}>
          <table class="wide table-devices">
            <thead>
              <tr>
                <th>Device</th>
                <th class="hide-sm">Type</th>
                <th class="hide-sm">Network</th>
                <th>Status</th>
                <th class="hide-sm">MAC / Vendor</th>
                <th class="num hide-sm">Queries (24h)</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each filtered as d (d.key)}
                {@const name = displayName(d)}
                {@const sub = deviceSubtitle(d)}
                <tr>
                  <td>
                    <div class="device-cell">
                      <span class="device-tile" class:is-off={!d.online}>
                        <DeviceIcon type={d.deviceType} size={20} />
                      </span>
                      <div class="device-ident">
                        <div class="device-name break">
                          {name}
                          <span class="status-dot {d.online ? 'online' : 'offline'}" aria-hidden="true"></span>
                        </div>
                        {#if sub.length > 0}
                          <div class="cell-sub">
                            {#each sub as part, i (part.text)}{#if i > 0}<span aria-hidden="true"> · </span>{/if}<span class:mono={part.mono}>{part.text}</span>{/each}
                          </div>
                        {/if}
                        {#if d.leaseExpiresUnix}
                          <div class="cell-sub" title={`Lease expires ${fmtTime(d.leaseExpiresUnix)}`}>
                            <Icon name="clock" size={11} /> Lease ends {fmtShortDateTime(d.leaseExpiresUnix)}
                          </div>
                        {/if}
                        {#if d.clientId !== null}
                          <div class="device-tags">
                            <span class="badge badge-info" title="Linked client">
                              <Icon name="user" size={11} />
                              {d.clientName || `Client #${d.clientId}`}
                            </span>
                          </div>
                        {/if}
                      </div>
                    </div>
                  </td>
                  <td class="nowrap hide-sm">
                    <div>{deviceTypeLabel(d.deviceType)}</div>
                    <div class="cell-sub">{d.typeSource === 'user' ? 'Custom' : 'Auto'}</div>
                  </td>
                  <td class="nowrap hide-sm">
                    <span class="badge {d.connection === 'wireguard' ? 'badge-info' : 'badge-muted'}">
                      <Icon name={d.connection === 'wireguard' ? 'wireguard' : 'server'} size={11} />
                      {d.connection === 'wireguard' ? 'WireGuard' : 'LAN'}
                    </span>
                    {#if d.interface}
                      <div class="cell-sub mono">{d.interface}</div>
                    {/if}
                  </td>
                  <td class="nowrap">
                    <span class="badge {d.online ? 'badge-allowed' : 'badge-offline'}">
                      {d.online ? 'Online' : 'Offline'}
                    </span>
                    <div class="cell-sub" title={fmtTime(d.lastSeenUnix)}>
                      {#if d.lastSeenUnix}
                        Last seen {fmtRelativeTime(d.lastSeenUnix)}
                      {:else}
                        Never seen
                      {/if}
                    </div>
                  </td>
                  <td class="hide-sm">
                    {#if d.mac}
                      <div class="mono cell-mono">{d.mac}</div>
                    {:else}
                      <div class="muted">—</div>
                    {/if}
                    {#if d.vendor}
                      <div class="cell-sub">{d.vendor}</div>
                    {/if}
                  </td>
                  <td class="num hide-sm">{fmtInt(d.queries24h)}</td>
                  <td>
                    <div class="cell-actions">
                      <button
                        type="button"
                        class="btn btn-sm"
                        aria-label={`Edit device ${name}`}
                        onclick={() => openEdit(d)}
                      >
                        <Icon name="edit" size={13} />Edit
                      </button>
                      {#if d.clientId === null && d.ip}
                        <button
                          type="button"
                          class="btn btn-sm"
                          aria-label={`Create client for ${name}`}
                          onclick={() => openCreateClient(d)}
                        >
                          <Icon name="user" size={13} />Create client
                        </button>
                      {/if}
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

{#if editDevice}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) closeEdit();
    }}
  >
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="device-edit-title">
      <form onsubmit={saveEdit} class="stack" style="gap: 0.9rem" novalidate>
        <div>
          <h2 id="device-edit-title">Edit device</h2>
          <p class="small muted break" style="margin-top: 0.25rem">{displayName(editDevice)}</p>
        </div>

        {#if editError}
          <div class="alert alert-error" role="alert">{editError}</div>
        {/if}

        <label class="field">
          <span>Label</span>
          <input
            bind:this={editFirstInput}
            type="text"
            name="device-label"
            placeholder={editPlaceholder(editDevice)}
            autocomplete="off"
            maxlength="64"
            bind:value={editLabel}
            disabled={editSaving}
          />
          <p class="small muted">Shown instead of the detected name. Leave empty to clear it.</p>
        </label>

        <label class="field">
          <span>Device type</span>
          <select bind:value={editType} disabled={editSaving}>
            <option value="">
              Auto (detected{editDevice.typeSource === 'auto'
                ? `: ${deviceTypeLabel(editDevice.deviceType)}`
                : ''})
            </option>
            {#each DEVICE_TYPES as t (t.value)}
              <option value={t.value}>{t.label}</option>
            {/each}
          </select>
        </label>

        <div class="device-facts">
          <div>
            <span class="stat-label">IP address</span>
            <span class="mono">{editDevice.ip || '—'}</span>
          </div>
          <div>
            <span class="stat-label">MAC address</span>
            <span class="mono">{editDevice.mac || '—'}</span>
          </div>
          {#if editDevice.vendor}
            <div>
              <span class="stat-label">Vendor</span>
              <span>{editDevice.vendor}</span>
            </div>
          {/if}
          <div>
            <span class="stat-label">Discovered via</span>
            <span>{editDevice.sources.length ? editDevice.sources.join(', ') : '—'}</span>
          </div>
          <div>
            <span class="stat-label">Connection</span>
            <span>
              {editDevice.connection === 'wireguard' ? 'WireGuard' : 'LAN'}{editDevice.interface
                ? ` · ${editDevice.interface}`
                : ''}
            </span>
          </div>
          <div>
            <span class="stat-label">Last seen</span>
            <span>{editDevice.lastSeenUnix ? fmtShortDateTime(editDevice.lastSeenUnix) : 'Never'}</span>
          </div>
        </div>

        <div class="dialog-foot">
          <button type="button" class="btn" onclick={closeEdit} disabled={editSaving}>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled={editSaving}>
            {editSaving ? 'Saving…' : 'Save changes'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

{#if clientDevice}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) closeCreateClient();
    }}
  >
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="device-client-title">
      <form onsubmit={createClient} class="stack" style="gap: 0.9rem" novalidate>
        <div>
          <h2 id="device-client-title">Create client</h2>
          <p class="small muted" style="margin-top: 0.25rem">
            Add this device as a managed client to assign lists, quotas and blocked services to it.
          </p>
        </div>

        {#if clientError}
          <div class="alert alert-error" role="alert">{clientError}</div>
        {/if}

        <label class="field">
          <span>Client name</span>
          <input
            bind:this={clientFirstInput}
            type="text"
            name="client-name"
            placeholder="Laptop"
            autocomplete="off"
            bind:value={clientName}
            disabled={clientSaving}
          />
        </label>

        <div class="device-facts">
          <div>
            <span class="stat-label">IP address</span>
            <span class="mono">{clientDevice.ip}</span>
          </div>
          {#if clientDevice.mac}
            <div>
              <span class="stat-label">MAC address</span>
              <span class="mono">{clientDevice.mac}</span>
            </div>
          {/if}
        </div>

        <div class="dialog-foot">
          <button type="button" class="btn" onclick={closeCreateClient} disabled={clientSaving}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={clientSaving}>
            {clientSaving ? 'Creating…' : 'Create client'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
