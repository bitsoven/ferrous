<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt } from '../lib/format.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('wireguard');

  let wg = $state(null);
  let loaded = $state(false);
  let loading = $state(true);
  let error = $state('');
  let rowErrors = $state({});
  let busy = $state({});

  let name = $state('');
  let tunnelIp = $state('');
  let keepalive = $state('25');
  let endpoint = $state('');
  let formError = $state('');
  let saving = $state(false);

  const DEFAULT_LISTEN = '0.0.0.0:51820';
  const DEFAULT_DNS = '10.64.0.1';

  let setupListen = $state(DEFAULT_LISTEN);
  let setupDns = $state(DEFAULT_DNS);
  let setupError = $state('');
  let editOpen = $state(false);
  let editListen = $state('');
  let editDns = $state('');
  let editError = $state('');
  let settingsError = $state('');
  let settingsBusy = $state('');

  // Holds the one-time private key and profile only while the dialog is open.
  let created = $state(null);
  let closeBtn = $state(null);
  let copiedKey = $state('');
  let copyError = $state('');
  let copyTimer = null;

  async function load() {
    loading = true;
    error = '';
    try {
      wg = await api.wireguard();
      loaded = true;
    } catch (e) {
      // Keep whatever peer list / enabled view was already loaded.
      error = e.message;
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
  });

  $effect(() => {
    if (created) closeBtn?.focus();
  });

  function mergePeer(prev, updated) {
    return {
      ...prev,
      ...updated,
      name: updated.name || prev.name,
      tunnelIp: updated.tunnelIp || prev.tunnelIp,
      publicKey: updated.publicKey || prev.publicKey,
    };
  }

  function replaceRow(updated, id) {
    wg = { ...wg, peers: wg.peers.map((p) => (p.id === id ? updated : p)) };
  }

  async function onAdd(event) {
    event.preventDefault();
    formError = '';
    if (!tunnelIp.trim()) {
      formError = 'Tunnel IP is required.';
      return;
    }
    const body = { tunnelIp: tunnelIp.trim() };
    const keepStr = String(keepalive).trim();
    if (keepStr !== '') {
      const k = Number(keepStr);
      if (!Number.isInteger(k) || k < 0 || k > 65535) {
        formError = 'Keepalive must be a whole number of seconds between 0 and 65535.';
        return;
      }
      body.keepaliveSecs = k;
    }
    if (name.trim()) body.name = name.trim();
    if (endpoint.trim()) body.endpoint = endpoint.trim();

    saving = true;
    try {
      const result = await api.addWireGuardPeer(body);
      // Show the new peer immediately even if the refresh after closing the dialog fails.
      if (wg && result.peer) {
        wg = { ...wg, peers: [...wg.peers.filter((p) => p.id !== result.peer.id), result.peer] };
      }
      name = '';
      tunnelIp = '';
      keepalive = '25';
      endpoint = '';
      copyError = '';
      copiedKey = '';
      created = result;
    } catch (e) {
      formError = e.message;
    } finally {
      saving = false;
    }
  }

  function closeDialog() {
    if (!created) return;
    created = null; // discard the private key and profile immediately
    copiedKey = '';
    copyError = '';
    if (copyTimer) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
    load();
  }

  function onKeydown(event) {
    if (created && event.key === 'Escape') {
      event.preventDefault();
      closeDialog();
    }
  }

  async function copy(text, key) {
    if (text === null || text === undefined || text === '') return;
    copyError = '';
    try {
      if (navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(text);
        } catch {
          fallbackCopy(text);
        }
      } else {
        fallbackCopy(text);
      }
      copiedKey = key;
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        copiedKey = '';
        copyTimer = null;
      }, 2000);
    } catch {
      copyError = 'Could not copy to clipboard. Select the text and copy it manually.';
    }
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (!ok) throw new Error('copy failed');
  }

  async function toggleEnabled(peer) {
    const next = !peer.enabled;
    rowErrors = { ...rowErrors, [peer.id]: '' };
    busy = { ...busy, [peer.id]: 'toggle' };
    wg = { ...wg, peers: wg.peers.map((p) => (p.id === peer.id ? { ...p, enabled: next } : p)) };
    try {
      const updated = await api.updateWireGuardPeer(peer.id, { enabled: next });
      if (updated && updated.id !== undefined) replaceRow(mergePeer(peer, updated), peer.id);
    } catch (e) {
      wg = { ...wg, peers: wg.peers.map((p) => (p.id === peer.id ? { ...p, enabled: peer.enabled } : p)) };
      rowErrors = { ...rowErrors, [peer.id]: e.message };
    } finally {
      busy = { ...busy, [peer.id]: '' };
    }
  }

  async function remove(peer) {
    const label = peer.name || peer.tunnelIp;
    if (!confirm(`Delete WireGuard peer "${label}"? Devices using its profile will lose access.`)) return;
    rowErrors = { ...rowErrors, [peer.id]: '' };
    busy = { ...busy, [peer.id]: 'delete' };
    try {
      await api.deleteWireGuardPeer(peer.id);
      wg = { ...wg, peers: wg.peers.filter((p) => p.id !== peer.id) };
    } catch (e) {
      rowErrors = { ...rowErrors, [peer.id]: e.message };
      busy = { ...busy, [peer.id]: '' };
    }
  }

  async function putSettings(body, kind) {
    setupError = '';
    editError = '';
    settingsError = '';
    settingsBusy = kind;
    try {
      wg = await api.updateWireGuardSettings(body);
      copiedKey = '';
      copyError = '';
      return true;
    } catch (e) {
      if (kind === 'setup') setupError = e.message;
      else if (kind === 'edit') editError = e.message;
      else settingsError = e.message;
      return false;
    } finally {
      settingsBusy = '';
    }
  }

  async function onSetup(event) {
    event.preventDefault();
    setupError = '';
    const listen = setupListen.trim();
    const dnsIp = setupDns.trim();
    if (!listen) {
      setupError = 'Listen address is required.';
      return;
    }
    if (!dnsIp) {
      setupError = 'DNS IP is required.';
      return;
    }
    await putSettings({ enabled: true, listen, dnsIp }, 'setup');
  }

  function openEdit() {
    editListen = wg.listen || DEFAULT_LISTEN;
    editDns = wg.dnsIp || DEFAULT_DNS;
    editError = '';
    settingsError = '';
    editOpen = true;
  }

  function cancelEdit() {
    editOpen = false;
    editError = '';
  }

  async function onEdit(event) {
    event.preventDefault();
    editError = '';
    const listen = editListen.trim();
    const dnsIp = editDns.trim();
    if (!listen) {
      editError = 'Listen address is required.';
      return;
    }
    if (!dnsIp) {
      editError = 'DNS IP is required.';
      return;
    }
    if (await putSettings({ enabled: Boolean(wg.enabled), listen, dnsIp }, 'edit')) {
      editOpen = false;
    }
  }

  async function enableWireGuard() {
    if (await putSettings({ enabled: true }, 'enable')) editOpen = false;
  }

  async function disableWireGuard() {
    if (await putSettings({ enabled: false }, 'disable')) editOpen = false;
  }

  async function rotateServerKey() {
    if (
      !confirm(
        'Rotate the WireGuard server key? All existing phone profiles will stop working until you create new peers and profiles.',
      )
    )
      return;
    await putSettings({ enabled: Boolean(wg.enabled), rotateServerKey: true }, 'rotate');
  }

  function truncKey(key) {
    if (!key) return '—';
    return key.length <= 22 ? key : `${key.slice(0, 10)}…${key.slice(-6)}`;
  }
</script>

<svelte:window onkeydown={onKeydown} />

{#snippet settingsForm()}
  <form class="form-grid wg-form" onsubmit={onEdit}>
    <label class="field grow">
      <span>Listen address</span>
      <input
        type="text"
        name="listen"
        placeholder={DEFAULT_LISTEN}
        autocomplete="off"
        spellcheck="false"
        required
        aria-invalid={editError ? 'true' : undefined}
        bind:value={editListen}
      />
    </label>
    <label class="field grow">
      <span>DNS IP</span>
      <input
        type="text"
        name="dnsIp"
        placeholder={DEFAULT_DNS}
        autocomplete="off"
        spellcheck="false"
        inputmode="decimal"
        required
        aria-invalid={editError ? 'true' : undefined}
        bind:value={editDns}
      />
    </label>
    <button type="submit" class="btn btn-primary" disabled={Boolean(settingsBusy)}>
      {settingsBusy === 'edit' ? 'Saving…' : 'Save changes'}
    </button>
    <button type="button" class="btn" onclick={cancelEdit} disabled={Boolean(settingsBusy)}>
      Cancel
    </button>
  </form>
  {#if editError}
    <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{editError}</div>
  {/if}
{/snippet}

{#snippet serverKeyBlock()}
  <div class="wg-key">
    <div class="stat-label">Server public key</div>
    <div class="wg-key-row">
      <code class="break">{wg.serverPublicKey || '—'}</code>
      {#if wg.serverPublicKey}
        <button
          type="button"
          class="btn btn-sm"
          aria-live="polite"
          aria-label="Copy server public key"
          onclick={() => copy(wg.serverPublicKey, 'server')}
        >
          <Icon name={copiedKey === 'server' ? 'check' : 'copy'} size={13} />
          {copiedKey === 'server' ? 'Copied' : 'Copy'}
        </button>
      {/if}
    </div>
    {#if copyError}
      <div class="alert alert-error" role="alert" style="margin-top: 0.4rem">{copyError}</div>
    {/if}
  </div>
{/snippet}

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
    <div class="alert alert-error" role="alert">Could not load WireGuard: {error}</div>
  {/if}

  {#if loading && !loaded}
    <p class="loading" aria-live="polite">Loading WireGuard…</p>
  {:else if loaded && wg}
    {#if !wg.configured}
      <div class="card">
        <div class="card-head">
          <h2>Set up WireGuard</h2>
          <span class="badge badge-muted">Not configured</span>
        </div>
        <form class="form-grid wg-form" onsubmit={onSetup}>
          <label class="field grow">
            <span>Listen address</span>
            <input
              type="text"
              name="listen"
              placeholder={DEFAULT_LISTEN}
              autocomplete="off"
              spellcheck="false"
              required
              aria-invalid={setupError ? 'true' : undefined}
              bind:value={setupListen}
            />
          </label>
          <label class="field grow">
            <span>DNS IP</span>
            <input
              type="text"
              name="dnsIp"
              placeholder={DEFAULT_DNS}
              autocomplete="off"
              spellcheck="false"
              inputmode="decimal"
              required
              aria-invalid={setupError ? 'true' : undefined}
              bind:value={setupDns}
            />
          </label>
          <button type="submit" class="btn btn-primary" disabled={Boolean(settingsBusy)}>
            {settingsBusy === 'setup' ? 'Enabling…' : 'Enable WireGuard'}
          </button>
        </form>
        <p class="small muted" style="margin-top: 0.6rem">
          A phone profile's Endpoint is the public host:port your phone dials (for example
          <code>vpn.example.com:51820</code>), not the Listen bind address above.
        </p>
        {#if setupError}
          <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{setupError}</div>
        {/if}
      </div>
    {:else if !wg.enabled}
      <div class="card">
        <div class="card-head">
          <h2>WireGuard is off</h2>
          <span class="badge badge-muted">Disabled</span>
        </div>
        <div class="wg-info">
          <div>
            <div class="stat-label">Listen address</div>
            <div class="mono break">{wg.listen || '—'}</div>
          </div>
          <div>
            <div class="stat-label">DNS IP</div>
            <div class="mono break">{wg.dnsIp || '—'}</div>
          </div>
        </div>
        {@render serverKeyBlock()}
        <div class="btn-row" style="margin-top: 0.85rem">
          <button
            type="button"
            class="btn btn-primary"
            onclick={enableWireGuard}
            disabled={Boolean(settingsBusy)}
          >
            {settingsBusy === 'enable' ? 'Enabling…' : 'Enable'}
          </button>
          <button
            type="button"
            class="btn"
            onclick={editOpen ? cancelEdit : openEdit}
            disabled={Boolean(settingsBusy)}
          >
            {editOpen ? 'Cancel edit' : 'Edit settings'}
          </button>
        </div>
        {#if editOpen}
          <div style="margin-top: 0.85rem">
            {@render settingsForm()}
            <p class="small muted" style="margin-top: 0.6rem">
              A phone profile's Endpoint is the public host:port your phone dials, not this Listen
              bind address.
            </p>
          </div>
        {/if}
        {#if settingsError}
          <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{settingsError}</div>
        {/if}
      </div>
    {:else}
      <div class="card">
        <div class="card-head">
          <h2>Server</h2>
          <span class="badge badge-allowed">Enabled</span>
        </div>
        <div class="wg-info">
          <div>
            <div class="stat-label">Listen address</div>
            <div class="mono break">{wg.listen || '—'}</div>
          </div>
          <div>
            <div class="stat-label">DNS IP</div>
            <div class="mono break">{wg.dnsIp || '—'}</div>
          </div>
        </div>
        {@render serverKeyBlock()}
      </div>

      <div class="card">
        <div class="card-head">
          <h2>Settings</h2>
        </div>
        <div class="btn-row">
          <button
            type="button"
            class="btn"
            onclick={editOpen ? cancelEdit : openEdit}
            disabled={Boolean(settingsBusy)}
          >
            {editOpen ? 'Cancel edit' : 'Edit settings'}
          </button>
          <button
            type="button"
            class="btn"
            onclick={disableWireGuard}
            disabled={Boolean(settingsBusy)}
          >
            {settingsBusy === 'disable' ? 'Disabling…' : 'Disable'}
          </button>
          <button
            type="button"
            class="btn btn-danger"
            onclick={rotateServerKey}
            disabled={Boolean(settingsBusy)}
          >
            {settingsBusy === 'rotate' ? 'Rotating…' : 'Rotate server key'}
          </button>
        </div>
        {#if editOpen}
          <div style="margin-top: 0.85rem">
            {@render settingsForm()}
            <p class="small muted" style="margin-top: 0.6rem">
              Changing Listen or DNS IP restarts the WireGuard interface with the new values.
            </p>
          </div>
        {/if}
        {#if settingsError}
          <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{settingsError}</div>
        {/if}
        <p class="small muted" style="margin-top: 0.75rem">
          Rotating the server key invalidates every existing phone profile.
        </p>
      </div>

      <div class="card">
        <div class="card-head">
          <h2>Add peer</h2>
        </div>
        <form class="form-grid" onsubmit={onAdd}>
          <label class="field grow">
            <span>Name (optional)</span>
            <input type="text" name="name" placeholder="Phone" bind:value={name} />
          </label>
          <label class="field grow">
            <span>Tunnel IP</span>
            <input
              type="text"
              name="tunnelIp"
              placeholder="10.64.0.2"
              inputmode="decimal"
              required
              bind:value={tunnelIp}
            />
          </label>
          <label class="field narrow">
            <span>Keepalive (s)</span>
            <input type="number" name="keepalive" min="0" max="65535" step="1" bind:value={keepalive} />
          </label>
          <label class="field grow">
            <span>Endpoint (for a ready-to-paste profile)</span>
            <input
              type="text"
              name="endpoint"
              placeholder="vpn.example.com:51820"
              bind:value={endpoint}
            />
          </label>
          <button type="submit" class="btn btn-primary" disabled={saving}>
            {saving ? 'Adding…' : 'Add peer'}
          </button>
        </form>
        <p class="small muted" style="margin-top: 0.6rem">
          Set an Endpoint to get a ready-to-paste client profile. Without one, only the private key
          is returned.
        </p>
        {#if formError}
          <div class="alert alert-error" role="alert" style="margin-top: 0.75rem">{formError}</div>
        {/if}
      </div>

      <div class="card">
        <div class="card-head">
          <h2>Peers</h2>
          <span class="small muted">{wg.peers.length} {wg.peers.length === 1 ? 'peer' : 'peers'}</span>
        </div>
        {#if wg.peers.length === 0}
          <p class="empty">No WireGuard peers yet. Add one above.</p>
        {:else}
          <div class="table-wrap">
            <table class="wide" style="min-width: 920px">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Tunnel IP</th>
                  <th>Public key</th>
                  <th>Client</th>
                  <th>Enabled</th>
                  <th class="num">Keepalive</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {#each wg.peers as p (p.id)}
                  <tr>
                    <td class="break" style="font-weight: 600; min-width: 7rem">
                      {p.name || '—'}
                      {#if rowErrors[p.id]}
                        <div class="alert alert-error small" role="alert" style="margin-top: 0.4rem; font-weight: 400">
                          {rowErrors[p.id]}
                        </div>
                      {/if}
                    </td>
                    <td class="nowrap mono">{p.tunnelIp || '—'}</td>
                    <td>
                      <div class="row" style="gap: 0.4rem; flex-wrap: nowrap">
                        <span class="mono small nowrap" title={p.publicKey || undefined}>
                          {truncKey(p.publicKey)}
                        </span>
                        {#if p.publicKey}
                          <button
                            type="button"
                            class="btn btn-sm"
                            aria-live="polite"
                            aria-label={`Copy public key for ${p.name || p.tunnelIp}`}
                            onclick={() => copy(p.publicKey, `peer-${p.id}`)}
                          >
                            <Icon name={copiedKey === `peer-${p.id}` ? 'check' : 'copy'} size={13} />
                            {copiedKey === `peer-${p.id}` ? 'Copied' : 'Copy'}
                          </button>
                        {/if}
                      </div>
                    </td>
                    <td style="min-width: 13rem">
                      {#if p.clientConfigured}
                        <span class="badge badge-allowed">Client linked</span>
                      {:else}
                        <span class="badge badge-blocked">No client linked</span>
                        <div class="small muted" style="margin-top: 0.25rem">
                          Add a Client with this IP to apply per-device rules/quotas
                        </div>
                      {/if}
                    </td>
                    <td>
                      <label class="check">
                        <input
                          type="checkbox"
                          checked={p.enabled}
                          disabled={Boolean(busy[p.id])}
                          aria-label={`Enable peer ${p.name || p.tunnelIp}`}
                          onchange={() => toggleEnabled(p)}
                        />
                        <span class="small">{p.enabled ? 'On' : 'Off'}</span>
                      </label>
                    </td>
                    <td class="num">{fmtInt(p.keepaliveSecs)} s</td>
                    <td>
                      <button
                        type="button"
                        class="btn btn-sm btn-danger"
                        disabled={Boolean(busy[p.id])}
                        aria-label={`Delete peer ${p.name || p.tunnelIp}`}
                        onclick={() => remove(p)}
                      >
                        {#if busy[p.id] !== 'delete'}<Icon name="trash" size={13} />{/if}
                        {busy[p.id] === 'delete' ? 'Deleting…' : 'Delete'}
                      </button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    {/if}
  {/if}
</div>

{#if created}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) closeDialog();
    }}
  >
    <div
      class="dialog wg-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="wg-created-title"
    >
      <h2 id="wg-created-title">
        Peer created{created.peer ? `: ${created.peer.name || created.peer.tunnelIp}` : ''}
      </h2>

      <div class="alert alert-error" role="alert">
        <span>
          <strong>Shown once — save it now.</strong> The private key and client profile are not stored
          by Ferrous and cannot be shown again after you close this dialog.
        </span>
      </div>

      {#if copyError}
        <div class="alert alert-error" role="alert">{copyError}</div>
      {/if}

      <div class="wg-key">
        <div class="row spread" style="gap: 0.5rem">
          <h3>Private key</h3>
          {#if created.privateKey}
            <button
              type="button"
              class="btn btn-sm"
              aria-live="polite"
              aria-label="Copy private key"
              onclick={() => copy(created.privateKey, 'private')}
            >
              <Icon name={copiedKey === 'private' ? 'check' : 'copy'} size={13} />
              {copiedKey === 'private' ? 'Copied' : 'Copy'}
            </button>
          {/if}
        </div>
        {#if created.privateKey}
          <pre class="wg-pre">{created.privateKey}</pre>
        {:else}
          <p class="small muted">No private key was returned.</p>
        {/if}
      </div>

      <div class="wg-key">
        <div class="row spread" style="gap: 0.5rem">
          <h3>Client profile</h3>
          {#if created.clientConfig}
            <button
              type="button"
              class="btn btn-sm"
              aria-live="polite"
              aria-label="Copy client profile"
              onclick={() => copy(created.clientConfig, 'profile')}
            >
              <Icon name={copiedKey === 'profile' ? 'check' : 'copy'} size={13} />
              {copiedKey === 'profile' ? 'Copied' : 'Copy'}
            </button>
          {/if}
        </div>
        {#if created.clientConfig}
          <pre class="wg-pre">{created.clientConfig}</pre>
        {:else}
          <div class="alert alert-info">
            Profile unavailable — the peer was created without an Endpoint. Add a new peer with an
            Endpoint to get a ready-to-paste client profile.
          </div>
        {/if}
      </div>

      <div class="btn-row" style="justify-content: flex-end">
        <button type="button" class="btn btn-primary" bind:this={closeBtn} onclick={closeDialog}>
          I saved it — close
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .wg-info {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 0.7rem;
  }

  .wg-info > div {
    min-width: 0;
    padding: 0.65rem 0.8rem;
    background: var(--field-bg);
    border: 1px solid var(--border);
    border-radius: 11px;
  }

  .wg-info .mono {
    margin-top: 0.2rem;
    font-size: 0.84rem;
  }

  .wg-key {
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
    margin-top: 0.85rem;
    min-width: 0;
  }

  .wg-key-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .wg-key-row code {
    flex: 1 1 12rem;
    min-width: 0;
    padding: 0.42rem 0.6rem;
    font-size: 0.8rem;
  }

  .wg-pre {
    margin: 0;
    padding: 0.75rem 0.85rem;
    background: var(--field-bg);
    border: 1px solid var(--border);
    border-radius: 11px;
    color: var(--text-2);
    font-family: var(--mono);
    font-size: 0.78rem;
    line-height: 1.55;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
    max-width: 100%;
  }

  .wg-dialog {
    width: min(640px, 100%);
  }

  .wg-dialog .wg-key {
    margin-top: 0;
  }

  .wg-dialog h3 {
    font-size: 0.7rem;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.085em;
    color: var(--muted);
  }

  .wg-form input {
    width: 100%;
    min-width: 0;
  }

  @media (max-width: 600px) {
    .wg-form {
      flex-direction: column;
      align-items: stretch;
    }

    .wg-form .field,
    .wg-form .field.grow {
      flex: 1 1 auto;
      width: 100%;
    }

    .wg-form button {
      width: 100%;
    }
  }
</style>
