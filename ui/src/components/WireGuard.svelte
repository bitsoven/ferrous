<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { fmtInt } from '../lib/format.js';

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

  function truncKey(key) {
    if (!key) return '—';
    return key.length <= 22 ? key : `${key.slice(0, 10)}…${key.slice(-6)}`;
  }
</script>

<svelte:window onkeydown={onKeydown} />

<div class="stack">
  <div class="row spread">
    <h2>WireGuard</h2>
    <button class="btn" onclick={load} disabled={loading}>
      {loading ? 'Refreshing…' : 'Reload'}
    </button>
  </div>

  {#if error}
    <div class="alert alert-error" role="alert">Could not load WireGuard: {error}</div>
  {/if}

  {#if loading && !loaded}
    <p class="loading" aria-live="polite">Loading WireGuard…</p>
  {:else if loaded && wg}
    {#if !wg.enabled}
      <div class="card">
        <div class="card-head">
          <h3>WireGuard is not configured</h3>
          <span class="badge badge-muted">Disabled</span>
        </div>
        <div class="stack" style="gap: 0.75rem">
          <p>
            WireGuard cannot be enabled from this UI. Add a <code>[wireguard]</code> section to
            <code>ferrous.toml</code> and restart Ferrous to turn it on.
          </p>
          <pre class="wg-pre">[wireguard]
listen = "0.0.0.0:51820"
private_key = "&lt;server private key&gt;"
dns_ip = "10.64.0.1"</pre>
          <p class="small muted">
            Restart Ferrous after saving the config file. Once configured, this tab lists peers and
            lets you add, enable, disable, and delete them.
          </p>
        </div>
      </div>
    {:else}
      <div class="card">
        <div class="card-head">
          <h3>Server</h3>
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
                {copiedKey === 'server' ? 'Copied' : 'Copy'}
              </button>
            {/if}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h3>Add peer</h3>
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
        <strong>Shown once — save it now.</strong> The private key and client profile are not stored
        by Ferrous and cannot be shown again after you close this dialog.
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
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 0.75rem;
  }

  .wg-key {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
    margin-top: 0.75rem;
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
  }

  .wg-pre {
    margin: 0;
    padding: 0.6rem 0.7rem;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    font-family: var(--mono);
    font-size: 0.8rem;
    line-height: 1.45;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
    max-width: 100%;
  }

  .wg-dialog {
    width: min(620px, 100%);
    max-height: calc(100vh - 2rem);
    max-height: calc(100dvh - 2rem);
    overflow-y: auto;
  }
</style>
