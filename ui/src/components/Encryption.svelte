<script>
  import { onMount } from 'svelte';
  import { encryptionApi } from '../lib/apiEncryption.js';
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';

  const meta = sectionById('encryption');
  const DEFAULT_NAMES = 'localhost, ferrous.local, 127.0.0.1';
  const SOURCE_LABELS = {
    none: 'Not configured',
    file: 'Config file',
    uploaded: 'Uploaded',
    'self-signed': 'Self-signed',
  };

  let view = $state(null);
  let loaded = $state(false);
  let loading = $state(true);
  let loadError = $state('');

  let form = $state({ tlsListen: '', dohListen: '', dohPath: '/dns-query' });
  let savedSnapshot = $state('');
  let saving = $state(false);
  let listenerError = $state('');
  let listenerNotice = $state('');

  let certPem = $state('');
  let keyPem = $state('');
  let certFileEl = $state(null);
  let keyFileEl = $state(null);
  let uploading = $state(false);
  let uploadError = $state('');
  let uploadNotice = $state('');

  let namesInput = $state(DEFAULT_NAMES);
  let generating = $state(false);
  let genError = $state('');
  let genNotice = $state('');

  const payload = $derived.by(() => ({
    tlsListen: form.tlsListen.trim() || null,
    dohListen: form.dohListen.trim() || null,
    dohPath: form.dohPath.trim(),
  }));

  const dirty = $derived(
    loaded && savedSnapshot !== '' && JSON.stringify(payload) !== savedSnapshot,
  );
  const listenersConfigured = $derived(
    Boolean(form.tlsListen.trim() || form.dohListen.trim()),
  );
  const needsCertificate = $derived(
    loaded && listenersConfigured && !view?.certificateConfigured,
  );
  const sourceLabel = $derived(SOURCE_LABELS[view?.certificateSource] ?? 'Not configured');

  function syncForm(v) {
    form = {
      tlsListen: v.tlsListen ?? '',
      dohListen: v.dohListen ?? '',
      dohPath: v.dohPath ?? '/dns-query',
    };
    savedSnapshot = JSON.stringify({
      tlsListen: form.tlsListen.trim() || null,
      dohListen: form.dohListen.trim() || null,
      dohPath: form.dohPath.trim(),
    });
  }

  async function load() {
    loading = true;
    loadError = '';
    try {
      view = await encryptionApi.get();
      syncForm(view);
      loaded = true;
    } catch (e) {
      loadError = e.message || 'Could not load encryption settings.';
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
  });

  async function saveListeners(event) {
    event.preventDefault();
    if (saving || !loaded) return;
    saving = true;
    listenerError = '';
    listenerNotice = '';
    try {
      const updated = await encryptionApi.update(payload);
      view = updated;
      syncForm(updated);
      listenerNotice = 'Listener settings saved and applied.';
    } catch (e) {
      listenerError = e.message || 'Could not save listener settings.';
    } finally {
      saving = false;
    }
  }

  async function readFile(event, target) {
    const file = event.target?.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      if (target === 'cert') certPem = text;
      else keyPem = text;
      if (target === 'cert') uploadError = '';
      else uploadError = '';
    } catch {
      uploadError = 'Could not read the selected file.';
    }
  }

  function clearUploadInputs() {
    certPem = '';
    keyPem = '';
    if (certFileEl) certFileEl.value = '';
    if (keyFileEl) keyFileEl.value = '';
  }

  async function uploadCertificate(event) {
    event.preventDefault();
    if (uploading) return;
    uploadError = '';
    uploadNotice = '';
    if (!certPem.trim() || !keyPem.trim()) {
      uploadError = 'Paste or choose both the certificate chain and the matching private key.';
      return;
    }
    uploading = true;
    try {
      view = await encryptionApi.uploadCertificate(certPem, keyPem);
      clearUploadInputs();
      uploadNotice = 'Certificate uploaded, validated and applied.';
    } catch (e) {
      uploadError = e.message || 'Could not upload the certificate.';
    } finally {
      uploading = false;
    }
  }

  function parseNames(raw) {
    return raw
      .split(/[\n,]+/)
      .map((name) => name.trim())
      .filter(Boolean);
  }

  async function generateSelfSigned(event) {
    event.preventDefault();
    if (generating) return;
    genError = '';
    genNotice = '';
    const names = parseNames(namesInput);
    if (names.length === 0) {
      genError = 'Enter at least one hostname or IP address.';
      return;
    }
    generating = true;
    try {
      view = await encryptionApi.selfSigned(names);
      genNotice = 'Self-signed certificate generated and applied.';
    } catch (e) {
      genError = e.message || 'Could not generate the self-signed certificate.';
    } finally {
      generating = false;
    }
  }
</script>

<div class="stack">
  <PageHeader title="Encryption" subtitle={meta.subtitle}>
    {#snippet actions()}
      <button class="btn" type="button" onclick={load} disabled={loading}>
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Refreshing…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  {#if loadError}
    <div class="alert alert-error" role="alert">
      <Icon name="alert" size={16} />
      <span>Could not load encryption settings: {loadError}</span>
    </div>
  {/if}

  {#if loading && !loaded}
    <p class="loading" aria-live="polite">Loading encryption settings…</p>
  {:else if loaded && view}
    <div class="enc-grid">
      <section class="card enc-card" aria-labelledby="enc-listeners-title">
        <div class="card-head">
          <h2 id="enc-listeners-title">DNS-over-TLS / DNS-over-HTTPS</h2>
          <div class="listener-status" aria-label="Listener status">
            <span class="badge {view.running.dot ? 'badge-allowed' : 'badge-muted'}">
              DoT {view.running.dot ? 'running' : 'off'}
            </span>
            <span class="badge {view.running.doh ? 'badge-allowed' : 'badge-muted'}">
              DoH {view.running.doh ? 'running' : 'off'}
            </span>
          </div>
        </div>

        {#if listenerError}
          <div class="alert alert-error notice" role="alert">
            <Icon name="alert" size={16} />
            <span>{listenerError}</span>
          </div>
        {/if}
        {#if listenerNotice}
          <div class="alert alert-ok notice" role="status">
            <Icon name="check" size={16} />
            <span>{listenerNotice}</span>
          </div>
        {/if}
        {#if needsCertificate}
          <div class="alert alert-info notice" role="status">
            <Icon name="info" size={16} />
            <span>Add or generate a certificate below before enabling DoT or DoH.</span>
          </div>
        {/if}

        <form class="stack-sm" onsubmit={saveListeners} novalidate>
          <div class="form-cols">
            <label class="field">
              <span>DoT listen address</span>
              <input
                type="text"
                name="tlsListen"
                placeholder="0.0.0.0:853"
                autocomplete="off"
                spellcheck="false"
                disabled={saving}
                bind:value={form.tlsListen}
                oninput={() => (listenerError = '')}
                aria-describedby="tls-listen-hint"
              />
              <p id="tls-listen-hint" class="small muted hint">
                ADDR:PORT for DNS-over-TLS. Leave empty to disable DoT.
              </p>
            </label>

            <label class="field">
              <span>DoH listen address</span>
              <input
                type="text"
                name="dohListen"
                placeholder="0.0.0.0:443"
                autocomplete="off"
                spellcheck="false"
                disabled={saving}
                bind:value={form.dohListen}
                oninput={() => (listenerError = '')}
                aria-describedby="doh-listen-hint"
              />
              <p id="doh-listen-hint" class="small muted hint">
                ADDR:PORT for DNS-over-HTTPS. Leave empty to disable DoH.
              </p>
            </label>
          </div>

          <label class="field">
            <span>DoH path</span>
            <input
              type="text"
              name="dohPath"
              placeholder="/dns-query"
              autocomplete="off"
              spellcheck="false"
              disabled={saving}
              bind:value={form.dohPath}
              oninput={() => (listenerError = '')}
              aria-describedby="doh-path-hint"
            />
            <p id="doh-path-hint" class="small muted hint">
              Exact HTTP path for DoH queries; must start with a slash.
            </p>
          </label>

          <div class="actions-row">
            <button type="submit" class="btn btn-primary" disabled={!dirty || saving}>
              {saving ? 'Saving…' : 'Save changes'}
            </button>
            {#if dirty && !saving}
              <span class="small muted">Unsaved changes</span>
            {/if}
          </div>
        </form>
      </section>

      <section class="card enc-card" aria-labelledby="enc-cert-title">
        <div class="card-head">
          <h2 id="enc-cert-title">Certificate</h2>
          <span class="badge {view.certificateConfigured ? 'badge-allowed' : 'badge-muted'}">
            {view.certificateConfigured ? 'Configured' : 'Not configured'}
          </span>
        </div>

        <dl class="cert-meta">
          <dt>Status</dt>
          <dd>{view.certificateConfigured ? 'Certificate ready' : 'No certificate loaded'}</dd>
          <dt>Source</dt>
          <dd>{sourceLabel}</dd>
          {#if view.certificateFingerprint}
            <dt>SHA-256</dt>
            <dd>
              <code class="fingerprint">{view.certificateFingerprint}</code>
            </dd>
          {/if}
        </dl>
        <p class="small muted hint">
          The private key is write-only: it is stored on the server and never displayed here.
        </p>

        <hr class="divider" />

        <div class="stack-sm">
          <div class="subhead">
            <h3 class="section-title">Upload certificate</h3>
            <span class="small muted">PEM chain + matching private key</span>
          </div>

          {#if uploadError}
            <div class="alert alert-error notice" role="alert">
              <Icon name="alert" size={16} />
              <span>{uploadError}</span>
            </div>
          {/if}
          {#if uploadNotice}
            <div class="alert alert-ok notice" role="status">
              <Icon name="check" size={16} />
              <span>{uploadNotice}</span>
            </div>
          {/if}

          <form class="stack-sm" onsubmit={uploadCertificate} novalidate>
            <label class="field">
              <span>Certificate chain (PEM)</span>
              <textarea
                class="pem-input"
                name="certPem"
                rows="4"
                placeholder="-----BEGIN CERTIFICATE-----&#10;…"
                autocomplete="off"
                autocapitalize="off"
                spellcheck="false"
                disabled={uploading}
                bind:value={certPem}
                oninput={() => (uploadError = '')}
              ></textarea>
            </label>
            <label class="file-row">
              <span class="small muted">Or choose a certificate file</span>
              <input
                bind:this={certFileEl}
                type="file"
                accept=".pem,.crt,.cer,.txt"
                disabled={uploading}
                onchange={(event) => readFile(event, 'cert')}
              />
            </label>

            <label class="field">
              <span>Private key (PEM)</span>
              <textarea
                class="pem-input"
                name="keyPem"
                rows="4"
                placeholder="-----BEGIN PRIVATE KEY-----&#10;…"
                autocomplete="off"
                autocapitalize="off"
                spellcheck="false"
                disabled={uploading}
                bind:value={keyPem}
                oninput={() => (uploadError = '')}
                aria-describedby="key-pem-hint"
              ></textarea>
              <p id="key-pem-hint" class="small muted hint">
                Write-only; cleared from the form after a successful upload.
              </p>
            </label>
            <label class="file-row">
              <span class="small muted">Or choose a private key file</span>
              <input
                bind:this={keyFileEl}
                type="file"
                accept=".pem,.key,.txt"
                disabled={uploading}
                onchange={(event) => readFile(event, 'key')}
              />
            </label>

            <div class="actions-row">
              <button type="submit" class="btn btn-primary" disabled={uploading}>
                {uploading ? 'Uploading…' : 'Upload certificate'}
              </button>
            </div>
          </form>
        </div>

        <hr class="divider" />

        <div class="stack-sm">
          <h3 class="section-title">Generate self-signed certificate</h3>
          <div class="alert warn-box" role="note">
            <Icon name="alert" size={16} />
            <span>
              Self-signed certificates are not publicly trusted. Every client must explicitly
              trust this certificate before using DoT or DoH.
            </span>
          </div>

          {#if genError}
            <div class="alert alert-error notice" role="alert">
              <Icon name="alert" size={16} />
              <span>{genError}</span>
            </div>
          {/if}
          {#if genNotice}
            <div class="alert alert-ok notice" role="status">
              <Icon name="check" size={16} />
              <span>{genNotice}</span>
            </div>
          {/if}

          <form class="stack-sm" onsubmit={generateSelfSigned} novalidate>
            <label class="field">
              <span>Names (SAN hostnames and/or IP addresses)</span>
              <textarea
                name="names"
                rows="3"
                placeholder="localhost, ferrous.local, 127.0.0.1"
                autocomplete="off"
                autocapitalize="off"
                spellcheck="false"
                disabled={generating}
                bind:value={namesInput}
                oninput={() => (genError = '')}
                aria-describedby="san-names-hint"
              ></textarea>
              <p id="san-names-hint" class="small muted hint">
                Separate names with commas or new lines (up to 32). The certificate is valid for
                825 days.
              </p>
            </label>
            <div class="actions-row">
              <button type="submit" class="btn btn-primary" disabled={generating}>
                {generating ? 'Generating…' : 'Generate self-signed certificate'}
              </button>
            </div>
          </form>
        </div>
      </section>
    </div>
  {/if}
</div>

<style>
  .enc-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.9rem;
    align-items: start;
  }

  .enc-card {
    display: flex;
    flex-direction: column;
    gap: 0.7rem;
  }

  .enc-card .card-head {
    margin-bottom: 0;
  }

  .listener-status {
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem;
  }

  .cert-meta {
    display: grid;
    grid-template-columns: minmax(0, 92px) minmax(0, 1fr);
    gap: 0.35rem 0.75rem;
    margin: 0;
    font-size: 0.88rem;
  }

  .cert-meta dt {
    color: var(--muted);
    font-size: 0.68rem;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.085em;
    padding-top: 0.12rem;
  }

  .cert-meta dd {
    margin: 0;
    min-width: 0;
  }

  .fingerprint {
    display: block;
    padding: 0.3rem 0.45rem;
    background: var(--surface-2);
    border: 1px solid var(--border-soft);
    border-radius: 8px;
    overflow-wrap: anywhere;
    word-break: break-all;
    font-size: 0.76rem;
    line-height: 1.45;
    user-select: all;
  }

  .stack-sm {
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
    min-width: 0;
  }

  .subhead {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 0.25rem 0.6rem;
  }

  .section-title {
    font-size: 0.95rem;
    font-weight: 650;
    margin: 0;
  }

  .pem-input {
    width: 100%;
    min-height: 6.25rem;
    resize: vertical;
    font-family: var(--mono);
    font-size: 0.76rem;
    line-height: 1.4;
  }

  .file-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
    cursor: pointer;
  }

  .file-row input[type='file'] {
    min-width: 0;
    max-width: 100%;
    font: inherit;
    font-size: 0.8rem;
    color: var(--muted);
  }

  .actions-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem;
  }

  .hint {
    margin: 0;
  }

  .divider {
    width: 100%;
    border: 0;
    border-top: 1px solid var(--border-soft);
    margin: 0.1rem 0;
  }

  .warn-box {
    padding: 0.5rem 0.65rem;
    background: var(--warn-soft);
    border-color: color-mix(in srgb, var(--warn) 28%, transparent);
    color: var(--warn);
    font-size: 0.82rem;
  }

  @media (max-width: 760px) {
    .enc-grid {
      grid-template-columns: 1fr;
    }
  }

  @media (max-width: 430px) {
    .cert-meta {
      grid-template-columns: 1fr;
      gap: 0.12rem;
    }

    .cert-meta dd {
      margin-bottom: 0.45rem;
    }

    .actions-row .btn {
      flex: 1 1 100%;
      white-space: normal;
      text-align: center;
    }
  }
</style>
