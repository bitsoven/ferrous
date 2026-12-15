<script>
  import { sectionById } from '../lib/sections.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';
  import { apiBackup, backupCounts, restoreCountEntries } from '../lib/apiBackup.js';

  const meta = sectionById('backup');

  const INCLUDED = [
    'Blocklist subscriptions (URL, format, interval, category, action)',
    'Clients, list assignments, quotas and blocked-service overrides',
    'Global blocked services with schedules',
    'Custom filter rules and allowlist rules',
    'Blocking mode, DNS rewrites and Safe Search',
    'DNS settings (upstreams, cache, access controls, rate limit, rebinding)',
    'DHCP server settings and static reservations',
    'Query-log settings (retention and anonymization)',
    'Device name and type overrides, Guardian alert categories',
  ];

  const EXCLUDED = [
    'Admin users, password hashes and sessions',
    'API token and WireGuard settings, peers and keys',
    'Alert webhook URL',
    'Query-log history',
    'Dynamic DHCP leases and declined addresses',
    'List caches and download statistics',
    'Paused/household pause state and time-request history',
  ];

  let downloading = $state(false);
  let downloadError = $state('');
  let downloaded = $state(null);

  let fileInput = $state(null);
  let fileName = $state('');
  let fileError = $state('');
  let parsedDoc = $state(null);
  let reading = $state(false);
  let confirmChecked = $state(false);
  let restoring = $state(false);
  let restoreError = $state('');
  let result = $state(null);

  const preview = $derived(parsedDoc ? backupCounts(parsedDoc) : null);
  const previewRows = $derived(
    parsedDoc
      ? [
          ['Lists', preview.lists],
          ['Clients', preview.clients],
          ['Quotas', preview.quotas],
          ['Blocked services', preview.services],
          ['Custom rules', preview.rules],
          ['Rewrites', preview.rewrites],
          ['Static leases', preview.staticLeases],
          ['Device overrides', preview.devices],
        ]
      : [],
  );
  const downloadedCounts = $derived(downloaded ? backupCounts(downloaded) : null);
  const resultRows = $derived(result ? restoreCountEntries(result.restored) : []);

  function messageOf(error, fallback) {
    return (error && error.message) || fallback;
  }

  function formatUnix(seconds) {
    const n = Number(seconds);
    if (!Number.isFinite(n) || n <= 0) return '—';
    return new Date(n * 1000).toLocaleString();
  }

  function dateStamp() {
    const now = new Date();
    const pad = (value) => String(value).padStart(2, '0');
    return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
  }

  function resetFile() {
    fileName = '';
    parsedDoc = null;
    fileError = '';
    confirmChecked = false;
    if (fileInput) fileInput.value = '';
  }

  function onFileChange(event) {
    const file = event.currentTarget.files?.[0];
    fileError = '';
    restoreError = '';
    result = null;
    confirmChecked = false;
    parsedDoc = null;
    fileName = '';
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      fileError = 'That file is larger than 5 MB and does not look like a Ferrous backup.';
      if (fileInput) fileInput.value = '';
      return;
    }
    readFile(file);
  }

  async function readFile(file) {
    reading = true;
    try {
      const text = await file.text();
      let doc;
      try {
        doc = JSON.parse(text);
      } catch {
        throw new Error('That file is not valid JSON. Choose a backup downloaded from Ferrous.');
      }
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
        throw new Error('That JSON file is not a Ferrous backup document.');
      }
      parsedDoc = doc;
      fileName = file.name;
    } catch (error) {
      parsedDoc = null;
      fileName = '';
      fileError = messageOf(error, 'Could not read that backup file.');
    } finally {
      reading = false;
    }
  }

  async function downloadBackup() {
    if (downloading) return;
    downloading = true;
    downloadError = '';
    try {
      const doc = await apiBackup.download();
      downloaded = doc;
      const blob = new Blob([`${JSON.stringify(doc, null, 2)}\n`], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `ferrous-backup-${dateStamp()}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 0);
    } catch (error) {
      downloadError = messageOf(error, 'Could not download the backup.');
    } finally {
      downloading = false;
    }
  }

  async function restoreBackup() {
    if (!parsedDoc || !confirmChecked || restoring) return;
    restoring = true;
    restoreError = '';
    result = null;
    try {
      const summary = await apiBackup.restore(parsedDoc);
      result = summary;
      resetFile();
    } catch (error) {
      restoreError = messageOf(error, 'Restore failed. Nothing was changed.');
    } finally {
      restoring = false;
    }
  }
</script>

<PageHeader title={meta.title} subtitle={meta.subtitle} />

<div class="stack backup-page">
  <section class="card" aria-labelledby="backup-scope-title">
    <div class="card-head">
      <h2 id="backup-scope-title">What is in a backup</h2>
      <span class="small muted">No passwords, tokens or keys</span>
    </div>
    <div class="scope-grid">
      <div>
        <h3 class="scope-title"><Icon name="check" size={15} />Included</h3>
        <ul class="scope-list">
          {#each INCLUDED as item (item)}
            <li>{item}</li>
          {/each}
        </ul>
      </div>
      <div class="scope-excluded">
        <h3 class="scope-title"><Icon name="ban" size={15} />Never included</h3>
        <ul class="scope-list">
          {#each EXCLUDED as item (item)}
            <li>{item}</li>
          {/each}
        </ul>
        <p class="small muted scope-note">
          Secrets stay on this server during a restore: existing users, API tokens, WireGuard keys
          and the alert webhook are not changed or replaced.
        </p>
      </div>
    </div>
  </section>

  <section class="card" aria-labelledby="backup-download-title">
    <div class="card-head">
      <div>
        <h2 id="backup-download-title">Download backup</h2>
        <p class="small muted" style="margin-top: 0.2rem">
          Save the versioned JSON file somewhere safe. You can restore it on this or another
          Ferrous instance.
        </p>
      </div>
      <button
        type="button"
        class="btn btn-primary"
        onclick={downloadBackup}
        disabled={downloading}
        aria-busy={downloading}
      >
        <Icon name="database" size={15} />{downloading ? 'Preparing…' : 'Download backup'}
      </button>
    </div>

    {#if downloadError}
      <div class="alert alert-error" role="alert">{downloadError}</div>
    {/if}

    {#if downloaded && downloadedCounts}
      <div class="download-summary" aria-live="polite">
        <p class="small">
          Last export: format <code>{downloaded.format ?? '—'}</code>, version
          <code>{downloaded.version ?? '—'}</code>, created {formatUnix(downloaded.createdUnix)}.
        </p>
        <div class="count-grid">
          {#each Object.entries(downloadedCounts) as [key, value] (key)}
            <div class="count-chip">
              <span class="count-value">{value}</span>
              <span class="count-label">{key === 'staticLeases' ? 'static leases' : key}</span>
            </div>
          {/each}
        </div>
      </div>
    {/if}
  </section>

  <section class="card" aria-labelledby="backup-restore-title">
    <div class="card-head">
      <div>
        <h2 id="backup-restore-title">Restore from backup</h2>
        <p class="small muted" style="margin-top: 0.2rem">
          Upload a <code>ferrous-backup</code> JSON file, review its contents, then confirm.
        </p>
      </div>
    </div>

    <div class="stack restore-stack">
      <label class="field">
        <span>Backup file</span>
        <input
          bind:this={fileInput}
          type="file"
          accept=".json,application/json"
          onchange={onFileChange}
          disabled={restoring || reading}
          aria-describedby="backup-file-hint"
        />
        <span id="backup-file-hint" class="small muted field-hint">
          {reading ? 'Reading file…' : fileName ? `Selected: ${fileName}` : 'Choose a .json backup exported from Ferrous.'}
        </span>
      </label>

      {#if fileError}
        <div class="alert alert-error" role="alert">{fileError}</div>
      {/if}

      {#if parsedDoc && preview}
        <div class="preview-box" aria-live="polite">
          <div class="preview-meta">
            <div><span class="small muted">Format</span><strong>{parsedDoc.format ?? 'missing'}</strong></div>
            <div><span class="small muted">Version</span><strong>{parsedDoc.version ?? 'missing'}</strong></div>
            <div><span class="small muted">Created</span><strong>{formatUnix(parsedDoc.createdUnix)}</strong></div>
          </div>
          <div class="count-grid">
            {#each previewRows as [label, value] (label)}
              <div class="count-chip">
                <span class="count-value">{value}</span>
                <span class="count-label">{label}</span>
              </div>
            {/each}
          </div>
        </div>

        <div class="alert alert-error" role="alert">
          <Icon name="alert" size={16} />
          <span>
            <strong>This replaces your current configuration.</strong> Lists, clients, quotas, blocked
            services, rules, rewrites, blocking mode, Safe Search, DNS/DHCP settings, query-log
            settings and device overrides are replaced by this file. Users, password hashes, API
            tokens, WireGuard keys and the alert webhook are not affected.
          </span>
        </div>

        <label class="check confirm-check">
          <input
            type="checkbox"
            bind:checked={confirmChecked}
            disabled={restoring}
          />
          <span>I understand this replaces my current non-secret configuration.</span>
        </label>

        <div class="row">
          <button
            type="button"
            class="btn btn-primary"
            onclick={restoreBackup}
            disabled={!confirmChecked || restoring || reading}
            aria-busy={restoring}
          >
            <Icon name="refresh" size={15} />{restoring ? 'Restoring…' : 'Restore backup'}
          </button>
          <button type="button" class="btn btn-ghost" onclick={resetFile} disabled={restoring}>
            Clear
          </button>
        </div>
      {/if}

      {#if restoreError}
        <div class="alert alert-error" role="alert">{restoreError}</div>
      {/if}

      {#if result}
        <div class="alert alert-ok restore-result" role="status">
          <Icon name="check" size={16} />
          <div class="result-body">
            <strong>Backup restored successfully.</strong>
            <div class="count-grid">
              {#each resultRows as row (row.key)}
                <div class="count-chip">
                  <span class="count-value">{row.value}</span>
                  <span class="count-label">{row.label.toLowerCase()}</span>
                </div>
              {/each}
            </div>
            {#if result.restartRequired}
              <p class="small">
                Some runtime services (DNS or DHCP) could not be applied live. Restart Ferrous to
                finish applying the restored settings.
              </p>
            {:else}
              <p class="small">Changes are active now. Restored blocklists reload in the background.</p>
            {/if}
          </div>
        </div>
      {/if}
    </div>
  </section>
</div>

<style>
  .backup-page {
    max-width: 980px;
  }

  .scope-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 1.1rem 1.4rem;
  }

  .scope-excluded {
    padding-left: 1.4rem;
    border-left: 1px solid var(--border-soft);
  }

  .scope-title {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    margin-bottom: 0.5rem;
    font-size: 0.86rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-2);
  }

  .scope-title :global(.icon) {
    color: var(--ok);
  }

  .scope-excluded .scope-title :global(.icon) {
    color: var(--danger);
  }

  .scope-list {
    margin: 0;
    padding-left: 1.15rem;
    display: flex;
    flex-direction: column;
    gap: 0.28rem;
    font-size: 0.86rem;
    color: var(--text-2);
  }

  .scope-note {
    margin-top: 0.65rem;
  }

  .download-summary,
  .preview-box {
    margin-top: 0.85rem;
    padding: 0.85rem 0.95rem;
    border: 1px solid var(--border-soft);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
  }

  .count-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(104px, 1fr));
    gap: 0.5rem;
    margin-top: 0.65rem;
  }

  .count-chip {
    display: flex;
    flex-direction: column;
    gap: 0.05rem;
    padding: 0.5rem 0.6rem;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--surface);
    box-shadow: var(--shadow-xs);
  }

  .count-value {
    font-size: 1.08rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
    color: var(--text);
  }

  .count-label {
    font-size: 0.7rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }

  .preview-meta {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.65rem;
  }

  .preview-meta div {
    display: flex;
    flex-direction: column;
    gap: 0.1rem;
    min-width: 0;
  }

  .preview-meta strong {
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }

  .restore-stack {
    gap: 0.85rem;
  }

  .restore-stack input[type='file'] {
    padding: 0.55rem 0.6rem;
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
    background: var(--field-bg);
    color: var(--text-2);
    font-size: 0.86rem;
    max-width: 100%;
  }

  .confirm-check {
    align-items: flex-start;
    gap: 0.55rem;
    padding: 0.6rem 0.7rem;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--field-bg);
    font-size: 0.85rem;
    line-height: 1.4;
  }

  .confirm-check input {
    margin-top: 0.18rem;
  }

  .result-body {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
    min-width: 0;
    width: 100%;
  }

  .restore-result .count-chip {
    background: var(--surface);
    color: var(--text);
  }

  .restore-result .count-label {
    color: var(--muted);
  }

  @media (max-width: 720px) {
    .scope-grid {
      grid-template-columns: 1fr;
    }

    .scope-excluded {
      padding-left: 0;
      padding-top: 1rem;
      border-left: 0;
      border-top: 1px solid var(--border-soft);
    }

    .preview-meta {
      grid-template-columns: 1fr;
    }

    .card-head {
      align-items: flex-start;
    }
  }

  @media (max-width: 480px) {
    .count-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
</style>
