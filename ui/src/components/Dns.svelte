<script>
  import { onMount } from 'svelte';
  import { dnsApi } from '../lib/apiDns.js';
  import Icon from '../lib/Icon.svelte';
  import PageHeader from './PageHeader.svelte';

  const TABS = [
    { id: 'resolver', label: 'Resolver' },
    { id: 'access', label: 'Access & protection' },
    { id: 'rewrites', label: 'Rewrites' },
    { id: 'safety', label: 'Safe Search' },
  ];

  const SAFE_SERVICES = [
    'Google',
    'Bing',
    'DuckDuckGo',
    'Yandex',
    'YouTube',
    'Ecosia',
    'Pixabay',
  ];

  let activeTab = $state('resolver');

  // ---------- DNS settings (shared form for Resolver + Access tabs) ----------
  let form = $state(null);
  let dnsLoaded = $state(false);
  let dnsLoading = $state(true);
  let dnsSaving = $state(false);
  let dnsError = $state('');
  let dnsNotice = $state('');
  let savedSnapshot = $state('');
  let chipInputs = $state({ allowed: '', disallowed: '', domains: '', rebinding: '' });

  let reloading = $state(false);

  // ---------- Rewrites ----------
  let rewrites = $state([]);
  let rewritesLoaded = $state(false);
  let rewritesLoading = $state(true);
  let rewritesError = $state('');
  let rewriteNotice = $state('');
  let rowBusy = $state({});
  let rewriteDialog = $state(null);
  let rewriteDialogError = $state('');
  let rewriteSaving = $state(false);
  let rewriteFirstInput = $state(null);

  // ---------- Safe Search ----------
  let safetyEnabled = $state(false);
  let safetyLoaded = $state(false);
  let safetyLoading = $state(true);
  let safetySaving = $state(false);
  let safetyError = $state('');
  let safetyNotice = $state('');

  function toNumber(value) {
    if (value === '' || value === null || value === undefined) return 0;
    return Number(value);
  }

  function dnsToForm(d) {
    const src = d && typeof d === 'object' ? d : {};
    return {
      upstreams: Array.isArray(src.upstreams) ? src.upstreams.map(String) : [],
      loadBalance: src.loadBalance === 'parallel' ? 'parallel' : 'sequential',
      fallbackUpstreams: Array.isArray(src.fallbackUpstreams)
        ? src.fallbackUpstreams.map(String)
        : [],
      perDomainUpstreams: (Array.isArray(src.perDomainUpstreams) ? src.perDomainUpstreams : []).map(
        (entry) => ({
          domain: String(entry?.domain ?? ''),
          upstreamsText: (Array.isArray(entry?.upstreams) ? entry.upstreams : []).join('\n'),
        }),
      ),
      privateReverseServers: Array.isArray(src.privateReverseServers)
        ? src.privateReverseServers.map(String)
        : [],
      cache: {
        enabled: Boolean(src.cache?.enabled),
        capacity: Number(src.cache?.capacity ?? 0),
        minTtl: Number(src.cache?.minTtl ?? 0),
        maxTtl: Number(src.cache?.maxTtl ?? 0),
      },
      enableIpv6: src.enableIpv6 === undefined ? true : Boolean(src.enableIpv6),
      allowedClients: Array.isArray(src.allowedClients) ? src.allowedClients.map(String) : [],
      disallowedClients: Array.isArray(src.disallowedClients)
        ? src.disallowedClients.map(String)
        : [],
      disallowedDomains: Array.isArray(src.disallowedDomains)
        ? src.disallowedDomains.map(String)
        : [],
      rateLimit: {
        enabled: Boolean(src.rateLimit?.enabled),
        requestsPerSecond: Number(src.rateLimit?.requestsPerSecond ?? 0),
        burst: Number(src.rateLimit?.burst ?? 0),
      },
      rebindingProtection: {
        enabled: Boolean(src.rebindingProtection?.enabled),
        allowedDomains: Array.isArray(src.rebindingProtection?.allowedDomains)
          ? src.rebindingProtection.allowedDomains.map(String)
          : [],
      },
    };
  }

  function dnsPayload() {
    const f = form;
    if (!f) return null;
    return {
      upstreams: f.upstreams.map((s) => String(s ?? '').trim()),
      loadBalance: f.loadBalance === 'parallel' ? 'parallel' : 'sequential',
      fallbackUpstreams: f.fallbackUpstreams.map((s) => String(s ?? '').trim()),
      perDomainUpstreams: f.perDomainUpstreams.map((row) => ({
        domain: String(row?.domain ?? '').trim(),
        upstreams: String(row?.upstreamsText ?? '')
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      })),
      privateReverseServers: f.privateReverseServers.map((s) => String(s ?? '').trim()),
      cache: {
        enabled: Boolean(f.cache.enabled),
        capacity: toNumber(f.cache.capacity),
        minTtl: toNumber(f.cache.minTtl),
        maxTtl: toNumber(f.cache.maxTtl),
      },
      enableIpv6: Boolean(f.enableIpv6),
      allowedClients: f.allowedClients.map((s) => String(s ?? '').trim()),
      disallowedClients: f.disallowedClients.map((s) => String(s ?? '').trim()),
      disallowedDomains: f.disallowedDomains.map((s) => String(s ?? '').trim()),
      rateLimit: {
        enabled: Boolean(f.rateLimit.enabled),
        requestsPerSecond: toNumber(f.rateLimit.requestsPerSecond),
        burst: toNumber(f.rateLimit.burst),
      },
      rebindingProtection: {
        enabled: Boolean(f.rebindingProtection.enabled),
        allowedDomains: f.rebindingProtection.allowedDomains.map((s) => String(s ?? '').trim()),
      },
    };
  }

  let dnsDirty = $derived.by(() => {
    if (!dnsLoaded || !form || !savedSnapshot) return false;
    return JSON.stringify(dnsPayload()) !== savedSnapshot;
  });

  async function loadDns() {
    dnsLoading = true;
    dnsError = '';
    try {
      const res = await dnsApi.settings();
      form = dnsToForm(res);
      savedSnapshot = JSON.stringify(dnsPayload());
      dnsLoaded = true;
      dnsNotice = '';
    } catch (e) {
      dnsError = e.message || 'Could not load DNS settings.';
    } finally {
      dnsLoading = false;
    }
  }

  async function saveDns() {
    if (dnsSaving || !form) return;
    dnsSaving = true;
    dnsError = '';
    dnsNotice = '';
    try {
      const res = await dnsApi.saveSettings(dnsPayload());
      form = dnsToForm(res);
      savedSnapshot = JSON.stringify(dnsPayload());
      dnsNotice = 'DNS settings saved.';
    } catch (e) {
      dnsError = e.message || 'Could not save DNS settings.';
    } finally {
      dnsSaving = false;
    }
  }

  async function loadRewrites() {
    rewritesLoading = true;
    rewritesError = '';
    try {
      rewrites = await dnsApi.rewrites();
      rewritesLoaded = true;
      rewriteNotice = '';
    } catch (e) {
      rewritesError = e.message || 'Could not load rewrites.';
    } finally {
      rewritesLoading = false;
    }
  }

  async function loadSafety() {
    safetyLoading = true;
    safetyError = '';
    try {
      const res = await dnsApi.safety();
      safetyEnabled = Boolean(res.safeSearchEnabled);
      safetyLoaded = true;
      safetyNotice = '';
    } catch (e) {
      safetyError = e.message || 'Could not load Safe Search state.';
    } finally {
      safetyLoading = false;
    }
  }

  async function reloadAll() {
    if (reloading) return;
    if (dnsLoaded && dnsDirty && !confirm('Discard unsaved DNS settings changes?')) return;
    reloading = true;
    try {
      await Promise.all([loadDns(), loadRewrites(), loadSafety()]);
    } finally {
      reloading = false;
    }
  }

  onMount(() => {
    reloadAll();
  });

  $effect(() => {
    if (rewriteDialog) rewriteFirstInput?.focus();
  });

  function onWindowKeydown(event) {
    if (event.key === 'Escape' && rewriteDialog && !rewriteSaving) {
      event.preventDefault();
      closeRewriteDialog();
    }
  }

  function moveItem(list, index, delta) {
    const target = index + delta;
    if (target < 0 || target >= list.length) return;
    const [item] = list.splice(index, 1);
    list.splice(target, 0, item);
  }

  function addChip(items, key) {
    const value = String(chipInputs[key] ?? '').trim();
    if (!value) return;
    if (!items.includes(value)) items.push(value);
    chipInputs[key] = '';
  }

  function kindClass(kind) {
    if (kind === 'A') return 'kind-a';
    if (kind === 'AAAA') return 'kind-aaaa';
    return 'kind-cname';
  }

  function openCreateRewrite() {
    rewriteNotice = '';
    rewriteDialogError = '';
    rewriteDialog = { mode: 'create', id: null, domain: '', answer: '', kind: '' };
  }

  function openEditRewrite(row) {
    rewriteNotice = '';
    rewriteDialogError = '';
    rewriteDialog = {
      mode: 'edit',
      id: row.id,
      domain: row.domain,
      answer: row.answer,
      kind: row.kind || '',
    };
  }

  function closeRewriteDialog() {
    if (rewriteSaving) return;
    rewriteDialog = null;
    rewriteDialogError = '';
  }

  async function submitRewrite(event) {
    event.preventDefault();
    if (!rewriteDialog || rewriteSaving) return;
    rewriteDialogError = '';
    const d = rewriteDialog;
    const body = { domain: d.domain.trim(), answer: d.answer.trim() };
    if (d.kind) body.kind = d.kind;
    rewriteSaving = true;
    try {
      if (d.mode === 'edit') {
        const updated = await dnsApi.patchRewrite(d.id, body);
        rewrites = rewrites.map((r) => (r.id === d.id ? updated : r));
        rewriteNotice = 'Rewrite updated.';
      } else {
        const created = await dnsApi.addRewrite(body);
        rewrites = [...rewrites, created];
        rewriteNotice = 'Rewrite added.';
      }
      rewriteDialog = null;
    } catch (e) {
      rewriteDialogError = e.message || 'Could not save rewrite.';
    } finally {
      rewriteSaving = false;
    }
  }

  async function removeRewrite(row) {
    if (rowBusy[row.id]) return;
    if (!confirm(`Delete rewrite for ${row.domain}?`)) return;
    rewriteNotice = '';
    rewritesError = '';
    rowBusy = { ...rowBusy, [row.id]: true };
    try {
      await dnsApi.deleteRewrite(row.id);
      rewrites = rewrites.filter((r) => r.id !== row.id);
      rewriteNotice = 'Rewrite deleted.';
      if (rewriteDialog?.mode === 'edit' && rewriteDialog.id === row.id) rewriteDialog = null;
    } catch (e) {
      rewritesError = e.message || 'Could not delete rewrite.';
    } finally {
      rowBusy = { ...rowBusy, [row.id]: false };
    }
  }

  async function toggleSafety() {
    if (safetySaving || !safetyLoaded) return;
    const next = !safetyEnabled;
    safetySaving = true;
    safetyError = '';
    safetyNotice = '';
    safetyEnabled = next;
    try {
      const res = await dnsApi.saveSafety(next);
      safetyEnabled = Boolean(res.safeSearchEnabled);
      safetyNotice = safetyEnabled ? 'Safe Search enabled.' : 'Safe Search disabled.';
    } catch (e) {
      safetyEnabled = !next;
      safetyError = e.message || 'Could not update Safe Search.';
    } finally {
      safetySaving = false;
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

{#snippet simpleList(items, label, placeholder, addText)}
  <div class="list-rows">
    {#each items as _, i}
      <div class="list-row">
        <input
          type="text"
          aria-label={`${label} ${i + 1}`}
          {placeholder}
          bind:value={items[i]}
          disabled={dnsSaving}
          spellcheck="false"
          autocomplete="off"
        />
        <div class="row-actions">
          <button
            type="button"
            class="btn btn-sm btn-icon btn-danger"
            aria-label={`Remove ${label} ${i + 1}`}
            title="Remove"
            disabled={dnsSaving}
            onclick={() => items.splice(i, 1)}
          >
            <Icon name="trash" size={14} />
          </button>
        </div>
      </div>
    {/each}
    {#if items.length === 0}
      <p class="small muted">None configured.</p>
    {/if}
  </div>
  <div>
    <button type="button" class="btn btn-sm" onclick={() => items.push('')} disabled={dnsSaving}>
      <Icon name="plus" size={14} /> {addText}
    </button>
  </div>
{/snippet}

{#snippet chipEditor(items, key, label, placeholder)}
  <div class="editor">
    <div class="field">
      <span>{label}</span>
      <div class="add-row">
        <input
          type="text"
          aria-label={label}
          {placeholder}
          value={chipInputs[key]}
          oninput={(e) => (chipInputs[key] = e.currentTarget.value)}
          onkeydown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              addChip(items, key);
            }
          }}
          disabled={dnsSaving}
          spellcheck="false"
          autocomplete="off"
        />
        <button
          type="button"
          class="btn btn-sm"
          onclick={() => addChip(items, key)}
          disabled={dnsSaving || !String(chipInputs[key] ?? '').trim()}
        >
          <Icon name="plus" size={14} /> Add
        </button>
      </div>
    </div>
    {#if items.length > 0}
      <div class="chips">
        {#each items as item, i (item + ':' + i)}
          <span class="chip chip-edit">
            <span class="break">{item}</span>
            <button
              type="button"
              class="chip-x"
              aria-label={`Remove ${item}`}
              title="Remove"
              disabled={dnsSaving}
              onclick={() => items.splice(i, 1)}
            >
              <Icon name="x" size={12} />
            </button>
          </span>
        {/each}
      </div>
    {:else}
      <p class="small muted">Nothing in this list.</p>
    {/if}
  </div>
{/snippet}

<div class="stack">
  <PageHeader
    title="DNS settings"
    subtitle="Upstreams, cache, local rewrites, Safe Search and DNS access controls."
  >
    {#snippet actions()}
      {#if (activeTab === 'resolver' || activeTab === 'access') && dnsDirty}
        <span class="badge badge-warn">Unsaved changes</span>
      {/if}
      <button
        type="button"
        class="btn"
        onclick={reloadAll}
        disabled={reloading || dnsLoading || rewritesLoading || safetyLoading}
      >
        <Icon
          name="refresh"
          size={15}
          class={reloading || dnsLoading || rewritesLoading || safetyLoading ? 'spin' : ''}
        />
        {reloading ? 'Reloading…' : 'Reload'}
      </button>
      {#if activeTab === 'resolver' || activeTab === 'access'}
        <button
          type="button"
          class="btn btn-primary"
          onclick={saveDns}
          disabled={dnsSaving || dnsLoading || !dnsLoaded || !dnsDirty}
        >
          <Icon name={dnsSaving ? 'refresh' : 'check'} size={15} class={dnsSaving ? 'spin' : ''} />
          {dnsSaving ? 'Saving…' : 'Save changes'}
        </button>
      {/if}
    {/snippet}
  </PageHeader>

  <div class="seg dns-tabs" role="group" aria-label="DNS sections">
    {#each TABS as t (t.id)}
      <button
        type="button"
        aria-pressed={activeTab === t.id}
        onclick={() => (activeTab = t.id)}
      >
        {t.label}
      </button>
    {/each}
  </div>

  {#if activeTab === 'resolver' || activeTab === 'access'}
    {#if dnsLoading && !dnsLoaded}
      <div class="card">
        <div class="loading">Loading DNS settings…</div>
      </div>
    {:else if !dnsLoaded}
      <div class="card stack">
        <div class="alert alert-error" role="alert">
          <Icon name="alert" size={16} />
          <span>{dnsError || 'Could not load DNS settings.'}</span>
        </div>
        <div>
          <button type="button" class="btn" onclick={loadDns}>
            <Icon name="refresh" size={15} /> Retry
          </button>
        </div>
      </div>
    {:else if form}
      {#if dnsError}
        <div class="alert alert-error" role="alert">
          <Icon name="alert" size={16} />
          <span>{dnsError}</span>
        </div>
      {/if}
      {#if dnsNotice && !dnsDirty}
        <div class="alert alert-ok" role="status">
          <Icon name="check" size={16} />
          <span>{dnsNotice}</span>
        </div>
      {/if}

      {#if activeTab === 'resolver'}
        <div class="stack">
          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="server" size={17} /> Upstreams</h2>
              <span class="badge badge-muted">{form.upstreams.length} configured</span>
            </div>
            <p class="small muted">
              Resolvers Ferrous forwards queries to. Accepted forms: <code>1.1.1.1:53</code>,
              <code>udp://1.1.1.1:53</code>,
              <code>tls://1.1.1.1:853#cloudflare-dns.com</code> or
              <code>https://dns.example/dns-query</code>. At least one upstream is required.
            </p>
            <div class="list-rows">
              {#each form.upstreams as _, i}
                <div class="list-row">
                  <input
                    type="text"
                    aria-label={`Upstream ${i + 1}`}
                    placeholder="9.9.9.9:53"
                    bind:value={form.upstreams[i]}
                    disabled={dnsSaving}
                    spellcheck="false"
                    autocomplete="off"
                  />
                  <div class="row-actions">
                    <button
                      type="button"
                      class="btn btn-sm btn-icon"
                      aria-label={`Move upstream ${i + 1} up`}
                      title="Move up"
                      disabled={i === 0 || dnsSaving}
                      onclick={() => moveItem(form.upstreams, i, -1)}
                    >
                      <Icon name="arrow-up" size={14} />
                    </button>
                    <button
                      type="button"
                      class="btn btn-sm btn-icon"
                      aria-label={`Move upstream ${i + 1} down`}
                      title="Move down"
                      disabled={i === form.upstreams.length - 1 || dnsSaving}
                      onclick={() => moveItem(form.upstreams, i, 1)}
                    >
                      <Icon name="arrow-up" size={14} class="flip-y" />
                    </button>
                    <button
                      type="button"
                      class="btn btn-sm btn-icon btn-danger"
                      aria-label={`Remove upstream ${i + 1}`}
                      title="Remove"
                      disabled={dnsSaving}
                      onclick={() => form.upstreams.splice(i, 1)}
                    >
                      <Icon name="trash" size={14} />
                    </button>
                  </div>
                </div>
              {/each}
            </div>
            <div>
              <button
                type="button"
                class="btn btn-sm"
                onclick={() => form.upstreams.push('')}
                disabled={dnsSaving}
              >
                <Icon name="plus" size={14} /> Add upstream
              </button>
            </div>
            <label class="field">
              <span>Load balancing</span>
              <select bind:value={form.loadBalance} disabled={dnsSaving}>
                <option value="sequential">Sequential — try upstreams in order</option>
                <option value="parallel">Parallel — query all, use the fastest reply</option>
              </select>
              <p class="small muted">
                Sequential sends each query to the first healthy upstream. Parallel queries every
                listed upstream at once and takes the first answer.
              </p>
            </label>
          </section>

          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="refresh" size={17} /> Fallback upstreams</h2>
            </div>
            <p class="small muted">
              Used only when the selected primary upstream list fails or times out. Same address
              formats as above.
            </p>
            {@render simpleList(form.fallbackUpstreams, 'fallback upstream', '9.9.9.9:53', 'Add fallback upstream')}
          </section>

          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="globe" size={17} /> Per-domain upstreams</h2>
            </div>
            <p class="small muted">
              Route a domain and its subdomains to specific upstreams. Enter one lowercase domain per
              row without a scheme or wildcard. Separate multiple upstreams with commas, spaces, or
              new lines. Duplicate domains and empty upstream lists are rejected.
            </p>
            <div class="list-rows">
              {#each form.perDomainUpstreams as row, i}
                <div class="domain-row">
                  <input
                    type="text"
                    aria-label={`Domain ${i + 1}`}
                    placeholder="corp.example"
                    bind:value={row.domain}
                    disabled={dnsSaving}
                    spellcheck="false"
                    autocomplete="off"
                  />
                  <textarea
                    aria-label={`Upstreams for domain ${i + 1}`}
                    placeholder="udp://10.0.0.2:53, 10.0.0.3:53"
                    rows="2"
                    bind:value={row.upstreamsText}
                    disabled={dnsSaving}
                    spellcheck="false"
                  ></textarea>
                  <button
                    type="button"
                    class="btn btn-sm btn-icon btn-danger domain-remove"
                    aria-label={`Remove per-domain upstream ${i + 1}`}
                    title="Remove"
                    disabled={dnsSaving}
                    onclick={() => form.perDomainUpstreams.splice(i, 1)}
                  >
                    <Icon name="trash" size={14} />
                  </button>
                </div>
              {/each}
              {#if form.perDomainUpstreams.length === 0}
                <p class="small muted">No per-domain overrides. All queries use the upstreams above.</p>
              {/if}
            </div>
            <div>
              <button
                type="button"
                class="btn btn-sm"
                onclick={() => form.perDomainUpstreams.push({ domain: '', upstreamsText: '' })}
                disabled={dnsSaving}
              >
                <Icon name="plus" size={14} /> Add per-domain upstream
              </button>
            </div>
          </section>

          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="search" size={17} /> Private reverse servers</h2>
            </div>
            <p class="small muted">
              Upstreams used for PTR lookups of private LAN addresses, so local device names resolve
              through your own DNS. Same address formats as upstreams.
            </p>
            {@render simpleList(form.privateReverseServers, 'private reverse server', '192.168.1.1:53', 'Add private reverse server')}
          </section>

          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="database" size={17} /> Cache</h2>
              <div class="switch-wrap">
                <span class="small muted">{form.cache.enabled ? 'Enabled' : 'Disabled'}</span>
                <button
                  type="button"
                  class="switch"
                  role="switch"
                  aria-checked={form.cache.enabled}
                  aria-label="Enable DNS cache"
                  disabled={dnsSaving}
                  onclick={() => (form.cache.enabled = !form.cache.enabled)}
                ></button>
              </div>
            </div>
            <p class="small muted">
              Keep recent answers in memory to answer repeat queries faster. When disabled, every
              query is forwarded upstream.
            </p>
            <div class="num-grid">
              <label class="field">
                <span>Capacity (entries)</span>
                <input
                  type="number"
                  min="0"
                  max="1000000"
                  step="1"
                  bind:value={form.cache.capacity}
                  disabled={dnsSaving}
                />
                <p class="small muted">Maximum cached records, up to 1,000,000.</p>
              </label>
              <label class="field">
                <span>Min TTL (seconds)</span>
                <input
                  type="number"
                  min="0"
                  max="604800"
                  step="1"
                  bind:value={form.cache.minTtl}
                  disabled={dnsSaving}
                />
                <p class="small muted">0 = no override. Maximum 604,800 seconds (7 days).</p>
              </label>
              <label class="field">
                <span>Max TTL (seconds)</span>
                <input
                  type="number"
                  min="0"
                  max="604800"
                  step="1"
                  bind:value={form.cache.maxTtl}
                  disabled={dnsSaving}
                />
                <p class="small muted">
                  0 = no override. Must be at least the min TTL when both are non-zero.
                </p>
              </label>
            </div>
          </section>

          <section class="card">
            <div class="toggle-row">
              <div>
                <h2>IPv6 responses</h2>
                <p class="small muted">
                  Enable IPv6 (AAAA) responses. When disabled, AAAA queries receive an empty
                  NOERROR reply so clients fall back to IPv4 immediately instead of waiting for a
                  timeout.
                </p>
              </div>
              <div class="switch-wrap">
                <span class="small muted">{form.enableIpv6 ? 'Enabled' : 'Disabled'}</span>
                <button
                  type="button"
                  class="switch"
                  role="switch"
                  aria-checked={form.enableIpv6}
                  aria-label="Enable IPv6 (AAAA) responses"
                  disabled={dnsSaving}
                  onclick={() => (form.enableIpv6 = !form.enableIpv6)}
                ></button>
              </div>
            </div>
          </section>
        </div>
      {:else}
        <div class="stack">
          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="clients" size={17} /> Client access</h2>
            </div>
            <p class="small muted">
              Restrict which clients may use Ferrous by IP address or CIDR. If a client matches both
              lists, <strong>disallowed wins</strong>. An empty allowed list permits every client.
            </p>
            <div class="two-col">
              {@render chipEditor(form.allowedClients, 'allowed', 'Allowed clients', '192.168.1.50 or 192.168.1.0/24')}
              {@render chipEditor(form.disallowedClients, 'disallowed', 'Disallowed clients', '192.168.1.99 or 192.168.2.0/24')}
            </div>
          </section>

          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="ban" size={17} /> Blocked domains</h2>
            </div>
            <p class="small muted">
              Queries for these domains and their subdomains are refused. Enter lowercase domains
              without a scheme, path, or wildcard.
            </p>
            {@render chipEditor(form.disallowedDomains, 'domains', 'Disallowed domains', 'ads.example.com')}
          </section>

          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="gauge" size={17} /> Rate limiting</h2>
              <div class="switch-wrap">
                <span class="small muted">{form.rateLimit.enabled ? 'Enabled' : 'Disabled'}</span>
                <button
                  type="button"
                  class="switch"
                  role="switch"
                  aria-checked={form.rateLimit.enabled}
                  aria-label="Enable rate limiting"
                  disabled={dnsSaving}
                  onclick={() => (form.rateLimit.enabled = !form.rateLimit.enabled)}
                ></button>
              </div>
            </div>
            <p class="small muted">
              Cap how many DNS queries each client may send. Excess queries are dropped. Both values
              must be at least 1, even while rate limiting is off.
            </p>
            <div class="num-grid">
              <label class="field">
                <span>Requests per second</span>
                <input
                  type="number"
                  min="1"
                  step="1"
                  bind:value={form.rateLimit.requestsPerSecond}
                  disabled={dnsSaving}
                />
                <p class="small muted">Sustained rate allowed per client, minimum 1.</p>
              </label>
              <label class="field">
                <span>Burst</span>
                <input
                  type="number"
                  min="1"
                  step="1"
                  bind:value={form.rateLimit.burst}
                  disabled={dnsSaving}
                />
                <p class="small muted">Short bursts above the steady rate, minimum 1.</p>
              </label>
            </div>
          </section>

          <section class="card stack">
            <div class="card-head">
              <h2 class="card-title"><Icon name="shield" size={17} /> DNS rebinding protection</h2>
              <div class="switch-wrap">
                <span class="small muted">
                  {form.rebindingProtection.enabled ? 'Enabled' : 'Disabled'}
                </span>
                <button
                  type="button"
                  class="switch"
                  role="switch"
                  aria-checked={form.rebindingProtection.enabled}
                  aria-label="Enable DNS rebinding protection"
                  disabled={dnsSaving}
                  onclick={() =>
                    (form.rebindingProtection.enabled = !form.rebindingProtection.enabled)}
                ></button>
              </div>
            </div>
            <p class="small muted">
              Refuses public DNS answers that point to private, loopback, or link-local addresses,
              stopping websites from reaching devices on your LAN. Disable it only if you rely on
              split-horizon DNS.
            </p>
            {@render chipEditor(form.rebindingProtection.allowedDomains, 'rebinding', 'Allowed domains', 'printer.home.lan')}
            <p class="small muted">
              Domains in this list may resolve to private addresses even while protection is on.
              Subdomains are included.
            </p>
          </section>
        </div>
      {/if}
    {/if}
  {:else if activeTab === 'rewrites'}
    <div class="stack">
      {#if rewritesLoading && !rewritesLoaded}
        <div class="card">
          <div class="loading">Loading rewrites…</div>
        </div>
      {:else if !rewritesLoaded}
        <div class="card stack">
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>{rewritesError || 'Could not load rewrites.'}</span>
          </div>
          <div>
            <button type="button" class="btn" onclick={loadRewrites}>
              <Icon name="refresh" size={15} /> Retry
            </button>
          </div>
        </div>
      {:else}
        {#if rewritesError}
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>{rewritesError}</span>
          </div>
        {/if}
        {#if rewriteNotice}
          <div class="alert alert-ok" role="status">
            <Icon name="check" size={16} />
            <span>{rewriteNotice}</span>
          </div>
        {/if}
        <section class="card stack">
          <div class="card-head">
            <h2 class="card-title">
              <Icon name="edit" size={17} /> Local rewrites
              <span class="badge badge-muted">{rewrites.length}</span>
            </h2>
            <button type="button" class="btn btn-primary btn-sm" onclick={openCreateRewrite}>
              <Icon name="plus" size={14} /> Add rewrite
            </button>
          </div>
          <p class="small muted">
            Answer selected domains locally without asking an upstream. A returns an IPv4 address,
            AAAA an IPv6 address, and CNAME another hostname. A leftmost wildcard like
            <code>*.home.lan</code> matches subdomains only, not the apex.
          </p>
          {#if rewrites.length === 0}
            <div class="empty">
              <div>
                <strong>No rewrites yet</strong>
                <p class="small muted">
                  Try <code>nas.home.lan</code> → <code>192.168.1.10</code> (A),
                  <code>ipv6.home.lan</code> → <code>fd00::10</code> (AAAA),
                  <code>app.home.lan</code> → <code>server.home.lan</code> (CNAME), or
                  <code>*.home.lan</code> → <code>192.168.1.20</code> (A).
                </p>
              </div>
            </div>
          {:else}
            <div class="table-wrap">
              <table class="rewrite-table">
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Type</th>
                    <th>Answer</th>
                    <th class="num">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {#each rewrites as row (row.id)}
                    <tr>
                      <td class="cell-mono break">{row.domain}</td>
                      <td>
                        <span class="badge {kindClass(row.kind)}">{row.kind}</span>
                      </td>
                      <td class="cell-mono break">{row.answer}</td>
                      <td class="num">
                        <div class="row-actions end">
                          <button
                            type="button"
                            class="btn btn-sm btn-icon"
                            aria-label={`Edit rewrite ${row.domain}`}
                            title="Edit"
                            disabled={Boolean(rowBusy[row.id])}
                            onclick={() => openEditRewrite(row)}
                          >
                            <Icon name="edit" size={14} />
                          </button>
                          <button
                            type="button"
                            class="btn btn-sm btn-icon btn-danger"
                            aria-label={`Delete rewrite ${row.domain}`}
                            title="Delete"
                            disabled={Boolean(rowBusy[row.id])}
                            onclick={() => removeRewrite(row)}
                          >
                            <Icon
                              name={rowBusy[row.id] ? 'refresh' : 'trash'}
                              size={14}
                              class={rowBusy[row.id] ? 'spin' : ''}
                            />
                          </button>
                        </div>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </section>
      {/if}
    </div>
  {:else if activeTab === 'safety'}
    <div class="stack">
      {#if safetyLoading && !safetyLoaded}
        <div class="card">
          <div class="loading">Loading Safe Search state…</div>
        </div>
      {:else if !safetyLoaded}
        <div class="card stack">
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>{safetyError || 'Could not load Safe Search state.'}</span>
          </div>
          <div>
            <button type="button" class="btn" onclick={loadSafety}>
              <Icon name="refresh" size={15} /> Retry
            </button>
          </div>
        </div>
      {:else}
        {#if safetyError}
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>{safetyError}</span>
          </div>
        {/if}
        {#if safetyNotice}
          <div class="alert alert-ok" role="status">
            <Icon name="check" size={16} />
            <span>{safetyNotice}</span>
          </div>
        {/if}
        <section class="card stack">
          <div class="card-head">
            <h2 class="card-title"><Icon name="shield" size={17} /> Safe Search</h2>
            <div class="switch-wrap">
              <span class="small muted">{safetyEnabled ? 'On' : 'Off'}</span>
              <button
                type="button"
                class="switch"
                role="switch"
                aria-checked={safetyEnabled}
                aria-label="Enable Safe Search"
                aria-busy={safetySaving}
                disabled={safetySaving}
                onclick={toggleSafety}
              ></button>
            </div>
          </div>
          <p class="small muted">
            Safe Search forces strict content filtering for every client on your network. Toggling
            saves immediately, takes effect live, and persists across restarts.
          </p>
          <div>
            <span class="field-label">Enforced services</span>
            <div class="chips chips-block">
              {#each SAFE_SERVICES as svc (svc)}
                <span class="chip">{svc}</span>
              {/each}
            </div>
          </div>
          <p class="small muted safety-note">
            <Icon name="info" size={15} />
            <span>
              While enabled, queries to these search engines, YouTube, and image sites are aliased to
              their safe-search hostnames. Local rewrites take precedence.
            </span>
          </p>
        </section>
      {/if}
    </div>
  {/if}
</div>

{#if rewriteDialog}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) closeRewriteDialog();
    }}
  >
    <div
      class="dialog rewrite-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="rewrite-dialog-title"
    >
      <form class="stack rewrite-form" onsubmit={submitRewrite} novalidate>
        <div>
          <h2 id="rewrite-dialog-title">
            {rewriteDialog.mode === 'edit' ? 'Edit rewrite' : 'Add rewrite'}
          </h2>
          <p class="small muted dialog-sub">
            Match a domain locally and return a fixed answer instead of querying upstream.
          </p>
        </div>
        {#if rewriteDialogError}
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>{rewriteDialogError}</span>
          </div>
        {/if}
        <label class="field">
          <span>Domain</span>
          <input
            bind:this={rewriteFirstInput}
            type="text"
            placeholder="nas.home.lan or *.home.lan"
            bind:value={rewriteDialog.domain}
            disabled={rewriteSaving}
            spellcheck="false"
            autocomplete="off"
          />
          <p class="small muted">
            Lowercase hostname without scheme or trailing dot. A leading <code>*.</code> matches
            subdomains only, not the apex.
          </p>
        </label>
        <label class="field">
          <span>Answer</span>
          <input
            type="text"
            placeholder="192.168.1.10 or server.home.lan"
            bind:value={rewriteDialog.answer}
            disabled={rewriteSaving}
            spellcheck="false"
            autocomplete="off"
          />
          <p class="small muted">
            IPv4 address for A, IPv6 address for AAAA, or a hostname for CNAME.
          </p>
        </label>
        <label class="field">
          <span>Record type</span>
          <select bind:value={rewriteDialog.kind} disabled={rewriteSaving}>
            <option value="">Auto-detect from answer</option>
            <option value="A">A (IPv4)</option>
            <option value="AAAA">AAAA (IPv6)</option>
            <option value="CNAME">CNAME (hostname)</option>
          </select>
          <p class="small muted">
            Auto-detect picks A for IPv4, AAAA for IPv6, and CNAME for hostnames. Choosing a type
            that disagrees with the answer is rejected.
          </p>
        </label>
        <div class="dialog-foot">
          <button type="button" class="btn" onclick={closeRewriteDialog} disabled={rewriteSaving}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={rewriteSaving}>
            <Icon
              name={rewriteSaving ? 'refresh' : 'check'}
              size={15}
              class={rewriteSaving ? 'spin' : ''}
            />
            {rewriteSaving
              ? 'Saving…'
              : rewriteDialog.mode === 'edit'
                ? 'Save changes'
                : 'Add rewrite'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .card.stack {
    gap: 0.85rem;
  }

  .card.stack .card-head {
    margin-bottom: 0;
  }

  .card-title {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    min-width: 0;
  }

  .card-title :global(.icon) {
    color: var(--accent-ink);
  }

  .dns-tabs {
    align-self: flex-start;
    max-width: 100%;
  }

  .list-rows {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }

  .list-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem;
  }

  .list-row > input {
    flex: 1 1 14rem;
    min-width: 0;
  }

  .row-actions {
    display: flex;
    align-items: center;
    gap: 0.3rem;
    flex: none;
  }

  .row-actions.end {
    justify-content: flex-end;
  }

  .flip-y {
    transform: rotate(180deg);
  }

  .domain-row {
    display: grid;
    grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.3fr) auto;
    gap: 0.5rem;
    align-items: start;
  }

  .domain-row > input,
  .domain-row > textarea {
    width: 100%;
    min-width: 0;
  }

  .domain-row > textarea {
    resize: vertical;
    min-height: 2.35rem;
    line-height: 1.4;
  }

  .domain-remove {
    margin-top: 0.2rem;
  }

  .num-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 160px), 1fr));
    gap: 0.8rem;
    align-items: start;
  }

  .num-grid > .field > input {
    width: 100%;
    min-width: 0;
  }

  .toggle-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem 1rem;
  }

  .toggle-row > div:first-child {
    flex: 1 1 16rem;
    min-width: 0;
  }

  .toggle-row h2 {
    margin-bottom: 0.25rem;
  }

  .switch-wrap {
    display: inline-flex;
    align-items: center;
    gap: 0.55rem;
    flex: none;
  }

  .two-col {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr));
    gap: 1rem;
    align-items: start;
  }

  .editor {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    min-width: 0;
  }

  .editor .field > span,
  .field-label {
    font-size: 0.68rem;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.085em;
    color: var(--muted);
  }

  .add-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem;
  }

  .add-row > input {
    flex: 1 1 12rem;
    min-width: 0;
  }

  .chip-edit {
    display: inline-flex;
    align-items: center;
    gap: 0.15rem;
    padding-right: 0.2rem;
  }

  .chip-x {
    appearance: none;
    display: inline-grid;
    place-items: center;
    width: 1.2rem;
    height: 1.2rem;
    padding: 0;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: inherit;
    cursor: pointer;
  }

  .chip-x:hover:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 18%, transparent);
  }

  .chip-x:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .kind-a {
    background: var(--accent-soft);
    border-color: color-mix(in srgb, var(--accent) 24%, transparent);
    color: var(--accent-ink);
  }

  .kind-aaaa {
    background: color-mix(in srgb, var(--focus) 12%, var(--surface));
    border-color: color-mix(in srgb, var(--focus) 26%, transparent);
    color: color-mix(in srgb, var(--focus) 78%, var(--text));
  }

  .kind-cname {
    background: var(--ok-soft);
    border-color: color-mix(in srgb, var(--ok) 24%, transparent);
    color: var(--ok);
  }

  .rewrite-table {
    min-width: 560px;
  }

  .chips-block {
    margin-top: 0.45rem;
  }

  .safety-note {
    display: flex;
    align-items: flex-start;
    gap: 0.4rem;
  }

  .safety-note :global(.icon) {
    margin-top: 0.1rem;
  }

  .field p.small {
    font-weight: 400;
  }

  .dialog-sub {
    margin-top: 0.25rem;
  }

  .rewrite-form .field > input,
  .rewrite-form .field > select {
    width: 100%;
    min-width: 0;
  }

  @media (max-width: 640px) {
    .dns-tabs {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      width: 100%;
    }

    .domain-row {
      grid-template-columns: minmax(0, 1fr) auto;
    }

    .domain-row > input {
      grid-column: 1 / -1;
    }

    .domain-row > textarea {
      grid-column: 1;
    }

    .domain-remove {
      grid-column: 2;
      align-self: end;
      margin-top: 0;
    }

    .row-actions {
      margin-left: auto;
    }

    .num-grid {
      grid-template-columns: 1fr;
    }

    .toggle-row {
      align-items: flex-start;
    }
  }
</style>
