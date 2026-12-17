<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { sectionById } from '../lib/sections.js';
  import { dnsApi } from '../lib/apiDns.js';
  import Icon from '../lib/Icon.svelte';
  import SegTabs from '../lib/SegTabs.svelte';
  import Switch from '../lib/Switch.svelte';
  import PageHeader from './PageHeader.svelte';
  import {
    apiFilters,
    urlKey,
    previewAllowEntry,
    buildBlockingPayload,
  } from '../lib/apiFilters.js';

  const meta = sectionById('filters');

  const TABS = [
    { id: 'presets', label: 'Presets' },
    { id: 'rules', label: 'Custom rules' },
    { id: 'allow', label: 'Allowlist' },
    { id: 'blocking', label: 'Blocking mode' },
  ];

  const BLOCK_MODES = [
    {
      value: 'default',
      label: 'Default',
      desc: 'Answer blocked domains with 0.0.0.0 (IPv4) and :: (IPv6).',
    },
    {
      value: 'nxdomain',
      label: 'NXDOMAIN',
      desc: 'Reply as if the domain does not exist.',
    },
    {
      value: 'refused',
      label: 'REFUSED',
      desc: 'Refuse the query with a DNS REFUSED response.',
    },
    {
      value: 'custom',
      label: 'Custom',
      desc: 'Answer blocked domains with your own IPv4 and IPv6 addresses.',
    },
  ];

  let tab = $state('presets');
  let loading = $state(true);

  let rules = $state([]);
  let presets = $state([]);
  let listRows = $state([]);
  let installedUrls = $state(new Set());
  let blocking = $state({ mode: 'default', ipv4: null, ipv6: null });
  let loaded = $state({ rules: false, presets: false, blocking: false });
  let errors = $state({ rules: '', presets: '', blocking: '', lists: '' });

  // Presets tab
  let presetQuery = $state('');
  let presetCategory = $state('all');
  let installing = $state({});
  let installErrors = $state({});
  let installWarnings = $state({});
  let presetNotice = $state('');

  // Shortcut cards (Presets tab)
  let safeEnabled = $state(false);
  let safeLoaded = $state(false);
  let safeLoading = $state(true);
  let safeSaving = $state(false);
  let safetyError = $state('');
  let safetyNotice = $state('');
  let bulkBusy = $state(''); // 'parental' | 'security' | ''
  let bulkProgress = $state({ key: '', done: 0, total: 0, action: '' });
  let bulkErrors = $state({ parental: '', security: '' });
  let bulkWarnings = $state({ parental: '', security: '' });
  let bulkNotices = $state({ parental: '', security: '' });

  // Rules & Allowlist tabs
  let newBlockText = $state('');
  let addingBlock = $state(false);
  let blockError = $state('');
  let newAllowText = $state('');
  let addingAllow = $state(false);
  let allowError = $state('');
  let editId = $state(null);
  let editText = $state('');
  let ruleBusy = $state({});
  let ruleErrors = $state({});

  // Blocking mode tab
  let blockMode = $state('default');
  let blockIpv4 = $state('');
  let blockIpv6 = $state('');
  let savingBlocking = $state(false);
  let blockingError = $state('');
  let blockingSaved = $state('');

  const blockRules = $derived(rules.filter((r) => r.kind !== 'allow'));
  const allowRules = $derived(rules.filter((r) => r.kind === 'allow'));

  const presetCategories = $derived.by(() => {
    const counts = new Map();
    for (const p of presets) counts.set(p.category, (counts.get(p.category) ?? 0) + 1);
    return [...counts.entries()].map(([name, count]) => ({ name, count }));
  });

  const filteredPresets = $derived.by(() => {
    const q = presetQuery.trim().toLowerCase();
    return presets.filter((p) => {
      if (presetCategory !== 'all' && p.category !== presetCategory) return false;
      if (!q) return true;
      return `${p.name} ${p.description} ${p.category}`.toLowerCase().includes(q);
    });
  });

  const installedCount = $derived(presets.filter((p) => installedUrls.has(urlKey(p.url))).length);
  const adultPresets = $derived(presets.filter((p) => p.category === 'adult'));
  const securityPresets = $derived(presets.filter((p) => p.category === 'security'));
  const adultInstalled = $derived(
    adultPresets.filter((p) => installedUrls.has(urlKey(p.url))).length,
  );
  const securityInstalled = $derived(
    securityPresets.filter((p) => installedUrls.has(urlKey(p.url))).length,
  );
  const adultEnabled = $derived(
    adultPresets.filter((p) =>
      listRows.some((l) => urlKey(l.url) === urlKey(p.url) && l.enabled),
    ).length,
  );
  const securityEnabled = $derived(
    securityPresets.filter((p) =>
      listRows.some((l) => urlKey(l.url) === urlKey(p.url) && l.enabled),
    ).length,
  );
  const anyInstalling = $derived(Object.keys(installing).length > 0);
  const allowPreview = $derived(previewAllowEntry(newAllowText));
  const savedModeLabel = $derived(modeLabel(blocking.mode));
  const tabTabs = $derived(TABS.map((t) => ({ ...t, count: tabCount(t.id) })));

  function messageOf(error) {
    return (error && error.message) || 'Request failed.';
  }

  function modeLabel(mode) {
    return BLOCK_MODES.find((m) => m.value === mode)?.label ?? mode;
  }

  function categoryLabel(category) {
    const c = String(category ?? '');
    return c ? c.charAt(0).toUpperCase() + c.slice(1) : '';
  }

  function tabCount(id) {
    if (id === 'presets') return loaded.presets ? `${installedCount}/${presets.length}` : '';
    if (id === 'rules') return loaded.rules ? String(blockRules.length) : '';
    if (id === 'allow') return loaded.rules ? String(allowRules.length) : '';
    return '';
  }

  async function loadAll() {
    loading = true;
    const [rulesRes, presetsRes, blockingRes, listsRes] = await Promise.allSettled([
      apiFilters.rules(),
      apiFilters.presets(),
      apiFilters.blocking(),
      apiFilters.lists(),
    ]);

    if (rulesRes.status === 'fulfilled') {
      rules = rulesRes.value;
      loaded.rules = true;
      errors.rules = '';
    } else {
      errors.rules = messageOf(rulesRes.reason);
    }

    if (presetsRes.status === 'fulfilled') {
      presets = presetsRes.value;
      loaded.presets = true;
      errors.presets = '';
    } else {
      errors.presets = messageOf(presetsRes.reason);
    }

    if (blockingRes.status === 'fulfilled') {
      const view = blockingRes.value;
      blocking = view;
      blockMode = view.mode;
      blockIpv4 = view.ipv4 ?? '';
      blockIpv6 = view.ipv6 ?? '';
      loaded.blocking = true;
      errors.blocking = '';
    } else {
      errors.blocking = messageOf(blockingRes.reason);
    }

    if (listsRes.status === 'fulfilled') {
      listRows = listsRes.value;
      installedUrls = new Set(listsRes.value.map((l) => urlKey(l.url)));
      errors.lists = '';
    } else {
      errors.lists = messageOf(listsRes.reason);
    }

    loading = false;
    loadSafety();
  }

  onMount(() => {
    loadAll();
  });

  async function loadSafety() {
    safeLoading = true;
    safetyError = '';
    try {
      const res = await dnsApi.safety();
      safeEnabled = Boolean(res.safeSearchEnabled);
      safeLoaded = true;
    } catch (e) {
      safeLoaded = false;
      safetyError = messageOf(e);
    } finally {
      safeLoading = false;
    }
  }

  async function setSafeSearch(enabled) {
    if (safeSaving || !safeLoaded || safeEnabled === enabled) return;
    safeSaving = true;
    safetyError = '';
    safetyNotice = '';
    try {
      const res = await dnsApi.saveSafety(enabled);
      safeEnabled = Boolean(res.safeSearchEnabled);
      safetyNotice = safeEnabled ? 'Safe Search is on.' : 'Safe Search is off.';
    } catch (e) {
      safetyError = messageOf(e);
    } finally {
      safeSaving = false;
    }
  }

  function presetsForGroup(key) {
    return key === 'parental' ? adultPresets : securityPresets;
  }

  function listsForGroup(key) {
    const keys = new Set(presetsForGroup(key).map((p) => urlKey(p.url)));
    return listRows.filter((l) => keys.has(urlKey(l.url)));
  }

  function replaceListRow(updated, id, fallback) {
    listRows = listRows.map((l) =>
      l.id === id
        ? updated && updated.id !== undefined
          ? updated
          : { ...l, ...fallback }
        : l,
    );
  }

  function clearGroupMessages(key) {
    bulkErrors = { ...bulkErrors, [key]: '' };
    bulkWarnings = { ...bulkWarnings, [key]: '' };
    bulkNotices = { ...bulkNotices, [key]: '' };
    presetNotice = '';
  }

  function groupFailed(key, failures, verb) {
    if (failures.length === 0) return;
    bulkErrors = {
      ...bulkErrors,
      [key]: `Could not ${verb} ${failures.length} ${failures.length === 1 ? 'list' : 'lists'}: ${failures.join('; ')}`,
    };
  }

  async function turnOffGroup(key) {
    if (bulkBusy || anyInstalling) return;
    const groupPresets = presetsForGroup(key);
    const targets = listsForGroup(key).filter((l) => l.enabled);
    if (targets.length === 0) return;
    clearGroupMessages(key);
    bulkBusy = key;
    const total = targets.length;
    bulkProgress = { key, done: 0, total, action: 'off' };
    const failures = [];
    let disabled = 0;
    try {
      for (let i = 0; i < targets.length; i++) {
        const list = targets[i];
        bulkProgress = { key, done: i + 1, total, action: 'off' };
        const preset = groupPresets.find((p) => urlKey(p.url) === urlKey(list.url));
        try {
          const updated = await api.updateList(list.id, { enabled: false });
          replaceListRow(updated, list.id, { enabled: false });
          disabled++;
        } catch (e) {
          failures.push(`${preset?.name || list.url} (${messageOf(e)})`);
        }
      }
      await refreshLists();
      groupFailed(key, failures, 'turn off');
      if (disabled > 0) {
        bulkNotices = {
          ...bulkNotices,
          [key]: `Turned off ${disabled} of ${total} ${total === 1 ? 'list' : 'lists'}.`,
        };
      }
    } finally {
      bulkBusy = '';
      bulkProgress = { key: '', done: 0, total: 0, action: '' };
    }
  }

  async function installGroup(key) {
    if (bulkBusy || anyInstalling) return;
    const groupPresets = presetsForGroup(key);
    const toEnable = listsForGroup(key).filter((l) => !l.enabled);
    const missing = groupPresets.filter((p) => !isInstalled(p));
    const total = toEnable.length + missing.length;
    if (total === 0) return;
    clearGroupMessages(key);
    bulkBusy = key;
    bulkProgress = { key, done: 0, total, action: 'on' };
    const failures = [];
    const warnings = [];
    let enabled = 0;
    let added = 0;
    let done = 0;
    try {
      for (const list of toEnable) {
        done++;
        bulkProgress = { key, done, total, action: 'on' };
        const preset = groupPresets.find((p) => urlKey(p.url) === urlKey(list.url));
        try {
          const updated = await api.updateList(list.id, { enabled: true });
          replaceListRow(updated, list.id, { enabled: true });
          enabled++;
        } catch (e) {
          failures.push(`${preset?.name || list.url} (${messageOf(e)})`);
        }
      }
      for (const p of missing) {
        done++;
        bulkProgress = { key, done, total, action: 'on' };
        installing = { ...installing, [p.id]: true };
        installErrors = { ...installErrors, [p.id]: '' };
        installWarnings = { ...installWarnings, [p.id]: '' };
        try {
          const created = await apiFilters.installPreset(p);
          installedUrls = new Set([...installedUrls, urlKey(p.url)]);
          added++;
          if (created?.lastError) warnings.push(`${p.name}: ${created.lastError}`);
        } catch (e) {
          if (e?.status === 409) {
            installedUrls = new Set([...installedUrls, urlKey(p.url)]);
          } else {
            failures.push(`${p.name} (${messageOf(e)})`);
          }
        } finally {
          const next = { ...installing };
          delete next[p.id];
          installing = next;
        }
      }
      await refreshLists();
      groupFailed(key, failures, 'install');
      if (warnings.length) {
        bulkWarnings = {
          ...bulkWarnings,
          [key]: `Installed, but the first fetch reported an error: ${warnings.join('; ')}`,
        };
      }
      const parts = [];
      if (enabled > 0) parts.push(`enabled ${enabled}`);
      if (added > 0) parts.push(`installed ${added}`);
      if (parts.length > 0) {
        bulkNotices = {
          ...bulkNotices,
          [key]: `${parts.join(' and ')} of ${total} ${total === 1 ? 'list' : 'lists'}.`,
        };
      }
    } finally {
      bulkBusy = '';
      bulkProgress = { key: '', done: 0, total: 0, action: '' };
    }
  }

  function isInstalled(preset) {
    return installedUrls.has(urlKey(preset.url));
  }

  function clearPresetFilters() {
    presetQuery = '';
    presetCategory = 'all';
  }

  async function refreshLists() {
    try {
      const lists = await apiFilters.lists();
      listRows = lists;
      installedUrls = new Set(lists.map((l) => urlKey(l.url)));
      errors.lists = '';
    } catch (e) {
      errors.lists = messageOf(e);
    }
  }

  async function installPreset(preset) {
    if (installing[preset.id] || isInstalled(preset)) return;
    installErrors = { ...installErrors, [preset.id]: '' };
    installWarnings = { ...installWarnings, [preset.id]: '' };
    presetNotice = '';
    installing = { ...installing, [preset.id]: true };
    try {
      const created = await apiFilters.installPreset(preset);
      try {
        const lists = await apiFilters.lists();
        listRows = lists;
        installedUrls = new Set(lists.map((l) => urlKey(l.url)));
        errors.lists = '';
      } catch (e) {
        // The install succeeded; keep its URL marked even if the follow-up refresh failed.
        installedUrls = new Set([...installedUrls, urlKey(preset.url)]);
        errors.lists = messageOf(e);
      }
      presetNotice = `Installed "${preset.name}" into your blocklists.`;
      if (created?.lastError) {
        installWarnings = {
          ...installWarnings,
          [preset.id]: `Added, but the first fetch reported an error: ${created.lastError}`,
        };
      }
    } catch (e) {
      if (e?.status === 409) {
        installErrors = {
          ...installErrors,
          [preset.id]: 'Already installed — this preset is already in your blocklists.',
        };
        await refreshLists();
      } else {
        installErrors = { ...installErrors, [preset.id]: messageOf(e) };
      }
    } finally {
      const next = { ...installing };
      delete next[preset.id];
      installing = next;
    }
  }

  function setRuleError(id, message) {
    ruleErrors = { ...ruleErrors, [id]: message };
  }

  function setRuleBusy(id, state) {
    ruleBusy = { ...ruleBusy, [id]: state };
  }

  function replaceRule(id, rule) {
    rules = rules.map((r) => (r.id === id ? rule : r));
  }

  async function addBlockRule(event) {
    event.preventDefault();
    blockError = '';
    const text = newBlockText.trim();
    if (!text) {
      blockError = 'Enter a rule to block.';
      return;
    }
    if (text.startsWith('@@')) {
      blockError =
        'Rules starting with @@ are allow rules — add them from the Allowlist tab.';
      return;
    }
    addingBlock = true;
    try {
      const created = await apiFilters.addRule(text, true);
      rules = [...rules, created];
      newBlockText = '';
    } catch (e) {
      blockError = messageOf(e);
    } finally {
      addingBlock = false;
    }
  }

  async function addAllowRule(event) {
    event.preventDefault();
    allowError = '';
    const preview = previewAllowEntry(newAllowText);
    if (preview.error) {
      allowError = preview.error;
      return;
    }
    if (!preview.text) {
      allowError = 'Enter a domain or an @@ allow rule.';
      return;
    }
    addingAllow = true;
    try {
      const created = await apiFilters.addRule(preview.text, true);
      rules = [...rules, created];
      newAllowText = '';
    } catch (e) {
      allowError = messageOf(e);
    } finally {
      addingAllow = false;
    }
  }

  async function toggleRule(rule) {
    const next = !rule.enabled;
    setRuleError(rule.id, '');
    setRuleBusy(rule.id, 'toggle');
    // Optimistic flip; revert if the API rejects it.
    replaceRule(rule.id, { ...rule, enabled: next });
    try {
      const updated = await apiFilters.patchRule(rule.id, { enabled: next });
      replaceRule(rule.id, updated);
    } catch (e) {
      replaceRule(rule.id, rule);
      setRuleError(rule.id, messageOf(e));
    } finally {
      setRuleBusy(rule.id, '');
    }
  }

  function startEdit(rule) {
    editId = rule.id;
    editText = rule.text;
    setRuleError(rule.id, '');
  }

  function cancelEdit() {
    if (editId !== null) setRuleError(editId, '');
    editId = null;
    editText = '';
  }

  function onEditKey(event, rule) {
    if (event.key === 'Enter') {
      event.preventDefault();
      saveEdit(rule);
    } else if (event.key === 'Escape') {
      event.preventDefault();
      cancelEdit();
    }
  }

  async function saveEdit(rule) {
    const text = editText.trim();
    if (!text) {
      setRuleError(rule.id, 'Rule text is required.');
      return;
    }
    const kind = rule.kind === 'allow' ? 'allow' : 'block';
    if (kind === 'block' && text.startsWith('@@')) {
      setRuleError(rule.id, 'Use the Allowlist tab to turn a rule into an @@ allow rule.');
      return;
    }
    if (kind === 'allow' && !text.startsWith('@@')) {
      setRuleError(rule.id, 'Allow rules must start with @@. Keep the @@ prefix, or delete the rule.');
      return;
    }
    setRuleError(rule.id, '');
    setRuleBusy(rule.id, 'save');
    try {
      const updated = await apiFilters.patchRule(rule.id, { text });
      replaceRule(rule.id, updated);
      editId = null;
      editText = '';
    } catch (e) {
      setRuleError(rule.id, messageOf(e));
    } finally {
      setRuleBusy(rule.id, '');
    }
  }

  async function deleteRule(rule) {
    if (!confirm(`Delete rule "${rule.text}"?`)) return;
    setRuleError(rule.id, '');
    setRuleBusy(rule.id, 'delete');
    try {
      await apiFilters.deleteRule(rule.id);
      rules = rules.filter((r) => r.id !== rule.id);
      if (editId === rule.id) {
        editId = null;
        editText = '';
      }
    } catch (e) {
      setRuleError(rule.id, messageOf(e));
    } finally {
      setRuleBusy(rule.id, '');
    }
  }

  function clearBlockingMessages() {
    blockingError = '';
    blockingSaved = '';
  }

  function chooseMode(mode) {
    blockMode = mode;
    clearBlockingMessages();
    if (mode === 'custom') {
      if (!blockIpv4.trim()) blockIpv4 = '0.0.0.0';
      if (!blockIpv6.trim()) blockIpv6 = '::';
    }
  }

  async function saveBlocking(event) {
    event.preventDefault();
    clearBlockingMessages();
    const payload = buildBlockingPayload(blockMode, blockIpv4, blockIpv6);
    savingBlocking = true;
    try {
      const view = await apiFilters.saveBlocking(payload);
      blocking = view;
      blockMode = view.mode;
      blockIpv4 = view.ipv4 ?? '';
      blockIpv6 = view.ipv6 ?? '';
      loaded.blocking = true;
      errors.blocking = '';
      blockingSaved =
        view.mode === 'custom'
          ? `Blocking mode saved: Custom (${view.ipv4} / ${view.ipv6}).`
          : `Blocking mode saved: ${modeLabel(view.mode)}.`;
    } catch (e) {
      blockingError = messageOf(e);
    } finally {
      savingBlocking = false;
    }
  }
</script>

{#snippet ruleList(items, emptyText)}
  {#if items.length === 0}
    <p class="empty">{emptyText}</p>
  {:else}
    <ul class="rule-list">
      {#each items as rule (rule.id)}
        {@const busy = ruleBusy[rule.id] || ''}
        {@const editing = editId === rule.id}
        {@const isAllow = rule.kind === 'allow'}
        <li class="rule-row" class:is-off={!rule.enabled} class:is-editing={editing}>
          <Switch
            checked={rule.enabled}
            label={`${rule.enabled ? 'Disable' : 'Enable'} ${isAllow ? 'allow' : 'block'} rule ${rule.text}`}
            busy={busy === 'toggle'}
            disabled={Boolean(busy) || editing}
            onchange={() => toggleRule(rule)}
          />
          {#if editing}
            <input
              type="text"
              class="rule-edit-input"
              aria-label={`Edit ${isAllow ? 'allow' : 'block'} rule text`}
              spellcheck="false"
              autocomplete="off"
              bind:value={editText}
              disabled={busy === 'save'}
              onkeydown={(event) => onEditKey(event, rule)}
            />
          {:else}
            <div class="rule-main">
              <span class="rule-text mono break">{rule.text}</span>
              <span class="badge {isAllow ? 'badge-allowed' : 'badge-blocked'}">
                {isAllow ? 'Allow' : 'Block'}
              </span>
            </div>
          {/if}
          <div class="rule-actions">
            {#if editing}
              <button
                type="button"
                class="btn btn-sm btn-icon btn-primary"
                disabled={Boolean(busy)}
                title="Save rule"
                aria-label={`Save ${isAllow ? 'allow' : 'block'} rule ${rule.text}`}
                onclick={() => saveEdit(rule)}
              >
                <Icon
                  name={busy === 'save' ? 'refresh' : 'check'}
                  size={14}
                  class={busy === 'save' ? 'spin' : ''}
                />
              </button>
              <button
                type="button"
                class="btn btn-sm btn-icon"
                disabled={busy === 'save'}
                title="Cancel"
                aria-label="Cancel editing rule"
                onclick={cancelEdit}
              >
                <Icon name="x" size={14} />
              </button>
            {:else}
              <button
                type="button"
                class="btn btn-sm btn-icon"
                disabled={Boolean(busy)}
                title="Edit rule"
                aria-label={`Edit ${isAllow ? 'allow' : 'block'} rule ${rule.text}`}
                onclick={() => startEdit(rule)}
              >
                <Icon name="edit" size={14} />
              </button>
              <button
                type="button"
                class="btn btn-sm btn-icon btn-danger"
                disabled={Boolean(busy)}
                title="Delete rule"
                aria-label={`Delete ${isAllow ? 'allow' : 'block'} rule ${rule.text}`}
                onclick={() => deleteRule(rule)}
              >
                <Icon name="trash" size={14} />
              </button>
            {/if}
          </div>
          {#if ruleErrors[rule.id]}
            <div class="alert alert-error small rule-error" role="alert">
              <Icon name="alert" size={14} />
              <span class="break">{ruleErrors[rule.id]}</span>
            </div>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
{/snippet}

<div class="stack">
  <PageHeader title={meta.title} subtitle={meta.subtitle}>
    {#snippet actions()}
      <button type="button" class="btn" onclick={loadAll} disabled={loading}>
        <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
        {loading ? 'Refreshing…' : 'Refresh'}
      </button>
    {/snippet}
  </PageHeader>

  <SegTabs
    tabs={tabTabs}
    active={tab}
    onselect={(id) => (tab = id)}
    ariaLabel="Filter sections"
    idPrefix="filters-tab"
    panelPrefix="filters-panel"
    class="filters-tabs"
  />

  {#if tab === 'presets'}
    <div
      class="stack"
      role="tabpanel"
      id="filters-panel-presets"
      aria-labelledby="filters-tab-presets"
    >
      {#if loading && !loaded.presets}
        <section class="card">
          <p class="loading" aria-live="polite">Loading presets…</p>
        </section>
      {:else if !loaded.presets}
        <section class="card">
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>Could not load presets: {errors.presets || 'Unknown error'}</span>
          </div>
          <div class="row retry-row">
            <button type="button" class="btn" onclick={loadAll} disabled={loading}>
              <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
              Retry
            </button>
          </div>
        </section>
      {:else}
        <div class="shortcut-grid">
          <article
            class="card shortcut-card"
            class:is-complete={adultPresets.length > 0 &&
              adultInstalled === adultPresets.length &&
              adultEnabled === adultPresets.length}
          >
            <div class="shortcut-head">
              <span class="shortcut-icon" aria-hidden="true"><Icon name="shield" size={20} /></span>
              <div class="shortcut-title-wrap">
                <h2>Parental control</h2>
                {#if adultPresets.length > 0 && adultInstalled === adultPresets.length && adultEnabled === adultPresets.length}
                  <span class="badge badge-allowed"><Icon name="check" size={12} /> On</span>
                {:else if adultPresets.length > 0 && adultInstalled === adultPresets.length}
                  <span class="badge badge-muted">{adultEnabled} of {adultPresets.length} on</span>
                {:else}
                  <span class="badge badge-muted">{adultInstalled} of {adultPresets.length} installed</span>
                {/if}
              </div>
            </div>
            <p class="small muted shortcut-desc">
              Block adult content across your network with one click.
            </p>
            <button
              type="button"
              class="btn btn-sm shortcut-btn"
              disabled={adultPresets.length === 0 || bulkBusy !== '' || anyInstalling}
              aria-busy={bulkBusy === 'parental' ? 'true' : 'false'}
              onclick={() => (adultEnabled > 0 ? turnOffGroup('parental') : installGroup('parental'))}
            >
              {#if adultPresets.length === 0}
                <Icon name="ban" size={15} /> No adult lists available
              {:else if bulkBusy === 'parental' && bulkProgress.key === 'parental'}
                <Icon name="refresh" size={15} class="spin" />
                {bulkProgress.action === 'off' ? 'Turning off' : 'Updating'} {bulkProgress.done} of {bulkProgress.total}…
              {:else if adultEnabled > 0}
                <Icon name="ban" size={15} /> Turn off parental control
              {:else if adultInstalled === adultPresets.length}
                <Icon name="shield" size={15} /> Turn on all adult lists
              {:else}
                <Icon name="plus" size={15} /> Install all adult lists
              {/if}
            </button>
            {#if bulkErrors.parental}
              <div class="alert alert-error small" role="alert">
                <Icon name="alert" size={14} />
                <span class="break">{bulkErrors.parental}</span>
              </div>
            {/if}
            {#if bulkWarnings.parental}
              <div class="alert alert-info small" role="status">
                <Icon name="info" size={14} />
                <span class="break">{bulkWarnings.parental}</span>
              </div>
            {/if}
            {#if bulkNotices.parental}
              <div class="alert alert-ok small" role="status">
                <Icon name="check" size={14} />
                <span class="break">{bulkNotices.parental}</span>
              </div>
            {/if}

            <div class="safe-row">
              <div class="safe-copy">
                <span class="safe-title">
                  Safe Search
                  {#if safeLoaded}
                    <span class="badge {safeEnabled ? 'badge-allowed' : 'badge-offline'}">
                      {safeEnabled ? 'On' : 'Off'}
                    </span>
                  {/if}
                </span>
                <p class="small muted safe-desc">
                  Force strict content filtering on search engines and YouTube for every client.
                </p>
              </div>
              <div class="safe-action">
                {#if safeLoading && !safeLoaded}
                  <span class="small muted" aria-live="polite">Loading…</span>
                {:else if !safeLoaded}
                  <button type="button" class="btn btn-sm" onclick={loadSafety} disabled={safeLoading}>
                    <Icon name="refresh" size={14} class={safeLoading ? 'spin' : ''} /> Retry
                  </button>
                {:else if safeEnabled}
                  <button
                    type="button"
                    class="btn btn-sm"
                    disabled={safeSaving}
                    aria-busy={safeSaving ? 'true' : 'false'}
                    onclick={() => setSafeSearch(false)}
                  >
                    <Icon
                      name={safeSaving ? 'refresh' : 'ban'}
                      size={14}
                      class={safeSaving ? 'spin' : ''}
                    />
                    {safeSaving ? 'Turning off…' : 'Turn off Safe Search'}
                  </button>
                {:else}
                  <button
                    type="button"
                    class="btn btn-sm"
                    disabled={safeSaving}
                    aria-busy={safeSaving ? 'true' : 'false'}
                    onclick={() => setSafeSearch(true)}
                  >
                    <Icon
                      name={safeSaving ? 'refresh' : 'shield'}
                      size={14}
                      class={safeSaving ? 'spin' : ''}
                    />
                    {safeSaving ? 'Turning on…' : 'Turn on Safe Search'}
                  </button>
                {/if}
              </div>
            </div>
            {#if safetyError}
              <div class="alert alert-error small" role="alert">
                <Icon name="alert" size={14} />
                <span class="break">{safetyError}</span>
              </div>
            {/if}
            {#if safetyNotice}
              <div class="alert alert-ok small" role="status">
                <Icon name="check" size={14} />
                <span class="break">{safetyNotice}</span>
              </div>
            {/if}
          </article>

          <article
            class="card shortcut-card"
            class:is-complete={securityPresets.length > 0 &&
              securityInstalled === securityPresets.length &&
              securityEnabled === securityPresets.length}
          >
            <div class="shortcut-head">
              <span class="shortcut-icon shortcut-icon-danger" aria-hidden="true">
                <Icon name="ban" size={20} />
              </span>
              <div class="shortcut-title-wrap">
                <h2>Safe Browsing</h2>
                {#if securityPresets.length > 0 && securityInstalled === securityPresets.length && securityEnabled === securityPresets.length}
                  <span class="badge badge-allowed"><Icon name="check" size={12} /> On</span>
                {:else if securityPresets.length > 0 && securityInstalled === securityPresets.length}
                  <span class="badge badge-muted">{securityEnabled} of {securityPresets.length} on</span>
                {:else}
                  <span class="badge badge-muted">{securityInstalled} of {securityPresets.length} installed</span>
                {/if}
              </div>
            </div>
            <p class="small muted shortcut-desc">
              Block malware, phishing and scam domains using curated security lists.
            </p>
            <button
              type="button"
              class="btn btn-sm shortcut-btn"
              disabled={securityPresets.length === 0 || bulkBusy !== '' || anyInstalling}
              aria-busy={bulkBusy === 'security' ? 'true' : 'false'}
              onclick={() => (securityEnabled > 0 ? turnOffGroup('security') : installGroup('security'))}
            >
              {#if securityPresets.length === 0}
                <Icon name="ban" size={15} /> No security lists available
              {:else if bulkBusy === 'security' && bulkProgress.key === 'security'}
                <Icon name="refresh" size={15} class="spin" />
                {bulkProgress.action === 'off' ? 'Turning off' : 'Updating'} {bulkProgress.done} of {bulkProgress.total}…
              {:else if securityEnabled > 0}
                <Icon name="ban" size={15} /> Turn off Safe Browsing
              {:else if securityInstalled === securityPresets.length}
                <Icon name="shield" size={15} /> Turn on all security lists
              {:else}
                <Icon name="plus" size={15} /> Install all security lists
              {/if}
            </button>
            {#if bulkErrors.security}
              <div class="alert alert-error small" role="alert">
                <Icon name="alert" size={14} />
                <span class="break">{bulkErrors.security}</span>
              </div>
            {/if}
            {#if bulkWarnings.security}
              <div class="alert alert-info small" role="status">
                <Icon name="info" size={14} />
                <span class="break">{bulkWarnings.security}</span>
              </div>
            {/if}
            {#if bulkNotices.security}
              <div class="alert alert-ok small" role="status">
                <Icon name="check" size={14} />
                <span class="break">{bulkNotices.security}</span>
              </div>
            {/if}
          </article>
        </div>

        <section class="card presets-panel">
          <div class="card-head presets-head">
            <div>
              <h2>Preset blocklists</h2>
              <p class="small muted">Curated public lists you can add with one click.</p>
            </div>
            <span class="small muted">
              {installedCount} of {presets.length} installed
            </span>
          </div>

          <div class="presets-toolbar">
            <div class="search-field">
              <Icon name="search" size={16} />
              <input
                type="search"
                placeholder="Search presets by name, category or description…"
                aria-label="Search presets"
                bind:value={presetQuery}
              />
            </div>
            <div class="cat-chips" role="group" aria-label="Filter presets by category">
              <button
                type="button"
                class="cat-chip"
                aria-pressed={presetCategory === 'all'}
                onclick={() => (presetCategory = 'all')}
              >
                All <span class="cat-count">{presets.length}</span>
              </button>
              {#each presetCategories as c (c.name)}
                <button
                  type="button"
                  class="cat-chip"
                  aria-pressed={presetCategory === c.name}
                  onclick={() => (presetCategory = c.name)}
                >
                  {categoryLabel(c.name)} <span class="cat-count">{c.count}</span>
                </button>
              {/each}
            </div>
          </div>

          {#if errors.presets}
            <div class="alert alert-error" role="alert">
              <Icon name="alert" size={16} />
              <span>Could not refresh presets: {errors.presets}</span>
            </div>
          {/if}
          {#if errors.lists}
            <div class="alert alert-error" role="alert">
              <Icon name="alert" size={16} />
              <span>Could not check installed lists: {errors.lists}</span>
            </div>
          {/if}
          {#if presetNotice}
            <div class="alert alert-ok" role="status">
              <Icon name="check" size={16} />
              <span class="break">{presetNotice}</span>
            </div>
          {/if}

          {#if filteredPresets.length === 0}
            <div class="empty">
              <p>
                {presets.length === 0
                  ? 'No presets are available in this build.'
                  : 'No presets match your search or category filter.'}
              </p>
              {#if presets.length > 0}
                <button type="button" class="btn btn-sm" onclick={clearPresetFilters}>
                  Clear filters
                </button>
              {/if}
            </div>
          {:else}
            <div class="preset-grid">
              {#each filteredPresets as p (p.id)}
                {@const installed = isInstalled(p)}
                {@const busy = Boolean(installing[p.id])}
                <article class="preset-card" class:is-installed={installed}>
                  <div class="preset-top">
                    <span class="chip">{categoryLabel(p.category)}</span>
                    <span class="small muted preset-format">{p.format}</span>
                  </div>
                  <h3 class="preset-name break">{p.name}</h3>
                  <p class="preset-desc small muted break">{p.description}</p>
                  <div class="preset-foot">
                    {#if installed}
                      <button
                        type="button"
                        class="btn btn-sm preset-btn is-installed"
                        disabled
                        aria-label={`${p.name} is installed`}
                      >
                        <Icon name="check" size={14} />
                        Installed
                      </button>
                    {:else}
                      <button
                        type="button"
                        class="btn btn-sm preset-btn"
                        disabled={busy}
                        aria-busy={busy ? 'true' : 'false'}
                        aria-label={`Add preset ${p.name}`}
                        onclick={() => installPreset(p)}
                      >
                        <Icon
                          name={busy ? 'refresh' : 'plus'}
                          size={14}
                          class={busy ? 'spin' : ''}
                        />
                        {busy ? 'Adding…' : 'Add'}
                      </button>
                    {/if}
                  </div>
                  {#if installErrors[p.id]}
                    <div class="alert alert-error small" role="alert">
                      <Icon name="alert" size={14} />
                      <span class="break">{installErrors[p.id]}</span>
                    </div>
                  {/if}
                  {#if installWarnings[p.id]}
                    <div class="alert alert-info small" role="status">
                      <Icon name="info" size={14} />
                      <span class="break">{installWarnings[p.id]}</span>
                    </div>
                  {/if}
                </article>
              {/each}
            </div>
          {/if}
        </section>
      {/if}
    </div>
  {:else if tab === 'rules'}
    <div
      class="stack"
      role="tabpanel"
      id="filters-panel-rules"
      aria-labelledby="filters-tab-rules"
    >
      {#if loading && !loaded.rules}
        <section class="card">
          <p class="loading" aria-live="polite">Loading rules…</p>
        </section>
      {:else if !loaded.rules}
        <section class="card">
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>Could not load rules: {errors.rules || 'Unknown error'}</span>
          </div>
          <div class="row retry-row">
            <button type="button" class="btn" onclick={loadAll} disabled={loading}>
              <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
              Retry
            </button>
          </div>
        </section>
      {:else}
        {#if errors.rules}
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>Could not refresh rules: {errors.rules}</span>
          </div>
        {/if}
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Add custom block rule</h2>
              <p class="small muted">
                Block matching DNS queries. Use the Allowlist tab for <code>@@</code> exceptions.
              </p>
            </div>
          </div>
          <form class="rule-add" onsubmit={addBlockRule}>
            <label class="field grow">
              <span>Rule</span>
              <input
                type="text"
                class="mono-input"
                name="blockRule"
                placeholder="||ads.example^"
                spellcheck="false"
                autocomplete="off"
                bind:value={newBlockText}
                disabled={addingBlock}
              />
            </label>
            <button type="submit" class="btn btn-primary" disabled={addingBlock}>
              <Icon
                name={addingBlock ? 'refresh' : 'plus'}
                size={15}
                class={addingBlock ? 'spin' : ''}
              />
              {addingBlock ? 'Adding…' : 'Add rule'}
            </button>
          </form>
          {#if blockError}
            <div class="alert alert-error form-alert" role="alert">
              <Icon name="alert" size={16} />
              <span class="break">{blockError}</span>
            </div>
          {/if}
          <div class="syntax">
            <p class="syntax-title">Syntax &amp; examples</p>
            <ul class="syntax-list">
              <li><code>||ads.example^</code><span>Domain and subdomains</span></li>
              <li><code>ads.example</code><span>Exact domain</span></li>
              <li><code>/ads[0-9]+\.example/</code><span>Regular expression</span></li>
              <li><code>||ads.example^$important</code><span>Beats allow rules</span></li>
              <li><code>||ads.example^$dnstype=AAAA</code><span>Only matching DNS types</span></li>
              <li>
                <code>||ads.example^$client=192.168.1.20</code>
                <span>Only for a client IP or CIDR</span>
              </li>
              <li>
                <code>||ads.example^$denyallow=example.com</code>
                <span>Except listed domains</span>
              </li>
              <li><code>||ads.example^$badfilter</code><span>Cancels a matching rule</span></li>
            </ul>
          </div>
        </section>
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Block rules</h2>
              <p class="small muted">
                Custom blocks take effect immediately and take priority over blocklists.
              </p>
            </div>
            <span class="small muted">
              {blockRules.length} {blockRules.length === 1 ? 'rule' : 'rules'}
            </span>
          </div>
          {@render ruleList(blockRules, 'No custom block rules yet. Add one above to start blocking.')}
        </section>
      {/if}
    </div>
  {:else if tab === 'allow'}
    <div
      class="stack"
      role="tabpanel"
      id="filters-panel-allow"
      aria-labelledby="filters-tab-allow"
    >
      {#if loading && !loaded.rules}
        <section class="card">
          <p class="loading" aria-live="polite">Loading rules…</p>
        </section>
      {:else if !loaded.rules}
        <section class="card">
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>Could not load rules: {errors.rules || 'Unknown error'}</span>
          </div>
          <div class="row retry-row">
            <button type="button" class="btn" onclick={loadAll} disabled={loading}>
              <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
              Retry
            </button>
          </div>
        </section>
      {:else}
        {#if errors.rules}
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>Could not refresh rules: {errors.rules}</span>
          </div>
        {/if}
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Allow a domain</h2>
              <p class="small muted">
                Allow rules start with <code>@@</code> and win over ordinary block rules.
              </p>
            </div>
          </div>
          <form class="rule-add" onsubmit={addAllowRule}>
            <label class="field grow">
              <span>Domain or @@ rule</span>
              <input
                type="text"
                class="mono-input"
                name="allowRule"
                placeholder="example.com or @@||example.com^"
                spellcheck="false"
                autocomplete="off"
                bind:value={newAllowText}
                disabled={addingAllow}
              />
            </label>
            <button type="submit" class="btn btn-primary" disabled={addingAllow}>
              <Icon
                name={addingAllow ? 'refresh' : 'plus'}
                size={15}
                class={addingAllow ? 'spin' : ''}
              />
              {addingAllow ? 'Adding…' : 'Add allow rule'}
            </button>
          </form>
          {#if allowError}
            <div class="alert alert-error form-alert" role="alert">
              <Icon name="alert" size={16} />
              <span class="break">{allowError}</span>
            </div>
          {/if}
          <div class="allow-help">
            {#if allowPreview.error}
              <p class="small allow-preview is-error">{allowPreview.error}</p>
            {:else if allowPreview.text}
              <p class="small allow-preview">
                Will be saved as <code class="break">{allowPreview.text}</code>
                <span class="muted">
                  — {allowPreview.wrapped ? 'wrapped as an allow rule' : 'full allow rule kept as typed'}.
                </span>
              </p>
            {:else}
              <p class="small muted">
                Enter a domain like <code>example.com</code> or <code>||example.com^</code>; it is
                saved as <code>@@||example.com^</code>. Full <code>@@</code> rules (for example
                <code>@@||example.com^$client=192.168.1.20</code>) are kept as typed.
              </p>
            {/if}
          </div>
        </section>
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Allowlist</h2>
              <p class="small muted">
                Allowed domains beat ordinary blocks and blocklists, but not <code>$important</code>
                blocks.
              </p>
            </div>
            <span class="small muted">
              {allowRules.length} {allowRules.length === 1 ? 'rule' : 'rules'}
            </span>
          </div>
          {@render ruleList(allowRules, 'No allowed domains yet. Add a domain above to exempt it from blocking.')}
        </section>
      {/if}
    </div>
  {:else}
    <div
      class="stack"
      role="tabpanel"
      id="filters-panel-blocking"
      aria-labelledby="filters-tab-blocking"
    >
      {#if loading && !loaded.blocking}
        <section class="card">
          <p class="loading" aria-live="polite">Loading blocking mode…</p>
        </section>
      {:else if !loaded.blocking}
        <section class="card">
          <div class="alert alert-error" role="alert">
            <Icon name="alert" size={16} />
            <span>Could not load blocking mode: {errors.blocking || 'Unknown error'}</span>
          </div>
          <div class="row retry-row">
            <button type="button" class="btn" onclick={loadAll} disabled={loading}>
              <Icon name="refresh" size={15} class={loading ? 'spin' : ''} />
              Retry
            </button>
          </div>
        </section>
      {:else}
        <section class="card">
          <div class="card-head blocking-head">
            <div>
              <h2>Blocking mode</h2>
              <p class="small muted">
                Choose how Ferrous answers blocked DNS queries. Changes apply live.
              </p>
            </div>
            <div class="active-mode" aria-live="polite">
              <span class="stat-label">Active saved mode</span>
              <span class="badge badge-allowed active-badge">
                Active: {savedModeLabel}{#if blocking.mode === 'custom' && blocking.ipv4 && blocking.ipv6}
                  <span class="mono active-ips">({blocking.ipv4} · {blocking.ipv6})</span>{/if}
              </span>
            </div>
          </div>
          {#if errors.blocking}
            <div class="alert alert-error form-alert" role="alert">
              <Icon name="alert" size={16} />
              <span>Last refresh failed: {errors.blocking}</span>
            </div>
          {/if}
          <form class="stack blocking-form" onsubmit={saveBlocking}>
            <fieldset class="mode-fieldset" disabled={savingBlocking}>
              <legend class="sr-only">Blocking mode</legend>
              <div class="mode-grid">
                {#each BLOCK_MODES as m (m.value)}
                  {@const selected = blockMode === m.value}
                  <label class="mode-card" class:is-selected={selected}>
                    <input
                      type="radio"
                      name="blocking-mode"
                      value={m.value}
                      checked={selected}
                      onchange={() => chooseMode(m.value)}
                    />
                    <span class="mode-copy">
                      <span class="mode-title">
                        {m.label}
                        {#if blocking.mode === m.value}
                          <span class="badge badge-allowed mode-saved">Active</span>
                        {/if}
                      </span>
                      <span class="mode-desc small muted">{m.desc}</span>
                    </span>
                  </label>
                {/each}
              </div>
            </fieldset>
            {#if blockMode === 'custom'}
              <div class="custom-ips">
                <label class="field">
                  <span>IPv4 address</span>
                  <input
                    type="text"
                    class="mono-input"
                    name="ipv4"
                    placeholder="0.0.0.0"
                    spellcheck="false"
                    autocomplete="off"
                    bind:value={blockIpv4}
                    disabled={savingBlocking}
                    oninput={clearBlockingMessages}
                  />
                </label>
                <label class="field">
                  <span>IPv6 address</span>
                  <input
                    type="text"
                    class="mono-input"
                    name="ipv6"
                    placeholder="::"
                    spellcheck="false"
                    autocomplete="off"
                    bind:value={blockIpv6}
                    disabled={savingBlocking}
                    oninput={clearBlockingMessages}
                  />
                </label>
                <p class="small muted custom-hint">
                  Both addresses are required. Blocked A queries receive the IPv4 answer and AAAA
                  queries receive the IPv6 answer.
                </p>
              </div>
            {/if}
            {#if blockingError}
              <div class="alert alert-error" role="alert">
                <Icon name="alert" size={16} />
                <span class="break">{blockingError}</span>
              </div>
            {/if}
            {#if blockingSaved}
              <div class="alert alert-ok" role="status">
                <Icon name="check" size={16} />
                <span class="break">{blockingSaved}</span>
              </div>
            {/if}
            <div class="row spread blocking-actions">
              <p class="small muted">
                Default answers with 0.0.0.0 and ::. Custom uses your own addresses.
              </p>
              <button type="submit" class="btn btn-primary" disabled={savingBlocking}>
                <Icon
                  name={savingBlocking ? 'refresh' : 'check'}
                  size={15}
                  class={savingBlocking ? 'spin' : ''}
                />
                {savingBlocking ? 'Saving…' : 'Save blocking mode'}
              </button>
            </div>
          </form>
        </section>
      {/if}
    </div>
  {/if}
</div>

<style>
  .card-head p {
    margin-top: 0.18rem;
    line-height: 1.45;
  }

  .retry-row {
    margin-top: 0.75rem;
  }

  .presets-head {
    margin-bottom: 0;
  }

  .presets-panel {
    display: flex;
    flex-direction: column;
    gap: 0.85rem;
  }

  .presets-toolbar {
    display: flex;
    flex-direction: column;
    gap: 0.65rem;
  }

  .presets-toolbar .search-field {
    flex: 1 1 auto;
    width: 100%;
  }

  .preset-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 16.5rem), 1fr));
    gap: 0.75rem;
  }

  .preset-card {
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
    min-width: 0;
    padding: 0.85rem 0.9rem 0.9rem;
    background: var(--field-bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: var(--shadow-xs);
    transition:
      border-color 0.14s ease,
      box-shadow 0.14s ease;
  }

  .preset-card:hover {
    border-color: var(--border-strong);
    box-shadow: var(--shadow-sm);
  }

  .preset-card.is-installed {
    border-color: color-mix(in srgb, var(--ok) 34%, var(--border));
    background: linear-gradient(
      160deg,
      color-mix(in srgb, var(--ok-soft) 45%, var(--field-bg)),
      var(--field-bg) 65%
    );
  }

  .preset-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
  }

  .preset-format {
    font-size: 0.72rem;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }

  .preset-name {
    font-size: 0.95rem;
    line-height: 1.3;
  }

  .preset-desc {
    flex: 1 1 auto;
    line-height: 1.45;
    font-weight: 450;
  }

  .preset-foot {
    display: flex;
    margin-top: 0.25rem;
  }

  .preset-btn {
    min-width: 6.4rem;
  }

  .preset-btn.is-installed:disabled {
    opacity: 1;
    color: var(--ok);
    background: var(--ok-soft);
    border-color: color-mix(in srgb, var(--ok) 30%, var(--border));
    box-shadow: none;
  }

  .preset-card .alert {
    margin-top: 0.15rem;
  }

  .rule-add {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 0.65rem;
  }

  .rule-add .field {
    flex: 1 1 16rem;
  }

  .rule-add > .btn {
    min-width: 7.5rem;
  }

  .mono-input {
    font-family: var(--mono);
  }

  .form-alert {
    margin-top: 0.7rem;
  }

  .syntax {
    margin-top: 0.85rem;
    padding: 0.7rem 0.8rem;
    background: var(--surface-2);
    border: 1px solid var(--border-soft);
    border-radius: 11px;
  }

  .syntax-title {
    margin-bottom: 0.45rem;
    font-size: 0.68rem;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.085em;
    color: var(--muted);
  }

  .syntax-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.35rem 0.9rem;
  }

  .syntax-list li {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 0.12rem 0.4rem;
    min-width: 0;
    font-size: 0.78rem;
    line-height: 1.45;
    color: var(--muted);
  }

  .syntax-list code {
    max-width: 100%;
    overflow-wrap: anywhere;
    color: var(--text);
  }

  .allow-help {
    margin-top: 0.7rem;
    padding: 0.6rem 0.75rem;
    background: var(--surface-2);
    border: 1px solid var(--border-soft);
    border-radius: 11px;
    line-height: 1.5;
  }

  .allow-preview {
    color: var(--text-2);
  }

  .allow-preview.is-error {
    color: var(--danger);
  }

  .rule-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
  }

  .rule-row {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    grid-template-areas: 'switch main actions';
    align-items: center;
    gap: 0.45rem 0.7rem;
    padding: 0.55rem 0.65rem;
    background: var(--field-bg);
    border: 1px solid var(--border-soft);
    border-radius: 11px;
    transition:
      border-color 0.14s ease,
      background-color 0.14s ease;
  }

  .rule-row:hover {
    border-color: var(--border);
  }

  .rule-row > :global(.switch) {
    grid-area: switch;
  }

  .rule-row.is-off {
    background: color-mix(in srgb, var(--surface-2) 55%, var(--field-bg));
  }

  .rule-row.is-off .rule-text {
    color: var(--muted);
  }

  .rule-row.is-editing {
    border-color: color-mix(in srgb, var(--accent) 38%, var(--border));
  }

  .rule-main {
    grid-area: main;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.3rem 0.5rem;
    min-width: 0;
  }

  .rule-text {
    flex: 1 1 auto;
    min-width: 0;
    font-family: var(--mono);
    font-size: 0.82rem;
    line-height: 1.45;
    color: var(--text);
    overflow-wrap: anywhere;
    word-break: break-word;
    white-space: pre-wrap;
  }

  .rule-edit-input {
    grid-area: main;
    width: 100%;
    min-width: 0;
    font-family: var(--mono);
  }

  .rule-actions {
    grid-area: actions;
    display: flex;
    align-items: center;
    gap: 0.3rem;
  }

  .rule-error {
    grid-column: 1 / -1;
    margin: 0;
  }

  .blocking-head {
    align-items: flex-start;
  }

  .active-mode {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 0.25rem;
    text-align: right;
  }

  .active-badge {
    white-space: normal;
    text-align: left;
  }

  .active-ips {
    font-size: 0.72rem;
    font-weight: 550;
  }

  .blocking-form {
    gap: 0.85rem;
  }

  .mode-fieldset {
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;
  }

  .mode-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.6rem;
  }

  .mode-card {
    display: flex;
    align-items: flex-start;
    gap: 0.55rem;
    min-width: 0;
    padding: 0.7rem 0.8rem;
    background: var(--field-bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    cursor: pointer;
    transition:
      border-color 0.14s ease,
      background-color 0.14s ease,
      box-shadow 0.14s ease;
  }

  .mode-card:hover {
    border-color: var(--border-strong);
    background: var(--surface);
  }

  .mode-card.is-selected {
    border-color: color-mix(in srgb, var(--accent) 52%, var(--border));
    background: color-mix(in srgb, var(--accent-soft) 55%, var(--surface));
    box-shadow:
      0 0 0 1px color-mix(in srgb, var(--accent) 26%, transparent),
      var(--shadow-xs);
  }

  .mode-card input {
    margin-top: 0.14rem;
  }

  .mode-card input:focus-visible {
    outline: none;
  }

  .mode-card:has(input:focus-visible) {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .mode-card:has(input:disabled) {
    opacity: 0.65;
    cursor: not-allowed;
  }

  .mode-copy {
    display: flex;
    flex-direction: column;
    gap: 0.12rem;
    min-width: 0;
  }

  .mode-title {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.9rem;
    font-weight: 650;
    line-height: 1.3;
    color: var(--text);
  }

  .mode-card.is-selected .mode-title {
    color: var(--accent-ink);
  }

  .mode-saved {
    padding: 0.02rem 0.42rem;
    font-size: 0.62rem;
  }

  .mode-desc {
    font-weight: 450;
    line-height: 1.42;
  }

  .custom-ips {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.65rem;
  }

  .custom-hint {
    grid-column: 1 / -1;
    line-height: 1.45;
  }

  .blocking-actions {
    align-items: center;
  }


  .shortcut-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.85rem;
  }

  .shortcut-card {
    display: flex;
    flex-direction: column;
    gap: 0.65rem;
    min-width: 0;
    padding: 1rem 1.05rem 1.05rem;
    transition:
      border-color 0.14s ease,
      box-shadow 0.14s ease;
  }

  .shortcut-card.is-complete {
    border-color: color-mix(in srgb, var(--ok) 38%, var(--border));
    background: linear-gradient(
      160deg,
      color-mix(in srgb, var(--ok-soft) 48%, var(--surface)),
      var(--surface) 68%
    );
  }

  .shortcut-head {
    display: flex;
    align-items: flex-start;
    gap: 0.65rem;
    min-width: 0;
  }

  .shortcut-icon {
    flex: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 2.35rem;
    height: 2.35rem;
    border-radius: 11px;
    color: var(--accent-ink);
    background: var(--accent-soft);
    border: 1px solid color-mix(in srgb, var(--accent) 22%, transparent);
  }

  .shortcut-icon-danger {
    color: var(--danger);
    background: var(--danger-soft);
    border-color: color-mix(in srgb, var(--danger) 22%, transparent);
  }

  .shortcut-title-wrap {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.3rem 0.5rem;
    min-width: 0;
  }

  .shortcut-title-wrap h2 {
    font-family: var(--font-display);
    font-size: 1.02rem;
    letter-spacing: -0.015em;
  }

  .shortcut-desc {
    line-height: 1.45;
  }

  .shortcut-btn {
    align-self: flex-start;
    max-width: 100%;
    white-space: normal;
    text-align: left;
  }

  .shortcut-card .alert {
    margin: 0;
  }

  .safe-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 0.55rem 0.75rem;
    margin-top: auto;
    padding-top: 0.7rem;
    border-top: 1px solid var(--border-soft);
  }

  .safe-copy {
    flex: 1 1 11rem;
    min-width: 0;
  }

  .safe-title {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.86rem;
    font-weight: 650;
    color: var(--text);
  }

  .safe-desc {
    margin-top: 0.15rem;
    line-height: 1.4;
  }

  .safe-action {
    flex: 0 1 auto;
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }

  @media (max-width: 860px) {
    .shortcut-grid {
      grid-template-columns: 1fr;
    }
  }

  @media (max-width: 640px) {
    .preset-grid {
      grid-template-columns: 1fr;
    }

    .syntax-list {
      grid-template-columns: 1fr;
    }

    .rule-add > .btn {
      width: 100%;
    }

    .rule-row {
      gap: 0.4rem 0.55rem;
      padding: 0.55rem;
    }

    .active-mode {
      align-items: flex-start;
      text-align: left;
    }

    .mode-grid {
      grid-template-columns: 1fr;
    }

    .custom-ips {
      grid-template-columns: 1fr;
    }

    .blocking-actions .btn {
      width: 100%;
    }

    .safe-action {
      flex: 1 1 100%;
    }

    .safe-action .btn {
      width: 100%;
      justify-content: center;
    }
  }
</style>
