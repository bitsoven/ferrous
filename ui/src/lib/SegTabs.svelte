<script>
  let {
    tabs = [],
    active,
    onselect,
    ariaLabel = '',
    idPrefix = 'tab',
    panelPrefix = `${idPrefix}-panel`,
    controls = true,
    class: cls = '',
  } = $props();

  function select(id) {
    onselect?.(id);
  }

  function onKeydown(event, index) {
    let next = null;
    if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
    else if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = tabs.length - 1;
    if (next === null) return;
    event.preventDefault();
    select(tabs[next].id);
    event.currentTarget.parentElement.querySelectorAll('[role="tab"]')[next]?.focus();
  }
</script>

<div class="seg {cls}" role="tablist" aria-label={ariaLabel}>
  {#each tabs as t, i (t.id)}
    <button
      type="button"
      role="tab"
      id={`${idPrefix}-${t.id}`}
      aria-selected={active === t.id ? 'true' : 'false'}
      aria-controls={controls ? `${panelPrefix}-${t.id}` : undefined}
      tabindex={active === t.id ? 0 : -1}
      onclick={() => select(t.id)}
      onkeydown={(event) => onKeydown(event, i)}
    >
      <span>{t.label}</span>
      {#if t.count !== undefined && t.count !== null && t.count !== ''}
        <span class="tab-count">{t.count}</span>
      {/if}
    </button>
  {/each}
</div>
