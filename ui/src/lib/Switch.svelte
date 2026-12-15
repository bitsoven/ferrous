<script>
  let {
    checked = $bindable(false),
    disabled = false,
    busy = false,
    label = undefined,
    labelledby = undefined,
    describedby = undefined,
    onchange = undefined,
    class: cls = '',
  } = $props();

  function toggle() {
    if (disabled) return;
    const next = !checked;
    onchange?.(next);
    if (!onchange) checked = next;
  }
</script>

<button
  type="button"
  class="switch {cls}"
  role="switch"
  aria-checked={checked}
  aria-label={label}
  aria-labelledby={labelledby}
  aria-describedby={describedby}
  aria-busy={busy ? 'true' : undefined}
  disabled={disabled}
  onclick={toggle}
></button>

<style>
  .switch {
    position: relative;
    appearance: none;
    flex: none;
    width: 2.75rem;
    height: 1.6rem;
    padding: 0;
    border: 1px solid var(--border-strong);
    border-radius: 999px;
    background: var(--surface-3);
    cursor: pointer;
    box-shadow: inset 0 1px 2px rgb(60 40 20 / 0.1);
    -webkit-tap-highlight-color: transparent;
    transition:
      background-color 0.16s ease,
      border-color 0.16s ease,
      box-shadow 0.16s ease;
  }

  .switch::after {
    content: '';
    position: absolute;
    top: 50%;
    left: 0.18rem;
    width: 1.12rem;
    height: 1.12rem;
    border-radius: 50%;
    background: var(--surface);
    box-shadow:
      var(--shadow-sm),
      inset 0 0 0 1px var(--border);
    transform: translateY(-50%);
    transition: left 0.18s var(--ease);
  }

  .switch[aria-checked='true'] {
    background: linear-gradient(180deg, var(--accent-grad-a), var(--accent-grad-b));
    border-color: var(--accent-border);
    box-shadow:
      inset 0 1px 2px rgb(60 30 5 / 0.25),
      0 4px 10px -6px color-mix(in srgb, var(--accent) 70%, transparent);
  }

  .switch[aria-checked='true']::after {
    left: calc(100% - 1.32rem);
    background: #fff;
    box-shadow: 0 1px 3px rgb(0 0 0 / 0.3);
  }

  .switch:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .switch[aria-busy='true'] {
    opacity: 0.75;
  }
</style>
