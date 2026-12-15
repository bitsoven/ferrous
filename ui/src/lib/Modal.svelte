<script>
  import { tick } from 'svelte';

  let {
    open = true,
    labelledBy = undefined,
    describedBy = undefined,
    label = undefined,
    size = 'default', // default | wide | small
    panelClass = '',
    initialFocus = null,
    returnFocus = null,
    onclose = null,
    children,
  } = $props();

  let dialogEl = $state(null);
  let opener = null;
  let wasOpen = false;

  function restoreFocus() {
    const target = returnFocus ?? opener;
    opener = null;
    if (target?.isConnected) target.focus();
  }

  $effect(() => {
    if (open) {
      if (!wasOpen) {
        wasOpen = true;
        opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      }
    } else if (wasOpen) {
      wasOpen = false;
      restoreFocus();
    }
  });

  $effect(() => () => {
    if (wasOpen) {
      wasOpen = false;
      restoreFocus();
    }
  });

  $effect(() => {
    if (!open) return;
    if (initialFocus) {
      initialFocus.focus();
      return;
    }
    tick().then(() => {
      if (!open || initialFocus) return;
      dialogEl?.focus();
    });
  });

  function onWindowKeydown(event) {
    if (!open || event.key !== 'Escape' || !onclose) return;
    event.preventDefault();
    onclose();
  }

  function onBackdrop(event) {
    if (event.target === event.currentTarget) onclose?.();
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

{#if open}
  <div class="overlay" role="presentation" onclick={onBackdrop}>
    <div
      bind:this={dialogEl}
      class="dialog {panelClass}"
      class:dialog-wide={size === 'wide'}
      class:dialog-small={size === 'small'}
      role="dialog"
      aria-modal="true"
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      aria-label={label}
      tabindex="-1"
    >
      {@render children?.()}
    </div>
  </div>
{/if}
