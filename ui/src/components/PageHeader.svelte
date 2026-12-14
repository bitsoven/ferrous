<script>
  let { title, subtitle = '', actions } = $props();
</script>

<header class="page-head">
  <div class="page-head-text">
    <h1>{title}</h1>
    {#if subtitle}
      <p class="page-sub">{subtitle}</p>
    {/if}
  </div>
  {#if actions}
    <div class="page-actions">{@render actions()}</div>
  {/if}
</header>
