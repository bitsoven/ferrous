import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// Dev: proxy /api to the local Rust API. Prod: served same-origin by the API at /.
export default defineConfig({
  plugins: [svelte()],
  server: {
    proxy: {
      '/api': { target: 'http://127.0.0.1:5301' },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
