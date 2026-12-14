import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { fileURLToPath } from 'node:url';

const entry = (name) => fileURLToPath(new URL(name, import.meta.url));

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
    rollupOptions: {
      input: {
        index: entry('index.html'),
        request: entry('request.html'),
      },
    },
  },
});
