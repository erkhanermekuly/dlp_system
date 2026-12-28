import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import manifest from './package.json';

declare const process: { env: Record<string, string | undefined> };

export default defineConfig({
  plugins: [react()],
  // The console knows its own version and warns when the server it talks to is a different release.
  define: { __CONSOLE_VERSION__: JSON.stringify(manifest.version) },
  // DLP_API_URL points the dev server at a throwaway backend instead of the local installation.
  // The Host header stays as the browser sent it: the backend compares it with Origin on every write.
  server: { proxy: { '/api': { target: process.env.DLP_API_URL ?? 'http://127.0.0.1:8000', changeOrigin: false } } },
  build: {
    // The rules of the server let fonts come from its own files only: a small one is not to be written into the CSS.
    assetsInlineLimit: (file) => (file.endsWith('.woff2') ? false : undefined),
    // Vendor code changes rarely: separate files keep it cached across console updates.
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks: {
          charts: ['recharts'],
          antd: ['antd'],
          // The outlines of the Fluent icons: they change only when a picture is added.
          symbols: ['/src/components/symbols.ts'],
        },
      },
    },
  },
});
