import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import manifest from './package.json';

export default defineConfig({
  plugins: [react()],
  // The console knows its own version and warns when the server it talks to is a different release.
  define: { __CONSOLE_VERSION__: JSON.stringify(manifest.version) },
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
  build: {
    // Vendor code changes rarely: separate files keep it cached across console updates.
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      output: {
        manualChunks: {
          charts: ['recharts'],
          fluent: ['@fluentui/react-components'],
          icons: ['@fluentui/react-icons'],
        },
      },
    },
  },
});
