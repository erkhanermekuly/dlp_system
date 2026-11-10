import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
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
