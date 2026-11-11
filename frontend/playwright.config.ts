import { defineConfig } from '@playwright/test';

/**
 * Browser scenarios run against a fixture server with synthetic DEMO data in a throwaway directory.
 *
 *   npm run test:ui        builds the console, builds and starts the real dlp-server (tests/fixture-server.mjs),
 *                          runs the scenarios, stops the server
 *
 * To use a server that is already running, set DLP_UI_URL (and DLP_UI_PASSWORD for its administrator).
 * Never point the scenarios at a working installation: they create users, policies and incidents.
 */
const port = process.env.DLP_FIXTURE_PORT ?? '8001';

export default defineConfig({
  testDir: './tests',
  // One worker: the scenarios share one fixture server and assert on its lists.
  workers: 1,
  timeout: 90_000,
  outputDir: './test-results',
  reporter: 'list',
  use: {
    baseURL: process.env.DLP_UI_URL ?? `http://127.0.0.1:${port}`,
    viewport: { width: 1440, height: 1000 },
    locale: 'ru-RU',
    screenshot: 'only-on-failure',
  },
  webServer: process.env.DLP_UI_URL
    ? undefined
    : {
        command: 'node tests/fixture-server.mjs',
        url: `http://127.0.0.1:${port}/api/v1/health`,
        reuseExistingServer: false,
        timeout: 180_000,
      },
});
