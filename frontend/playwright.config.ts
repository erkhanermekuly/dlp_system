import { defineConfig } from '@playwright/test';

/**
 * Browser scenarios run against a fixture server with synthetic DEMO data in a throwaway directory.
 *
 *   npm run test:ui        builds the console, starts backend/tests/run_demo_server.py, runs the scenarios, stops the server
 *
 * To use a server that is already running, set DLP_UI_URL (and DLP_UI_PASSWORD for its administrator).
 * Never point the scenarios at a working installation: they create users, policies and incidents.
 */
const python = process.env.DLP_PYTHON ?? (process.platform === 'win32' ? '..\\.venv\\Scripts\\python.exe' : '../.venv/bin/python');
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
        command: `${python} ../backend/tests/run_demo_server.py`,
        url: `http://127.0.0.1:${port}/api/v1/health`,
        reuseExistingServer: false,
        timeout: 90_000,
      },
});
