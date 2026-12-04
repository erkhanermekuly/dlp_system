/**
 * Fixture server for the browser scenarios: the real dlp-server with synthetic DEMO data in a fresh temporary folder.
 *
 *   node tests/fixture-server.mjs        http://127.0.0.1:8001 (DLP_FIXTURE_PORT), stops with Ctrl+C
 *
 * `npm run test:ui` starts and stops it by itself (see playwright.config.ts). Nothing is read from or written
 * to data/ except the Go build cache: the database, the keys and the administrator password are throwaway, and
 * every start begins from the same seeded state. The console is served from frontend/dist, so build it first.
 */
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const work = mkdtempSync(join(tmpdir(), 'dlp-browser-fixture-'));
const windows = process.platform === 'win32';
const binary = process.env.DLP_SERVER_BINARY ?? join(work, windows ? 'dlp-server.exe' : 'dlp-server');
const port = process.env.DLP_FIXTURE_PORT ?? '8001';
// The key that signs agent releases for this fixture: the server trusts its public half, and the scenario of the
// rollout signs its synthetic release with the private half it reads from this file (tests/helpers.ts).
const releaseKeyFile = join(tmpdir(), `dlp-fixture-release-key-${port}.pem`);
let releaseKeyWritten = false;

const cleanUp = () => {
  rmSync(work, { recursive: true, force: true });
  if (releaseKeyWritten) rmSync(releaseKeyFile, { force: true });
};
const fail = (message) => {
  console.error(message);
  cleanUp();
  process.exit(1);
};

if (!process.env.DLP_SERVER_BINARY) {
  const local = join(root, 'data', 'go', 'bin', windows ? 'go.exe' : 'go');
  const go = existsSync(local) ? local : 'go';
  // OneDrive cloud files break the Go build: see server/materialize.ps1
  if (windows) spawnSync('powershell', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', join(root, 'server', 'materialize.ps1')], { stdio: 'inherit' });
  const env = { ...process.env, GOFLAGS: '-mod=mod', CGO_ENABLED: '0', GOTOOLCHAIN: 'local' };
  if (go === local) Object.assign(env, { GOROOT: join(root, 'data', 'go'), GOPATH: join(root, 'data', 'gopath'), GOCACHE: join(root, 'data', 'gocache') });
  const built = spawnSync(go, ['build', '-o', binary, './cmd/dlp-server'], { cwd: join(root, 'server'), env, stdio: 'inherit' });
  if (built.status !== 0) fail('The server could not be built (go build).');
}

const releaseKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

const env = {
  ...process.env,
  DLP_RELEASE_PUBLIC_KEY: releaseKey.publicKey.export({ type: 'spki', format: 'pem' }),
  DATABASE_URL: 'sqlite:///' + join(work, 'fixture.db').replaceAll('\\', '/'),
  // Synthetic credential of the throwaway fixture; tests/helpers.ts uses the same constant.
  DLP_ADMIN_PASSWORD: process.env.DLP_FIXTURE_PASSWORD ?? 'Browser-Fixture-Password-123!',
  DLP_KEY_FILE: join(work, 'mfa.key'),
  DLP_AUDIT_KEY_FILE: join(work, 'audit.key'),
  DLP_EVIDENCE_KEY_FILE: join(work, 'evidence.key'),
  DLP_MFA: 'optional',
  // The demo data bring their own policies; the ready-made set is switched on by the scenario that tests it.
  DLP_DEFAULT_POLICIES: 'off',
  // The scenarios assert exact alert lists; the background monitor would add its own between steps.
  DLP_MONITOR_ENABLED: 'false',
  DLP_LISTEN: '127.0.0.1:' + port,
  DLP_STATIC_DIR: process.env.DLP_FIXTURE_STATIC_DIR || join(root, 'frontend', 'dist'),
};

if (spawnSync(binary, ['seed-demo'], { cwd: work, env, stdio: 'inherit' }).status !== 0) fail('The demo data could not be created.');
const base = `http://127.0.0.1:${port}`;
// Never configure settings on a server that was already listening on the selected fixture port.
const probe = createServer();
try {
  await new Promise((resolve, reject) => probe.once('error', reject).listen(Number(port), '127.0.0.1', resolve));
  await new Promise((resolve, reject) => probe.close((error) => error ? reject(error) : resolve()));
} catch (error) {
  fail(`The fixture port ${port} is unavailable: ${error.code ?? error.message}`);
}
writeFileSync(releaseKeyFile, releaseKey.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
releaseKeyWritten = true;
const server = spawn(binary, [], { cwd: work, env, stdio: 'inherit' });
const stop = () => server.kill();
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
server.on('exit', (code) => {
  cleanUp();
  process.exit(process.exitCode ?? code ?? 0);
});

async function keepDemoComputersReachable() {
  const deadline = Date.now() + 30_000;
  for (;;) {
    const health = await fetch(`${base}/api/v1/health`, { signal: AbortSignal.timeout(2000) }).catch(() => null);
    if (health?.ok) break;
    if (Date.now() >= deadline) throw new Error('The fixture server did not become ready.');
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  const login = await fetch(`${base}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: env.DLP_ADMIN_PASSWORD }),
    signal: AbortSignal.timeout(30_000),
  });
  const cookie = login.headers.get('Set-Cookie')?.split(';', 1)[0];
  if (!login.ok || !cookie) throw new Error(`The fixture sign-in failed (${login.status}).`);
  // The seeded online endpoints start 30 seconds old; their offline peers start two hours old. Preserve that
  // distinction during the browser run, which can exceed the three-minute production threshold.
  const settings = await fetch(`${base}/api/v1/operations/monitor-config`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ offline_seconds: 3600 }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!settings.ok) throw new Error(`The fixture monitor settings failed (${settings.status}).`);
}

try {
  await keepDemoComputersReachable();
  console.log(`Fixture server with synthetic DEMO data: ${base} (data in ${work})`);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
  stop();
}
