/**
 * Packs the browser extension for forced installation by group policy (ТЗ 2.1, WB-01).
 *
 *   node deployment/browser-extension/pack.mjs [--key <pem>] [--out <folder>]
 *
 * Chromium (the one Playwright keeps for the console tests) signs the folder browser-extension into
 * university-dlp.crx with the key of the installation — made once into data/extension/extension-key.pem and kept: the
 * key is what the identifier of the extension is derived from, so every later version keeps the identifier the group
 * policy names. Written to output/browser-extension (or --out):
 *
 *   university-dlp.crx   the signed package the DLP server hands out (copy it into the data folder of the server,
 *                        «extension», or set DLP_EXTENSION_DIR)
 *   extension.json       {"id", "version"}: what the server puts into its update manifest
 *   force-install.txt    the line for the group policy «ExtensionInstallForcelist» of Chrome and Edge
 */
import { spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const argument = (name, fallback) => {
  const at = process.argv.indexOf(name);
  return at >= 0 && process.argv[at + 1] ? resolve(process.argv[at + 1]) : fallback;
};
const keyFile = argument('--key', join(root, 'data', 'extension', 'extension-key.pem'));
const out = argument('--out', join(root, 'output', 'browser-extension'));

if (!existsSync(keyFile)) {
  mkdirSync(dirname(keyFile), { recursive: true });
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  console.log('A new key of the extension was made: ' + keyFile + ' — keep it, the identifier of the extension depends on it.');
}

// The identifier Chromium gives an extension: the first 128 bits of the SHA-256 of its public key, as letters a–p.
const publicDer = createPublicKey(createPrivateKey(readFileSync(keyFile))).export({ type: 'spki', format: 'der' });
const id = [...createHash('sha256').update(publicDer).digest('hex').slice(0, 32)].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join('');

const manifest = JSON.parse(readFileSync(join(root, 'browser-extension', 'manifest.json'), 'utf8'));
const work = mkdtempSync(join(tmpdir(), 'dlp-extension-pack-'));
const folder = join(work, 'university-dlp');
cpSync(join(root, 'browser-extension'), folder, { recursive: true, filter: (source) => !source.includes(join('browser-extension', 'test')) });

const { chromium } = createRequire(join(root, 'frontend', 'package.json'))('@playwright/test');
const browser = chromium.executablePath();
const packed = spawnSync(browser, [`--pack-extension=${folder}`, `--pack-extension-key=${keyFile}`, '--no-message-box', `--user-data-dir=${join(work, 'profile')}`], {
  encoding: 'utf8',
  timeout: 120000,
});
const crx = folder + '.crx';
if (!existsSync(crx)) {
  console.error(packed.stdout, packed.stderr);
  throw new Error('Chromium did not pack the extension');
}
mkdirSync(out, { recursive: true });
renameSync(crx, join(out, 'university-dlp.crx'));
writeFileSync(join(out, 'extension.json'), JSON.stringify({ id, version: manifest.version }, null, 2) + '\n');
writeFileSync(
  join(out, 'force-install.txt'),
  `${id};https://<адрес сервера DLP>/api/v1/browser-extension/update.xml\n`,
);
rmSync(work, { recursive: true, force: true });
console.log(`university-dlp.crx ${manifest.version}, identifier ${id} → ${out}`);
