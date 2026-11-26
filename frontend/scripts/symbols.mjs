// Writes src/components/symbols.ts: the outlines of the Material Symbols the console draws.
//
//   node scripts/symbols.mjs
//
// The pictures are Google's Material Symbols (outlined, weight 400, optical size 24), taken from the public
// repository google/material-design-icons at the commit named below; they are under the Apache License 2.0
// (public/brand/MaterialSymbols-LICENSE.txt). Only the outline of each picture is kept, so the console draws
// them itself and asks no other site for anything. To add a picture, put its name into the list and run the
// script again; the names are those of https://fonts.google.com/icons.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const commit = '10ecc14790612ca8fd164e3f4ffe9c16fc50d5b7';
const source = `https://raw.githubusercontent.com/google/material-design-icons/${commit}/symbols/web`;

/** Pictures that are drawn filled too: the open section of the navigation and the signs of a state. */
const filled = [
  // the sections of the navigation
  'dashboard', 'e911_emergency', 'bolt', 'notifications', 'task', 'visibility', 'videocam', 'dns', 'policy', 'fingerprint',
  'desktop_windows', 'usb', 'mail', 'folder', 'warning', 'radar', 'monitoring', 'group', 'database', 'history', 'person',
  'shield', 'file_copy', 'alternate_email',
  // the signs of a state
  'info', 'check_circle', 'error', 'cancel',
];

const outlined = [
  // actions
  'add', 'download', 'upload', 'search', 'close', 'check', 'refresh', 'content_copy', 'attach_file', 'archive', 'key', 'lock',
  'logout', 'person_add', 'assignment_ind', 'verified_user', 'find_in_page', 'language', 'light_mode', 'dark_mode',
  // the sign-in page: the mark in the middle and the channels around it
  'shield_lock', 'print', 'cloud',
  // the player
  'play_arrow', 'pause', 'play_circle', 'stop_circle', 'skip_previous', 'skip_next', 'first_page', 'last_page', 'fullscreen',
  // directions
  'chevron_left', 'chevron_right', 'expand_more', 'keyboard_arrow_up', 'keyboard_arrow_down', 'arrow_upward', 'arrow_downward',
  'arrow_drop_down', 'arrow_forward', 'expand_less', 'menu', 'more_horiz',
  // states
  'visibility_off', 'progress_activity',
];

const drawing = /^[MmLlHhVvCcSsQqTtAaZz0-9\s.,-]+$/;

async function outline(name, fill) {
  const file = `${source}/${name}/materialsymbolsoutlined/${name}${fill ? '_fill1' : ''}_24px.svg`;
  const answer = await fetch(file);
  if (!answer.ok) throw new Error(`${name}: ${answer.status} for ${file}`);
  const picture = await answer.text();
  const paths = [...picture.matchAll(/<path d="([^"]+)"\s*\/>/g)].map((match) => match[1]);
  // A picture is one outline on the grid of 960; anything else is not a Material Symbol as this script knows them.
  if (paths.length !== 1 || !drawing.test(paths[0]) || !picture.includes('viewBox="0 -960 960 960"')) throw new Error(`${name}: an unexpected picture`);
  return paths[0];
}

const names = [...new Set([...filled, ...outlined])].sort();
const lines = [];
for (const name of names) {
  const plain = await outline(name, false);
  const solid = filled.includes(name) ? await outline(name, true) : '';
  lines.push(solid && solid !== plain ? `  ${name}: ['${plain}', '${solid}'],` : `  ${name}: ['${plain}'],`);
}

const text = `// Written by scripts/symbols.mjs; do not edit by hand.
// Google's Material Symbols (outlined, weight 400, optical size 24), Apache License 2.0:
// google/material-design-icons at ${commit}. Each picture is its outline on a grid of 960; the second
// outline, where there is one, is the filled picture.
export const symbols = {
${lines.join('\n')}
} as const satisfies Record<string, readonly [string] | readonly [string, string]>;

/** The names are a closed list, so a misspelt one does not compile. */
export type SymbolName = keyof typeof symbols;
`;
writeFileSync(fileURLToPath(new URL('../src/components/symbols.ts', import.meta.url)), text);
console.log(`${names.length} symbols written`);
