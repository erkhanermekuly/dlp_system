// Writes src/components/symbols.ts: the outlines of the icons the console draws.
//
//   node scripts/symbols.mjs
//
// The pictures are Microsoft's Fluent System Icons (20 px, regular and filled), taken from the npm package @fluentui/svg-icons of the version named below; they are under the MIT License
// (public/brand/FluentSystemIcons-LICENSE.txt). Only the outlines of each picture are kept, so the console draws them
// itself and asks no other site for anything.
//
// The console names a picture by what it means (the names stayed those of the earlier icons, so the pages did not
// change); the table below says which Fluent icon draws it. To add a picture, add a line and run the script again; the
// Fluent names are those of https://github.com/microsoft/fluentui-system-icons (icons_list or the folder «assets»).
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const version = '1.1.347';
const source = `https://cdn.jsdelivr.net/npm/@fluentui/svg-icons@${version}/icons`;

/**
 * The console's name → the Fluent icon, and whether the filled picture is kept too: the signs of a state are drawn
 * filled.
 */
const table = {
  // the sections, in the palette of commands
  pulse: ['pulse', false],
  dashboard: ['board', false],
  warning: ['warning', true],
  bolt: ['flash', false],
  person: ['person', false],
  check_circle: ['checkmark_circle', true],
  notifications: ['alert', false],
  task: ['document_checkmark', false],
  visibility: ['eye', false],
  videocam: ['video', false],
  dns: ['server', false],
  shield: ['shield', false],
  file_copy: ['document_copy', false],
  desktop_windows: ['desktop', false],
  usb: ['usb_stick', false],
  bulk_export: ['document_arrow_up', false],
  mail: ['mail', false],
  folder: ['folder', false],
  e911_emergency: ['alert_urgent', false],
  radar: ['target_arrow', false],
  monitoring: ['data_bar_vertical', false],
  group: ['people', false],
  alternate_email: ['mention', false],
  database: ['database', false],
  history: ['history', false],
  fingerprint: ['fingerprint', false],
  policy: ['shield_task', false],
  // the signs of a state
  info: ['info', true],
  error: ['error_circle', true],
  cancel: ['dismiss_circle', true],
  // actions
  add: ['add', false],
  download: ['arrow_download', false],
  upload: ['arrow_upload', false],
  search: ['search', false],
  close: ['dismiss', false],
  check: ['checkmark', false],
  refresh: ['arrow_clockwise', false],
  content_copy: ['copy', false],
  attach_file: ['attach', false],
  archive: ['archive', false],
  key: ['key', false],
  lock: ['lock_closed', false],
  logout: ['sign_out', false],
  person_add: ['person_add', false],
  assignment_ind: ['person_arrow_left', false],
  verified_user: ['shield_checkmark', true],
  find_in_page: ['document_search', false],
  light_mode: ['weather_sunny', false],
  dark_mode: ['weather_moon', false],
  // the player
  play_arrow: ['play', false],
  pause: ['pause', false],
  play_circle: ['play_circle', false],
  stop_circle: ['record_stop', false],
  skip_previous: ['previous', false],
  skip_next: ['next', false],
  first_page: ['arrow_previous', false],
  last_page: ['arrow_next', false],
  fullscreen: ['full_screen_maximize', false],
  // directions
  chevron_left: ['chevron_left', false],
  chevron_right: ['chevron_right', false],
  expand_more: ['chevron_down', false],
  keyboard_arrow_up: ['chevron_up', false],
  keyboard_arrow_down: ['chevron_down', false],
  arrow_upward: ['arrow_up', false],
  arrow_downward: ['arrow_down', false],
  arrow_drop_down: ['chevron_down', false],
  arrow_forward: ['arrow_right', false],
  menu: ['navigation', false],
  more_horiz: ['more_horizontal', false],
  // states
  visibility_off: ['eye_off', false],
  progress_activity: ['spinner_ios', false],
};

const drawing = /^[MmLlHhVvCcSsQqTtAaZz0-9\s.,-]+$/;
const cache = new Map();

async function outlines(name, style) {
  const file = `${source}/${name}_20_${style}.svg`;
  if (cache.has(file)) return cache.get(file);
  const answer = await fetch(file);
  if (!answer.ok) throw new Error(`${name} (${style}): ${answer.status} for ${file}`);
  const picture = await answer.text();
  if (!picture.includes('viewBox="0 0 20 20"')) throw new Error(`${name}: not on the grid of 20`);
  const paths = [...picture.matchAll(/<path\b([^>]*)\/?>/g)].map((match) => {
    const attributes = match[1].replace(/\/\s*$/, '');
    const d = /\sd="([^"]+)"/.exec(attributes)?.[1] ?? '';
    // A Fluent icon is outlines filled with the colour of the text; anything else is not one as this script knows them.
    const other = attributes.replace(/\sd="[^"]+"/, '').replace(/\sfill="[^"]*"/, '').trim();
    if (!d || !drawing.test(d) || other) throw new Error(`${name}: an unexpected picture (${attributes.slice(0, 80)})`);
    return d;
  });
  if (!paths.length || /<(circle|rect|ellipse|polygon|g)\b/.test(picture)) throw new Error(`${name}: an unexpected picture`);
  const d = paths.join(' ');
  cache.set(file, d);
  return d;
}

const names = Object.keys(table).sort();
const lines = [];
for (const name of names) {
  const [fluent, filled] = table[name];
  const plain = await outlines(fluent, 'regular');
  const solid = filled ? await outlines(fluent, 'filled') : '';
  lines.push(solid && solid !== plain ? `  ${name}: ['${plain}', '${solid}'],` : `  ${name}: ['${plain}'],`);
}

const text = `// Written by scripts/symbols.mjs; do not edit by hand.
// Microsoft's Fluent System Icons (20 px, regular and filled), MIT License: @fluentui/svg-icons ${version}.
// Each picture is its outline on a grid of 20; the second outline, where there is one, is the filled picture.
export const symbols = {
${lines.join('\n')}
} as const satisfies Record<string, readonly [string] | readonly [string, string]>;

/** The names are a closed list, so a misspelt one does not compile. */
export type SymbolName = keyof typeof symbols;
`;
writeFileSync(fileURLToPath(new URL('../src/components/symbols.ts', import.meta.url)), text);
console.log(`${names.length} icons written`);
