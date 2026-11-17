// Three languages of the console (ТЗ 2.1, UI-06): Russian is the text of the sources, Kazakh and English are in
// src/locales/kk.json and src/locales/en.json, keyed by the Russian text.
//
//   node scripts/i18n.mjs wrap    puts every Russian text of src/ into tr("…") (JSX text, attributes, strings,
//                                 templates: `${n} мин` becomes tr("{0} мин", n)) and adds the import
//   node scripts/i18n.mjs keys    writes src/locales/keys.json: every text tr() is called with, and the messages of
//                                 the server (server/internal/**/*.go) the console shows as they come
//   node scripts/i18n.mjs check   lists the texts without a Kazakh or English translation; exit 1 when any is missing
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const src = path.join(root, 'src');
const locales = path.join(src, 'locales');
const cyrillic = /[Ѐ-ӿ]/;
const skipped = new Set([path.join(src, 'services', 'i18n.ts')]);

function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === 'locales' ? [] : files(full);
    return /\.(tsx?|mts)$/.test(entry.name) && !entry.name.endsWith('.d.ts') ? [full] : [];
  });
}

const literal = (text) => JSON.stringify(text);
const collapse = (text) => text.replace(/\s+/g, ' ').trim();

function wrapFile(file) {
  const source = fs.readFileSync(file, 'utf8');
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const edits = [];
  const visit = (node) => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node) || ts.isLiteralTypeNode(node) || ts.isTaggedTemplateExpression(node)) return;
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'tr') return; // done already
    if (ts.isJsxText(node) && cyrillic.test(node.text)) {
      const text = node.text;
      const start = node.pos; // the text of a JsxText begins at pos, its leading whitespace included
      const lead = text.match(/^\s*/)[0];
      const tail = text.match(/\s*$/)[0];
      edits.push({ start, end: node.end, text: lead + '{tr(' + literal(collapse(text)) + ')}' + tail });
      return;
    }
    if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && cyrillic.test(node.text)) {
      const parent = node.parent;
      if ((ts.isPropertyAssignment(parent) || ts.isPropertySignature(parent) || ts.isEnumMember(parent)) && parent.name === node) return;
      if (ts.isElementAccessExpression(parent) && parent.argumentExpression === node) return;
      const call = 'tr(' + literal(node.text) + ')';
      edits.push({ start: node.getStart(tree), end: node.end, text: ts.isJsxAttribute(parent) ? '{' + call + '}' : call });
      return;
    }
    if (ts.isTemplateExpression(node) && [node.head, ...node.templateSpans.map((s) => s.literal)].some((part) => cyrillic.test(part.text))) {
      let key = node.head.text;
      const values = [];
      node.templateSpans.forEach((span, index) => {
        key += '{' + index + '}' + span.literal.text;
        values.push(span.expression.getText(tree));
      });
      edits.push({ start: node.getStart(tree), end: node.end, text: 'tr(' + [literal(key), ...values].join(', ') + ')' });
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(tree);
  if (!edits.length) return 0;
  let out = source;
  for (const edit of edits.sort((a, b) => b.start - a.start)) out = out.slice(0, edit.start) + edit.text + out.slice(edit.end);
  if (!/import \{[^}]*\btr\b[^}]*\} from '[^']*services\/i18n'/.test(out)) {
    const relative = path.relative(path.dirname(file), path.join(src, 'services', 'i18n')).split(path.sep).join('/');
    const specifier = relative.startsWith('.') ? relative : './' + relative;
    const imports = [...out.matchAll(/^import [\s\S]*?from '[^']+';\n/gm)];
    const at = imports.length ? imports[imports.length - 1].index + imports[imports.length - 1][0].length : 0;
    out = out.slice(0, at) + `import { tr } from '${specifier}';\n` + out.slice(at);
  }
  fs.writeFileSync(file, out);
  return edits.length;
}

function consoleKeys() {
  const keys = new Set();
  for (const file of files(src)) {
    const source = fs.readFileSync(file, 'utf8');
    const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
    const visit = (node) => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'tr' && node.arguments.length) {
        const first = node.arguments[0];
        if (ts.isStringLiteral(first) || ts.isNoSubstitutionTemplateLiteral(first)) keys.add(first.text);
      }
      ts.forEachChild(node, visit);
    };
    visit(tree);
  }
  return keys;
}

/** Messages of the server shown in the console as they come: string literals with Russian text in the Go code. */
function serverKeys() {
  const keys = new Set();
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.go') && !entry.name.endsWith('_test.go')) {
        const code = fs.readFileSync(full, 'utf8').replace(/^\s*\/\/.*$/gm, '');
        for (const match of code.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)) {
          const text = match[1].replace(/\\"/g, '"').replace(/\\n/g, '\n');
          if (cyrillic.test(text) && text.trim().length > 1) keys.add(text.trim());
        }
      }
    }
  };
  walk(path.join(root, '..', 'server', 'internal'));
  return keys;
}

const command = process.argv[2];
if (command === 'wrap') {
  let total = 0;
  for (const file of files(src)) {
    if (skipped.has(file)) continue;
    const count = wrapFile(file);
    if (count) console.log(`${path.relative(root, file)}: ${count}`);
    total += count;
  }
  console.log(`wrapped: ${total}`);
} else if (command === 'keys') {
  fs.mkdirSync(locales, { recursive: true });
  const console_ = [...consoleKeys()].sort();
  const server = [...serverKeys()].filter((k) => !console_.includes(k)).sort();
  fs.writeFileSync(path.join(locales, 'keys.json'), JSON.stringify({ console: console_, server }, null, 1) + '\n');
  console.log(`console: ${console_.length}, server: ${server.length}`);
} else if (command === 'check') {
  const keys = [...consoleKeys()];
  let missing = 0;
  for (const language of ['kk', 'en']) {
    const file = path.join(locales, language + '.json');
    const table = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
    const absent = keys.filter((key) => !table[key]);
    missing += absent.length;
    if (absent.length) console.log(`${language}: ${absent.length} without translation\n  ` + absent.slice(0, 20).join('\n  '));
  }
  console.log(missing ? `missing: ${missing}` : 'every text of the console has a Kazakh and an English translation');
  process.exit(missing ? 1 : 0);
} else {
  console.log('usage: node scripts/i18n.mjs wrap|keys|check');
  process.exit(2);
}
