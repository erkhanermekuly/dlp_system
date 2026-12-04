// The languages of the console (ТЗ 2.1, UI-06): Russian, Kazakh, English. The sources are written in Russian; a
// Russian text is the key of its Kazakh and English translations (locales/kk.json, locales/en.json, kept complete
// by `node scripts/i18n.mjs check`). The language is chosen once per page load: changing it reloads the page, so
// every label made when a module loads is in the chosen language too.
export type Language = 'ru' | 'kk' | 'en';

/** `short` is the language on a narrow switch: the three letters by which it is known in Kazakhstan. */
export const languages: { value: Language; label: string; short: string }[] = [
  { value: 'ru', label: 'Русский', short: 'РУС' },
  { value: 'kk', label: 'Қазақша', short: 'ҚАЗ' },
  { value: 'en', label: 'English', short: 'ENG' },
];

const KEY = 'dlp-language';

function chosen(): Language {
  try {
    const stored = localStorage.getItem(KEY);
    if (stored === 'ru' || stored === 'kk' || stored === 'en') return stored;
  } catch {
    // storage refused (a private window): the language of the browser decides
  }
  const browser = (typeof navigator !== 'undefined' ? navigator.language : 'ru').toLowerCase();
  return browser.startsWith('kk') ? 'kk' : browser.startsWith('en') ? 'en' : 'ru';
}

export const language: Language = chosen();

/** The locale of dates and numbers of the language. */
export const locale = language === 'kk' ? 'kk-KZ' : language === 'en' ? 'en-GB' : 'ru-RU';

let table: Record<string, string> = {};

/** Load the selected dictionary before modules evaluate their translated labels. Russian uses the source text. */
export async function loadTranslations(): Promise<void> {
  if (language === 'kk') table = (await import('../locales/kk.json')).default;
  if (language === 'en') table = (await import('../locales/en.json')).default;
}

/**
 * The text in the language of the console. Placeholders {0}, {1}… take the values given after the text. A text
 * without a translation stays Russian (`node scripts/i18n.mjs check` lists such texts).
 */
export function tr(text: string, ...values: unknown[]): string {
  const translated = table[text] ?? table[text.trim()] ?? text;
  return values.length ? translated.replace(/\{(\d+)\}/g, (whole, index) => (Number(index) < values.length ? String(values[Number(index)] ?? '') : whole)) : translated;
}

/** Remembers the language and reloads the page in it. */
export function setLanguage(next: Language) {
  try {
    localStorage.setItem(KEY, next);
  } catch {
    // not remembered: the page is reloaded all the same
  }
  window.location.reload();
}

if (typeof document !== 'undefined') document.documentElement.lang = language;
