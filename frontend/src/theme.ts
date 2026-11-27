import { theme as antd, type ThemeConfig } from 'antd';

/**
 * Look of the console: a strict, neutral one (decision of the owner of 27.11.2026, after the Material look of
 * 25.11.2026 — «сайдбар и стили не то»: the owner said the colours were wrong and the pages too round and too
 * large). What it is made of:
 *
 * - colour: white cards on a light grey canvas, grey lines, one accent — the emerald green of the navigation — for
 *   what is pressed and what is chosen (owner, 27.11.2026: «кнопки пусть будет тоже зеленым, а не синий»); a hue
 *   appears only where it says something (a severity, a state, a failure) — a state that is «new» or «going on» keeps
 *   its blue, so it is not taken for «done». No tinted canvas and no pastel tiles. The names of the roles are still
 *   those of a Material scheme: the pages and components read them;
 * - the navigation: a panel of emerald green with white words of the usual weight (the only field of colour in the
 *   console); the open section is marked by a thin white bar on the left and a light veil, not by a pill;
 * - shape: small corners — 4 for marks, 6 for fields and chips, 8 for buttons and tiles, 10 for cards, 12 for
 *   dialogs; nothing is a pill;
 * - density: controls 36 high, rows of a table 40, the top bar 56, headings in the sizes of an application, not of
 *   a poster;
 * - type: Poppins with Montserrat for the Cyrillic letters (owner, 26.11.2026) — unchanged;
 * - icons: Material Symbols, drawn by the console itself (components/icons.tsx).
 *
 * Colours live here and nowhere else; pages use components and the CSS variables that publishVariables() gives.
 * The faces are served by the console itself (public/brand/fonts, SIL Open Font License): no call to the internet.
 */
type Scheme = Record<
  | 'primary'
  | 'onPrimary'
  | 'primaryContainer'
  | 'onPrimaryContainer'
  | 'secondaryContainer'
  | 'onSecondaryContainer'
  | 'tertiary'
  | 'tertiaryContainer'
  | 'onTertiaryContainer'
  | 'error'
  | 'onError'
  | 'errorContainer'
  | 'onErrorContainer'
  // The blue of a state that is new or going on, and of a note that only informs: a meaning, not the accent.
  | 'info'
  | 'surface'
  | 'onSurface'
  | 'onSurfaceVariant'
  | 'surfaceContainerLow'
  | 'surfaceContainer'
  | 'surfaceContainerHigh'
  | 'surfaceContainerHighest'
  // The colour of quiet words (a caption, a hint): the lightest grey that still reads on white.
  | 'outline'
  // The edge of what is pressed: a button, a chip.
  | 'outlineVariant'
  // The edge of a field one types into: a tone darker, so an empty field is seen on a white card.
  | 'fieldLine'
  // The line that only divides: the edge of a card, the rows of a table.
  | 'hairline'
  | 'inverseSurface'
  | 'inverseOnSurface'
  // Hues of meaning: a warning, a severe finding, a note.
  | 'warning'
  | 'severe'
  | 'note'
  // The same meanings as marks: a dot, a bar, a part of a chart. Brighter than text may be.
  | 'markRed'
  | 'markOrange'
  | 'markYellow'
  | 'markGreen'
  // The canvas the cards of a page lie on: a light neutral grey.
  | 'canvas'
  // The panel of the navigation: a saturated emerald (owner, 27.11.2026: «зеленый сделай панель», and from a list —
  // the left panel, «изумрудный, насыщенный»; before it a bright blue — «детский совсем», a deep blue, a light blue, a
  // dark teal and, for an hour, graphite were turned down). The words on it (usual, strong, quiet — all nearly white:
  // on this green nothing darker reads), the bar that marks the open section, the darker green of the mark of the
  // system and of a counter, and the sign that the server answers.
  | 'nav'
  | 'onNav'
  | 'onNavStrong'
  | 'onNavQuiet'
  | 'navSelected'
  | 'onNavSelected'
  | 'navAccent'
  | 'navOk'
  // The mark of the system at the top of the panel: a red tile with a white shield (owner, 27.11.2026, of the mark:
  // «пусть будет красным»).
  | 'navMark'
  | 'onNavMark',
  string
>;

const schemes: Record<'light' | 'dark', Scheme> = {
  light: {
    primary: '#047857',
    onPrimary: '#ffffff',
    primaryContainer: '#e6f4ee',
    onPrimaryContainer: '#064e3b',
    secondaryContainer: '#e1f2ea',
    onSecondaryContainer: '#065f46',
    tertiary: '#146c2e',
    tertiaryContainer: '#e4f3e8',
    onTertiaryContainer: '#0b3d1b',
    error: '#b3261e',
    onError: '#ffffff',
    errorContainer: '#fbeae8',
    onErrorContainer: '#5c1410',
    info: '#0b57d0',
    surface: '#ffffff',
    onSurface: '#17191c',
    onSurfaceVariant: '#4e545c',
    surfaceContainerLow: '#fafafb',
    surfaceContainer: '#f3f4f6',
    surfaceContainerHigh: '#eceef1',
    surfaceContainerHighest: '#e1e4e8',
    outline: '#6b717b',
    outlineVariant: '#d0d4da',
    fieldLine: '#b3b9c1',
    hairline: '#e5e7eb',
    inverseSurface: '#24272b',
    inverseOnSurface: '#f2f3f5',
    warning: '#8f5b00',
    severe: '#b5430c',
    note: '#6d3fc0',
    markRed: '#d93025',
    markOrange: '#e8710a',
    markYellow: '#f9ab00',
    markGreen: '#1e8e3e',
    canvas: '#f3f4f6',
    nav: '#047857',
    onNav: '#eaf8f2',
    onNavStrong: '#ffffff',
    onNavQuiet: '#d5f1e5',
    navSelected: '#065f46',
    onNavSelected: '#ffffff',
    navAccent: '#ffffff',
    navOk: '#b9f6d5',
    navMark: '#d92d20',
    onNavMark: '#ffffff',
  },
  dark: {
    primary: '#6ee7b7',
    onPrimary: '#06382b',
    primaryContainer: '#143a2f',
    onPrimaryContainer: '#c9f3e1',
    secondaryContainer: '#17382e',
    onSecondaryContainer: '#bfeeda',
    tertiary: '#6dd58c',
    tertiaryContainer: '#143522',
    onTertiaryContainer: '#c4eed0',
    error: '#f2b8b5',
    onError: '#601410',
    errorContainer: '#4a1f1c',
    onErrorContainer: '#f9dedc',
    info: '#8ab4f8',
    surface: '#1a1c1f',
    onSurface: '#e6e7e9',
    onSurfaceVariant: '#b4b9c0',
    surfaceContainerLow: '#1e2024',
    surfaceContainer: '#23262a',
    surfaceContainerHigh: '#2a2d32',
    surfaceContainerHighest: '#34383e',
    outline: '#8d939c',
    outlineVariant: '#3d4148',
    fieldLine: '#555b64',
    hairline: '#2c2f34',
    inverseSurface: '#e6e7e9',
    inverseOnSurface: '#24272b',
    warning: '#fdd663',
    severe: '#ffa26b',
    note: '#d7aefb',
    markRed: '#f28b82',
    markOrange: '#fcad70',
    markYellow: '#fdd663',
    markGreen: '#81c995',
    canvas: '#111214',
    nav: '#064e3b',
    onNav: '#e2f5ec',
    onNavStrong: '#ffffff',
    onNavQuiet: '#b5dccb',
    navSelected: '#047857',
    onNavSelected: '#ffffff',
    navAccent: '#ffffff',
    navOk: '#86efac',
    navMark: '#d92d20',
    onNavMark: '#ffffff',
  },
};

const face = "'Poppins', 'Montserrat', 'Segoe UI Variable Text', 'Segoe UI', system-ui, -apple-system, sans-serif";

/** The corner scale: small, so a card reads as a card and a button as a button, and nothing as a toy. */
const corner = { extraSmall: 4, small: 6, medium: 8, large: 10, extraLarge: 12 };

/** A colour laid over what is under it: what lies under the pointer, what is pressed, a light tint of a hue. */
const over = (colour: string, share: number, under = 'transparent') => `color-mix(in srgb, ${colour} ${share}%, ${under})`;

function config(name: 'light' | 'dark'): ThemeConfig {
  const c = schemes[name];
  const dark = name === 'dark';
  // What floats over the page (a menu, a dialog, a notice): white with a shadow in the light scheme, a tone lighter
  // than the cards in the dark one.
  const raised = dark ? c.surfaceContainerHigh : c.surface;
  return {
    algorithm: dark ? antd.darkAlgorithm : antd.defaultAlgorithm,
    token: {
      borderRadius: corner.small,
      fontFamily: face,
      fontSize: 14,
      controlHeight: 36,
      wireframe: false,
      colorPrimary: c.primary,
      colorLink: c.primary,
      colorInfo: c.info,
      colorSuccess: c.tertiary,
      colorWarning: c.warning,
      colorError: c.error,
      colorBgBase: c.surface,
      colorBgLayout: c.canvas,
      colorBgContainer: c.surface,
      colorBgElevated: raised,
      colorBorder: c.fieldLine,
      colorBorderSecondary: c.hairline,
      colorSplit: c.hairline,
      colorTextBase: c.onSurface,
      colorText: c.onSurface,
      colorTextSecondary: c.onSurfaceVariant,
      colorTextTertiary: c.outline,
      colorTextLightSolid: c.onPrimary,
      // What is chosen in a list wears a light tint of the accent.
      controlItemBgActive: c.secondaryContainer,
      controlItemBgActiveHover: c.secondaryContainer,
      controlItemBgHover: over(c.onSurface, 6),
    },
    components: {
      // The action of the page is filled with the accent; a button beside it is white with a grey edge and dark words.
      Button: {
        borderRadius: corner.medium,
        borderRadiusLG: corner.medium,
        borderRadiusSM: corner.small,
        fontWeight: 500,
        primaryShadow: 'none',
        defaultShadow: 'none',
        dangerShadow: 'none',
        colorPrimary: c.primary,
        colorPrimaryHover: over(c.primary, 90, c.onPrimary),
        colorPrimaryActive: over(c.primary, 84, c.onPrimary),
        primaryColor: c.onPrimary,
        defaultColor: c.onSurface,
        defaultBg: c.surface,
        defaultBorderColor: c.outlineVariant,
        defaultHoverColor: c.onSurface,
        defaultHoverBorderColor: c.fieldLine,
        defaultHoverBg: c.surfaceContainer,
        defaultActiveColor: c.onSurface,
        defaultActiveBorderColor: c.fieldLine,
        defaultActiveBg: c.surfaceContainerHigh,
      },
      Input: { activeBorderColor: c.primary, hoverBorderColor: c.outline, activeShadow: `0 0 0 1px ${c.primary}` },
      Select: { activeBorderColor: c.primary, hoverBorderColor: c.outline, activeOutlineColor: 'transparent', optionSelectedBg: c.secondaryContainer, optionSelectedColor: c.onSecondaryContainer },
      Checkbox: { borderRadiusSM: 3, colorPrimary: c.primary, colorPrimaryHover: c.primary, colorWhite: c.onPrimary },
      Switch: { colorPrimary: c.primary, colorPrimaryHover: c.primary },
      Tabs: { inkBarColor: c.primary, itemSelectedColor: c.primary, itemHoverColor: c.onSurface, itemActiveColor: c.primary, itemColor: c.onSurfaceVariant, horizontalItemPadding: '10px 0', horizontalItemGutter: 24 },
      Modal: { borderRadiusLG: corner.extraLarge, contentBg: raised, headerBg: raised, footerBg: raised, titleFontSize: 18 },
      Drawer: { colorBgElevated: raised },
      Dropdown: { borderRadiusLG: corner.medium },
      Popover: { borderRadiusLG: corner.large },
      Tooltip: { colorBgSpotlight: c.inverseSurface, colorTextLightSolid: c.inverseOnSurface, borderRadius: corner.small },
      // A message on the page lies on a light tint of its hue and has no frame: its sign and its words say what it is.
      Alert: {
        borderRadiusLG: corner.medium,
        colorInfoBg: over(c.info, 6, c.surface),
        colorInfoBorder: 'transparent',
        colorSuccessBg: over(c.markGreen, 9, c.surface),
        colorSuccessBorder: 'transparent',
        colorWarningBg: over(c.markYellow, 13, c.surface),
        colorWarningBorder: 'transparent',
        colorErrorBg: over(c.markRed, 7, c.surface),
        colorErrorBorder: 'transparent',
      },
      Notification: { borderRadiusLG: corner.large, colorBgElevated: raised },
      Progress: { defaultColor: c.primary, remainingColor: c.surfaceContainerHighest },
    },
  };
}

export const themes: Record<string, ThemeConfig> = { light: config('light'), dark: config('dark') };

type Tokens = ReturnType<typeof antd.useToken>['token'];

/** Publishes the active scheme as CSS variables on <html>, so plain CSS (and everything in a portal) can use it. */
export function publishVariables(name: string, token: Tokens): void {
  const dark = name === 'dark';
  const c = schemes[dark ? 'dark' : 'light'];
  const values: Record<string, string> = {
    // The canvas and what lies on it.
    '--dlp-bg': c.canvas,
    '--dlp-surface': c.surface,
    '--dlp-surface-low': c.surfaceContainerLow,
    '--dlp-surface-2': c.surfaceContainer,
    '--dlp-surface-3': c.surfaceContainerHigh,
    '--dlp-surface-4': c.surfaceContainerHighest,
    '--dlp-elevated': dark ? c.surfaceContainerHigh : c.surface,
    '--dlp-border': c.fieldLine,
    '--dlp-border-soft': c.outlineVariant,
    '--dlp-line': c.hairline,
    '--dlp-text': c.onSurface,
    '--dlp-text-2': c.onSurfaceVariant,
    '--dlp-text-3': c.outline,
    '--dlp-primary': c.primary,
    '--dlp-blue': c.info,
    '--dlp-on-primary': c.onPrimary,
    '--dlp-primary-text': c.primary,
    '--dlp-primary-soft': c.primaryContainer,
    '--dlp-on-primary-soft': c.onPrimaryContainer,
    '--dlp-primary-soft-hover': over(c.primary, 24),
    '--dlp-selected': c.secondaryContainer,
    '--dlp-on-selected': c.onSecondaryContainer,
    '--dlp-danger': c.error,
    '--dlp-on-danger': c.onError,
    '--dlp-danger-soft': c.errorContainer,
    '--dlp-warning': c.warning,
    '--dlp-success': c.tertiary,
    '--dlp-success-soft': c.tertiaryContainer,
    '--dlp-severe': c.severe,
    '--dlp-info': c.note,
    '--dlp-mark-danger': c.markRed,
    '--dlp-mark-severe': c.markOrange,
    '--dlp-mark-warning': c.markYellow,
    '--dlp-mark-success': c.markGreen,
    // What lies under the pointer, and what is pressed.
    '--dlp-hover': over(c.onSurface, 6),
    '--dlp-pressed': over(c.onSurface, 10),
    // The navigation is a panel of emerald green; app.css gives the common variables these values inside it.
    '--dlp-sidebar': c.nav,
    '--dlp-sidebar-text': c.onNav,
    '--dlp-nav-strong': c.onNavStrong,
    '--dlp-nav-quiet': c.onNavQuiet,
    '--dlp-nav-selected': c.navSelected,
    '--dlp-on-nav-selected': c.onNavSelected,
    '--dlp-nav-accent': c.navAccent,
    '--dlp-nav-current': over(c.onNavStrong, 16),
    '--dlp-nav-hover': over(c.onNavStrong, 9),
    '--dlp-nav-line': over(c.onNavStrong, 20),
    '--dlp-nav-ok': c.navOk,
    '--dlp-nav-mark': c.navMark,
    '--dlp-on-nav-mark': c.onNavMark,
    '--dlp-glow': over(c.primary, 30),
    '--dlp-radius-xs': corner.extraSmall + 'px',
    '--dlp-radius': corner.small + 'px',
    '--dlp-radius-md': corner.medium + 'px',
    '--dlp-radius-lg': corner.large + 'px',
    '--dlp-radius-xl': corner.extraLarge + 'px',
    '--dlp-font': token.fontFamily,
    '--dlp-mono': "'Roboto Mono', 'JetBrains Mono', 'Cascadia Mono', 'Consolas', ui-monospace, monospace",
    '--dlp-shadow': dark ? '0 1px 2px rgba(0, 0, 0, 0.5), 0 6px 16px rgba(0, 0, 0, 0.35)' : '0 1px 2px rgba(16, 24, 40, 0.06), 0 4px 12px rgba(16, 24, 40, 0.08)',
    // The sign-in page (built after the owner's picture of 25.11.2026): a panel of a dark blue, the same in both
    // schemes, with the mark of the system and the channels as chips.
    '--dlp-hero': '#041e49',
    '--dlp-on-hero': '#ffffff',
    '--dlp-on-hero-2': '#a8c7fa',
    '--dlp-hero-mark': '#0b57d0',
    '--dlp-hero-chip': '#c2e7ff',
    '--dlp-hero-chip-2': '#d3e3fd',
    '--dlp-on-hero-chip': '#041e49',
    '--dlp-hero-line': over('#ffffff', 16),
  };
  const root = document.documentElement;
  for (const [key, value] of Object.entries(values)) root.style.setProperty(key, value);
  root.dataset.theme = dark ? 'dark' : 'light';
  root.style.colorScheme = root.dataset.theme;
  // The bar of a phone's browser takes the colour of the top bar.
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', c.surface);
}

/** Chart colours follow the theme through the CSS variables; severity keeps its fixed hues. */
export const chartColors = {
  line: 'var(--dlp-primary)',
  bars: 'var(--dlp-primary)',
  grid: 'var(--dlp-line)',
  severity: { critical: 'var(--dlp-mark-danger)', high: 'var(--dlp-mark-severe)', medium: 'var(--dlp-mark-warning)', low: 'var(--dlp-mark-success)' } as Record<string, string>,
};
