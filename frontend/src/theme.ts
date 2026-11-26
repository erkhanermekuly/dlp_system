import { theme as antd, type ThemeConfig } from 'antd';

/**
 * Look of the console: Google's design system, Material Design 3 (https://m3.material.io), laid over Ant Design
 * (decision of the owner of 25.11.2026: «возьми дизайн систему от Google»). What is taken from it:
 *
 * - colour: the roles of a Material 3 scheme (primary, secondary container, surface containers, outline…), in
 *   the values Google's own products use, light and dark;
 * - type: the sizes of its type scale, in Poppins with Montserrat for the Cyrillic letters (owner, 26.11.2026);
 * - shape: its corner scale — 4 for fields and menus, 8 for chips, 12 and 16 for cards, 28 for dialogs, a full
 *   round for buttons, the search bar and the open item of the navigation;
 * - surfaces instead of lines: the page is a sheet of «surface» on a canvas of «surface container»;
 * - the navigation is a panel of the primary blue with light words (owner, 26.11.2026: «левый сайдбар сделай
 *   голубым или синим»); the open section is a white pill on it;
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
  | 'surface'
  | 'onSurface'
  | 'onSurfaceVariant'
  | 'surfaceContainerLow'
  | 'surfaceContainer'
  | 'surfaceContainerHigh'
  | 'surfaceContainerHighest'
  | 'outline'
  | 'outlineVariant'
  // The line that only divides: the edge of a card, the rows of a table. Lighter than «outline variant», which stays
  // on what is pressed (a button, a chip); the value is the one of the owner's pictures of 26.11.2026.
  | 'hairline'
  | 'inverseSurface'
  | 'inverseOnSurface'
  // Hues of meaning the scheme has no role for: a warning, a severe finding, a note.
  | 'warning'
  | 'severe'
  | 'note'
  // The same meanings as marks: a dot, a bar, a part of a chart. Brighter than text may be, in Google's own hues.
  | 'markRed'
  | 'markOrange'
  | 'markYellow'
  | 'markGreen'
  // The canvas the sheet of a page lies on: a light blue that goes with the panel of the navigation (owner,
  // 26.11.2026: «фон тоже измени»). The fills of fields and chips stay the neutral «surface container».
  | 'canvas'
  // The panel of the navigation: a light blue with dark words, a blue-grey in the dark scheme (owner, 26.11.2026:
  // «левый сайдбар сделай голубым или синим»; of the bright blue tried first — «детский совсем», of the deep blue
  // after it — «еще другой сделай»); the words on it (usual, strong, quiet), the pill of the open section — the
  // primary colour of the scheme — and the sign that the server answers.
  | 'nav'
  | 'onNav'
  | 'onNavStrong'
  | 'onNavQuiet'
  | 'navSelected'
  | 'onNavSelected'
  | 'navOk',
  string
>;

const schemes: Record<'light' | 'dark', Scheme> = {
  light: {
    primary: '#0b57d0',
    onPrimary: '#ffffff',
    primaryContainer: '#d3e3fd',
    onPrimaryContainer: '#041e49',
    secondaryContainer: '#c2e7ff',
    onSecondaryContainer: '#001d35',
    tertiary: '#146c2e',
    tertiaryContainer: '#c4eed0',
    onTertiaryContainer: '#072711',
    error: '#b3261e',
    onError: '#ffffff',
    errorContainer: '#f9dedc',
    onErrorContainer: '#410e0b',
    surface: '#ffffff',
    onSurface: '#1f1f1f',
    onSurfaceVariant: '#444746',
    surfaceContainerLow: '#f8fafd',
    surfaceContainer: '#f0f4f9',
    surfaceContainerHigh: '#e9eef6',
    surfaceContainerHighest: '#dde3ea',
    outline: '#747775',
    outlineVariant: '#c4c7c5',
    hairline: '#dde3ea',
    inverseSurface: '#303030',
    inverseOnSurface: '#f2f2f2',
    warning: '#a56a00',
    severe: '#c4480c',
    note: '#7b3fc4',
    markRed: '#d93025',
    markOrange: '#e8710a',
    markYellow: '#f9ab00',
    markGreen: '#1e8e3e',
    canvas: '#e3ecfb',
    nav: '#c8dbfa',
    onNav: '#1b2a44',
    onNavStrong: '#041e49',
    onNavQuiet: '#47597a',
    navSelected: '#0b57d0',
    onNavSelected: '#ffffff',
    navOk: '#146c2e',
  },
  dark: {
    primary: '#a8c7fa',
    onPrimary: '#062e6f',
    primaryContainer: '#0842a0',
    onPrimaryContainer: '#d3e3fd',
    secondaryContainer: '#004a77',
    onSecondaryContainer: '#c2e7ff',
    tertiary: '#6dd58c',
    tertiaryContainer: '#0f5223',
    onTertiaryContainer: '#c4eed0',
    error: '#f2b8b5',
    onError: '#601410',
    errorContainer: '#8c1d18',
    onErrorContainer: '#f9dedc',
    surface: '#131314',
    onSurface: '#e3e3e3',
    onSurfaceVariant: '#c4c7c5',
    surfaceContainerLow: '#1b1b1b',
    surfaceContainer: '#1e1f20',
    surfaceContainerHigh: '#282a2c',
    surfaceContainerHighest: '#333537',
    outline: '#8e918f',
    outlineVariant: '#444746',
    hairline: '#2d2f31',
    inverseSurface: '#e3e3e3',
    inverseOnSurface: '#303030',
    warning: '#fdd663',
    severe: '#ffa26b',
    note: '#d7aefb',
    markRed: '#f28b82',
    markOrange: '#fcad70',
    markYellow: '#fdd663',
    markGreen: '#81c995',
    canvas: '#131a27',
    nav: '#1b2a45',
    onNav: '#d3e3fd',
    onNavStrong: '#ffffff',
    onNavQuiet: '#9bb4e0',
    navSelected: '#a8c7fa',
    onNavSelected: '#062e6f',
    navOk: '#6dd58c',
  },
};

const face = "'Poppins', 'Montserrat', 'Segoe UI Variable Text', 'Segoe UI', system-ui, -apple-system, sans-serif";

/** The corner scale of Material 3. */
const corner = { extraSmall: 4, small: 8, medium: 12, large: 16, extraLarge: 28 };

/** A colour laid over what is under it: the state layers of Material (8 % under the pointer, 12 % when pressed). */
const over = (colour: string, share: number, under = 'transparent') => `color-mix(in srgb, ${colour} ${share}%, ${under})`;

function config(name: 'light' | 'dark'): ThemeConfig {
  const c = schemes[name];
  return {
    algorithm: name === 'dark' ? antd.darkAlgorithm : antd.defaultAlgorithm,
    token: {
      borderRadius: corner.extraSmall,
      fontFamily: face,
      fontSize: 14,
      controlHeight: 40,
      wireframe: false,
      colorPrimary: c.primary,
      colorLink: c.primary,
      colorInfo: c.primary,
      colorSuccess: c.tertiary,
      colorWarning: c.warning,
      colorError: c.error,
      colorBgBase: c.surface,
      colorBgLayout: c.canvas,
      colorBgContainer: c.surface,
      colorBgElevated: c.surfaceContainer,
      colorBorder: c.outline,
      colorBorderSecondary: c.hairline,
      colorSplit: c.hairline,
      colorTextBase: c.onSurface,
      colorText: c.onSurface,
      colorTextSecondary: c.onSurfaceVariant,
      colorTextTertiary: c.outline,
      colorTextLightSolid: c.onPrimary,
      // What is chosen in a list wears the secondary container, as in a menu of Material.
      controlItemBgActive: c.secondaryContainer,
      controlItemBgActiveHover: c.secondaryContainer,
      controlItemBgHover: over(c.onSurface, 8),
    },
    components: {
      // Buttons are fully round: filled for the action of the page, outlined beside it with the label in primary.
      // The outline is «outline variant», as Material draws an outlined button now: the label names the button.
      Button: {
        borderRadius: 20,
        borderRadiusLG: 24,
        borderRadiusSM: 16,
        fontWeight: 500,
        primaryShadow: 'none',
        defaultShadow: 'none',
        dangerShadow: 'none',
        colorPrimary: c.primary,
        colorPrimaryHover: over(c.primary, 92, c.onPrimary),
        colorPrimaryActive: over(c.primary, 88, c.onPrimary),
        primaryColor: c.onPrimary,
        defaultColor: c.primary,
        defaultBg: 'transparent',
        defaultBorderColor: c.outlineVariant,
        defaultHoverColor: c.primary,
        defaultHoverBorderColor: c.outlineVariant,
        defaultHoverBg: over(c.primary, 8),
        defaultActiveColor: c.primary,
        defaultActiveBorderColor: c.outlineVariant,
        defaultActiveBg: over(c.primary, 12),
      },
      Input: { activeBorderColor: c.primary, hoverBorderColor: c.onSurface, activeShadow: `0 0 0 1px ${c.primary}` },
      Select: { activeBorderColor: c.primary, hoverBorderColor: c.onSurface, activeOutlineColor: 'transparent', optionSelectedBg: c.secondaryContainer, optionSelectedColor: c.onSecondaryContainer },
      Checkbox: { borderRadiusSM: 2, colorPrimary: c.primary, colorPrimaryHover: c.primary, colorWhite: c.onPrimary },
      Switch: { colorPrimary: c.primary, colorPrimaryHover: c.primary },
      Tabs: { inkBarColor: c.primary, itemSelectedColor: c.primary, itemHoverColor: c.onSurface, itemActiveColor: c.primary, itemColor: c.onSurfaceVariant },
      Modal: { borderRadiusLG: corner.extraLarge, contentBg: c.surfaceContainerHigh, headerBg: c.surfaceContainerHigh, footerBg: c.surfaceContainerHigh, titleFontSize: 22 },
      Drawer: { colorBgElevated: c.surfaceContainerLow },
      Dropdown: { borderRadiusLG: corner.extraSmall },
      Popover: { borderRadiusLG: corner.medium },
      Tooltip: { colorBgSpotlight: c.inverseSurface, colorTextLightSolid: c.inverseOnSurface },
      // A message on the page lies on a clean, light tint of its hue and has no frame: its sign and its words say
      // what it is. (What Ant Design derives from a dark amber is a dull beige.)
      Alert: {
        borderRadiusLG: corner.large,
        colorInfoBg: over(c.primary, 6, c.surface),
        colorInfoBorder: 'transparent',
        colorSuccessBg: over(c.markGreen, 10, c.surface),
        colorSuccessBorder: 'transparent',
        colorWarningBg: over(c.markYellow, 14, c.surface),
        colorWarningBorder: 'transparent',
        colorErrorBg: over(c.markRed, 8, c.surface),
        colorErrorBorder: 'transparent',
      },
      Notification: { borderRadiusLG: corner.medium, colorBgElevated: c.surfaceContainerHigh },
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
    '--dlp-elevated': c.surfaceContainerHigh,
    '--dlp-border': c.outline,
    '--dlp-border-soft': c.outlineVariant,
    '--dlp-line': c.hairline,
    '--dlp-text': c.onSurface,
    '--dlp-text-2': c.onSurfaceVariant,
    '--dlp-text-3': c.outline,
    '--dlp-primary': c.primary,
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
    // State layers: what lies under the pointer, and what is pressed.
    '--dlp-hover': over(c.onSurface, 8),
    '--dlp-pressed': over(c.onSurface, 12),
    // The navigation is a blue panel; app.css gives the common variables these values inside it.
    '--dlp-sidebar': c.nav,
    '--dlp-sidebar-text': c.onNav,
    '--dlp-nav-strong': c.onNavStrong,
    '--dlp-nav-quiet': c.onNavQuiet,
    '--dlp-nav-selected': c.navSelected,
    '--dlp-on-nav-selected': c.onNavSelected,
    '--dlp-nav-hover': over(c.onNavStrong, 12),
    '--dlp-nav-line': over(c.onNavStrong, 20),
    '--dlp-nav-ok': c.navOk,
    '--dlp-glow': over(c.primary, 30),
    '--dlp-radius-xs': corner.extraSmall + 'px',
    '--dlp-radius': corner.small + 'px',
    '--dlp-radius-md': corner.medium + 'px',
    '--dlp-radius-lg': corner.large + 'px',
    '--dlp-radius-xl': corner.extraLarge + 'px',
    '--dlp-font': token.fontFamily,
    '--dlp-mono': "'Roboto Mono', 'JetBrains Mono', 'Cascadia Mono', 'Consolas', ui-monospace, monospace",
    '--dlp-shadow': dark ? '0 1px 3px rgba(0, 0, 0, 0.5), 0 4px 8px 3px rgba(0, 0, 0, 0.3)' : '0 1px 2px rgba(0, 0, 0, 0.18), 0 2px 6px 2px rgba(0, 0, 0, 0.1)',
    // The sign-in page: a panel of the darkest blue of the palette, the same in both schemes, with the mark of the
    // system in primary and the channels as chips in the two light containers.
    '--dlp-hero': schemes.light.onPrimaryContainer,
    '--dlp-on-hero': schemes.light.onPrimary,
    '--dlp-on-hero-2': schemes.dark.primary,
    '--dlp-hero-mark': schemes.light.primary,
    '--dlp-hero-chip': schemes.light.secondaryContainer,
    '--dlp-hero-chip-2': schemes.light.primaryContainer,
    '--dlp-on-hero-chip': schemes.light.onPrimaryContainer,
    '--dlp-hero-line': over(schemes.light.onPrimary, 16),
  };
  const root = document.documentElement;
  for (const [key, value] of Object.entries(values)) root.style.setProperty(key, value);
  root.dataset.theme = dark ? 'dark' : 'light';
  root.style.colorScheme = root.dataset.theme;
  // The bar of a phone's browser takes the colour of the canvas.
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', c.canvas);
}

/** Chart colours follow the theme through the CSS variables; severity keeps its fixed hues. */
export const chartColors = {
  line: 'var(--dlp-primary)',
  bars: 'var(--dlp-primary)',
  grid: 'var(--dlp-line)',
  severity: { critical: 'var(--dlp-mark-danger)', high: 'var(--dlp-mark-severe)', medium: 'var(--dlp-mark-warning)', low: 'var(--dlp-mark-success)' } as Record<string, string>,
};
