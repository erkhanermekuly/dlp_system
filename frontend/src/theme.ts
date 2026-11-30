import { theme as antd, type ThemeConfig } from 'antd';

/**
 * Look of the console: Fluent 2, the design system of Microsoft (owner, 30.11.2026: «Дизайн система Microsoft
 * используй. Изумрудный совсем не то»). Ant Design stays the library (ТЗ 2.1 names it); Fluent is the look — its
 * colours, type, corners, shadows and density — given to the components here and in app.css. What it is made of:
 *
 * - colour: the neutral greys of Fluent and one accent — the Microsoft blue of the Fluent brand ramp (#0F6CBD) — for
 *   what is pressed, chosen and linked; a hue appears only where it says something (a severity, a state, a failure);
 * - the frame: a white top bar across the window with the mark and the name of the system, a white navigation below it
 *   on the left, the page on a light grey canvas, its cards white with Fluent's shadow; the open section is marked as
 *   Fluent marks it — a short blue bar on the left, a grey veil, the filled icon in blue and the label in semibold;
 * - shape: Fluent's corners — 4 for controls, chips and marks, 8 for cards and dialogs; a counter is round;
 * - density: controls 32 high (Fluent's medium size), rows of a table 44, the top bar 48;
 * - type: Segoe UI, the face of Windows and of Fluent (on Windows 11 its variable cut); it has the Cyrillic letters of
 *   Russian and Kazakh. The console serves no face of its own: it is on every computer of the university;
 * - icons: Fluent System Icons, drawn by the console itself (components/icons.tsx, scripts/symbols.mjs).
 *
 * The names of the colour roles are kept from the earlier schemes, because pages and components read them as CSS
 * variables. Colours live here and nowhere else; pages use components and the variables that publishVariables() gives.
 */
type Scheme = Record<
  // The accent: the fill of the main button, of what is on (a switch, a box), and its text on the page (a link).
  | 'primary'
  | 'primaryText'
  | 'onPrimary'
  | 'primaryContainer'
  | 'onPrimaryContainer'
  // What is chosen in a list or a group of chips.
  | 'secondaryContainer'
  | 'onSecondaryContainer'
  // Success.
  | 'tertiary'
  | 'tertiaryContainer'
  | 'onTertiaryContainer'
  | 'error'
  | 'onError'
  | 'errorContainer'
  | 'onErrorContainer'
  // The blue of a state that is new or going on, and of a note that only informs.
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
  // The edges of a field one types into, and its lower edge — darker, as Fluent draws it.
  | 'fieldLine'
  | 'fieldBottom'
  // The line that only divides: the rows of a table, the head of a card.
  | 'hairline'
  | 'inverseSurface'
  | 'inverseOnSurface'
  // The ring of the keyboard: black on the light scheme, white on the dark one.
  | 'focus'
  // Hues of meaning: a warning, a severe finding, a note.
  | 'warning'
  | 'severe'
  | 'note'
  // The same meanings as marks: a dot, a bar, a part of a chart. Brighter than text may be.
  | 'markRed'
  | 'markOrange'
  | 'markYellow'
  | 'markGreen'
  // The canvas the cards of a page lie on, and the top bar over the whole window.
  | 'canvas'
  | 'header'
  // The navigation: its ground, its words (usual, strong, quiet), what lies under the pointer and the open section,
  // the bar that marks it, a counter and the sign that the server answers.
  | 'nav'
  | 'onNav'
  | 'onNavStrong'
  | 'onNavQuiet'
  | 'navHover'
  | 'navSelected'
  | 'onNavSelected'
  | 'navAccent'
  | 'navOk'
  // The mark of the system: a red tile with a white shield (owner, 27.11.2026: «пусть будет красным. Это значок»).
  | 'navMark'
  | 'onNavMark'
  // The rail of the groups, dark as the app bar of Teams in both schemes (owner, 30.11.2026: «Две полосы, как в
  // Teams»): its ground, its words, what lies under the pointer, the open group, its blue, the red of a count.
  | 'rail'
  | 'onRail'
  | 'onRailStrong'
  | 'railHover'
  | 'railCurrent'
  | 'railAccent'
  | 'railBadge',
  string
>;

const schemes: Record<'light' | 'dark', Scheme> = {
  // Fluent's web light theme: the brand ramp of Microsoft blue, the neutral greys, the status colours.
  light: {
    primary: '#0f6cbd',
    primaryText: '#0f6cbd',
    onPrimary: '#ffffff',
    primaryContainer: '#ebf3fc',
    onPrimaryContainer: '#115ea3',
    secondaryContainer: '#ebf3fc',
    onSecondaryContainer: '#115ea3',
    tertiary: '#0e700e',
    tertiaryContainer: '#f1faf1',
    onTertiaryContainer: '#0a5a0a',
    error: '#b10e1c',
    onError: '#ffffff',
    errorContainer: '#fdf3f4',
    onErrorContainer: '#6e0811',
    info: '#0f6cbd',
    surface: '#ffffff',
    onSurface: '#242424',
    onSurfaceVariant: '#616161',
    surfaceContainerLow: '#fafafa',
    surfaceContainer: '#f5f5f5',
    surfaceContainerHigh: '#ebebeb',
    surfaceContainerHighest: '#e0e0e0',
    outline: '#707070',
    outlineVariant: '#d1d1d1',
    fieldLine: '#d1d1d1',
    fieldBottom: '#616161',
    hairline: '#e0e0e0',
    inverseSurface: '#242424',
    inverseOnSurface: '#ffffff',
    focus: '#000000',
    warning: '#8a5300',
    severe: '#c43501',
    note: '#6e44ae',
    markRed: '#c50f1f',
    markOrange: '#f7630c',
    markYellow: '#eaa300',
    markGreen: '#107c10',
    canvas: '#f5f5f5',
    header: '#ffffff',
    nav: '#ffffff',
    onNav: '#424242',
    onNavStrong: '#242424',
    onNavQuiet: '#616161',
    navHover: '#f5f5f5',
    navSelected: '#ebebeb',
    onNavSelected: '#242424',
    navAccent: '#0f6cbd',
    navOk: '#107c10',
    navMark: '#d13438',
    onNavMark: '#ffffff',
    rail: '#1f1f1f',
    onRail: '#d6d6d6',
    onRailStrong: '#ffffff',
    railHover: '#2e2e2e',
    railCurrent: '#383838',
    railAccent: '#479ef5',
    railBadge: '#d13438',
  },
  // Fluent's web dark theme.
  dark: {
    primary: '#115ea3',
    primaryText: '#479ef5',
    onPrimary: '#ffffff',
    primaryContainer: '#082338',
    onPrimaryContainer: '#96c6fa',
    secondaryContainer: '#082338',
    onSecondaryContainer: '#96c6fa',
    tertiary: '#54b054',
    tertiaryContainer: '#052505',
    onTertiaryContainer: '#9fd89f',
    error: '#e37d80',
    onError: '#000000',
    errorContainer: '#3b0509',
    onErrorContainer: '#eeacb2',
    info: '#479ef5',
    surface: '#292929',
    onSurface: '#ffffff',
    onSurfaceVariant: '#d6d6d6',
    surfaceContainerLow: '#2e2e2e',
    surfaceContainer: '#333333',
    surfaceContainerHigh: '#3d3d3d',
    surfaceContainerHighest: '#474747',
    outline: '#adadad',
    outlineVariant: '#666666',
    fieldLine: '#666666',
    fieldBottom: '#adadad',
    hairline: '#3d3d3d',
    inverseSurface: '#ffffff',
    inverseOnSurface: '#242424',
    focus: '#ffffff',
    warning: '#f8c560',
    severe: '#faa06b',
    note: '#c8a4f0',
    markRed: '#dc626d',
    markOrange: '#f98845',
    markYellow: '#f2c661',
    markGreen: '#54b054',
    canvas: '#141414',
    header: '#1f1f1f',
    nav: '#1f1f1f',
    onNav: '#d6d6d6',
    onNavStrong: '#ffffff',
    onNavQuiet: '#adadad',
    navHover: '#2e2e2e',
    navSelected: '#333333',
    onNavSelected: '#ffffff',
    navAccent: '#479ef5',
    navOk: '#54b054',
    navMark: '#d13438',
    onNavMark: '#ffffff',
    rail: '#0a0a0a',
    onRail: '#d6d6d6',
    onRailStrong: '#ffffff',
    railHover: '#1f1f1f',
    railCurrent: '#292929',
    railAccent: '#479ef5',
    railBadge: '#d13438',
  },
};

/** Segoe UI, as Fluent names it for the web; the variable cut of Windows 11 first. */
const face = "'Segoe UI Variable Text', 'Segoe UI', 'Segoe UI Web (West European)', -apple-system, BlinkMacSystemFont, Roboto, 'Helvetica Neue', sans-serif";
const mono = "'Cascadia Mono', Consolas, 'Courier New', ui-monospace, monospace";

/** Fluent's corners: 2 for the smallest marks, 4 for controls, 8 for cards and dialogs. */
const corner = { extraSmall: 2, small: 4, medium: 4, large: 8, extraLarge: 8 };

/** Fluent's shadows (shadow2, shadow4, shadow16, shadow64): an ambient and a key shadow. */
const shadow = (dark: boolean, near: number, far: number, blur = near * 2) => {
  const [ambient, key] = dark ? [0.24, 0.28] : [0.12, 0.14];
  return `0 0 ${near > 8 ? 8 : 2}px rgba(0, 0, 0, ${ambient}), 0 ${far}px ${blur}px rgba(0, 0, 0, ${key})`;
};

/** A colour laid over what is under it: what lies under the pointer, what is pressed, a light tint of a hue. */
const over = (colour: string, share: number, under = 'transparent') => `color-mix(in srgb, ${colour} ${share}%, ${under})`;

function config(name: 'light' | 'dark'): ThemeConfig {
  const c = schemes[name];
  const dark = name === 'dark';
  // What floats over the page (a menu, a dialog, a notice): white with a shadow in the light scheme, a tone lighter
  // than the cards in the dark one.
  const raised = dark ? c.surfaceContainerLow : c.surface;
  const hover = dark ? '#0f6cbd' : '#115ea3';
  const pressed = dark ? '#0c3b5e' : '#0c3b5e';
  return {
    algorithm: dark ? antd.darkAlgorithm : antd.defaultAlgorithm,
    token: {
      borderRadius: corner.small,
      borderRadiusSM: corner.extraSmall,
      borderRadiusLG: corner.large,
      fontFamily: face,
      fontFamilyCode: mono,
      fontSize: 14,
      fontWeightStrong: 600,
      controlHeight: 32,
      controlHeightSM: 24,
      controlHeightLG: 40,
      wireframe: false,
      motionDurationMid: '0.15s',
      colorPrimary: c.primary,
      colorLink: c.primaryText,
      colorLinkHover: dark ? '#62abf5' : '#115ea3',
      colorLinkActive: dark ? '#77b7f7' : '#0c3b5e',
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
      // What is chosen in a list wears a light grey, as in Fluent's lists; the tick says it is chosen.
      controlItemBgActive: dark ? '#383838' : '#ebebeb',
      controlItemBgActiveHover: dark ? '#3d3d3d' : '#e0e0e0',
      controlItemBgHover: dark ? '#3d3d3d' : '#f5f5f5',
      controlOutline: over(c.primary, 20),
      boxShadow: shadow(dark, 16, 8),
      boxShadowSecondary: shadow(dark, 16, 8),
      boxShadowTertiary: shadow(dark, 2, 1),
    },
    components: {
      // Fluent's buttons: semibold words, 4 corners; the primary one is brand blue, the others white with a grey edge.
      Button: {
        borderRadius: corner.small,
        borderRadiusLG: corner.small,
        borderRadiusSM: corner.small,
        fontWeight: 600,
        paddingInline: 12,
        paddingInlineSM: 8,
        primaryShadow: 'none',
        defaultShadow: 'none',
        dangerShadow: 'none',
        colorPrimary: c.primary,
        colorPrimaryHover: hover,
        colorPrimaryActive: pressed,
        primaryColor: c.onPrimary,
        defaultColor: c.onSurface,
        defaultBg: c.surface,
        defaultBorderColor: c.outlineVariant,
        defaultHoverColor: c.onSurface,
        defaultHoverBorderColor: dark ? '#757575' : '#c7c7c7',
        defaultHoverBg: dark ? '#3d3d3d' : '#f5f5f5',
        defaultActiveColor: c.onSurface,
        defaultActiveBorderColor: dark ? '#6b6b6b' : '#b3b3b3',
        defaultActiveBg: dark ? '#1f1f1f' : '#e0e0e0',
        textHoverBg: dark ? '#3d3d3d' : '#f5f5f5',
        textTextHoverColor: c.onSurface,
      },
      Input: { activeBorderColor: c.fieldLine, hoverBorderColor: dark ? '#757575' : '#c7c7c7', activeShadow: 'none', paddingInline: 10 },
      InputNumber: { activeBorderColor: c.fieldLine, hoverBorderColor: dark ? '#757575' : '#c7c7c7', activeShadow: 'none' },
      DatePicker: { activeBorderColor: c.fieldLine, hoverBorderColor: dark ? '#757575' : '#c7c7c7', activeShadow: 'none' },
      Select: {
        activeBorderColor: c.fieldLine,
        hoverBorderColor: dark ? '#757575' : '#c7c7c7',
        activeOutlineColor: 'transparent',
        optionSelectedBg: dark ? '#383838' : '#ebebeb',
        optionSelectedColor: c.onSurface,
        optionSelectedFontWeight: 600,
        optionActiveBg: dark ? '#3d3d3d' : '#f5f5f5',
        optionPadding: '6px 10px',
      },
      Checkbox: { borderRadiusSM: corner.extraSmall, colorPrimary: c.primary, colorPrimaryHover: hover, colorWhite: c.onPrimary, colorBorder: c.onSurfaceVariant },
      Radio: { colorPrimary: c.primary, colorBorder: c.onSurfaceVariant },
      Switch: { colorPrimary: c.primary, colorPrimaryHover: hover, trackHeight: 20, trackMinWidth: 40, handleSize: 14, colorTextQuaternary: c.onSurfaceVariant, colorTextTertiary: c.onSurface },
      // Fluent's tabs: the words of the open tab semibold and dark, a blue bar of three points under it.
      Tabs: {
        inkBarColor: c.navAccent,
        itemSelectedColor: c.onSurface,
        itemHoverColor: c.onSurface,
        itemActiveColor: c.onSurface,
        itemColor: c.onSurfaceVariant,
        horizontalItemPadding: '12px 0',
        horizontalItemGutter: 28,
        titleFontSize: 14,
      },
      Modal: { borderRadiusLG: corner.extraLarge, contentBg: raised, headerBg: raised, footerBg: raised, titleFontSize: 20, titleLineHeight: 1.4, boxShadow: shadow(dark, 64, 32) },
      Drawer: { colorBgElevated: raised, boxShadowSecondary: shadow(dark, 64, 32) },
      Dropdown: { borderRadiusLG: corner.large, borderRadiusSM: corner.small, paddingBlock: 6, controlPaddingHorizontal: 10 },
      Popover: { borderRadiusLG: corner.large },
      // Fluent's tooltip is light, with a shadow, on the light scheme.
      Tooltip: { colorBgSpotlight: dark ? '#3d3d3d' : '#ffffff', colorTextLightSolid: c.onSurface, borderRadius: corner.small, boxShadowSecondary: shadow(dark, 16, 8) },
      // A message on the page is Fluent's message bar: a tint of its hue, an edge of the same hue, a coloured sign.
      Alert: {
        borderRadiusLG: corner.small,
        withDescriptionPadding: '12px 16px',
        defaultPadding: '8px 12px',
        colorInfoBg: dark ? '#333333' : '#f5f5f5',
        colorInfoBorder: dark ? '#525252' : '#e0e0e0',
        colorInfo: c.onSurfaceVariant,
        colorSuccessBg: dark ? '#052505' : '#f1faf1',
        colorSuccessBorder: dark ? '#107c10' : '#9fd89f',
        colorWarningBg: dark ? '#4a1e04' : '#fff9f5',
        colorWarningBorder: dark ? '#8a3707' : '#fdcfb4',
        colorWarning: dark ? '#faa06b' : '#bc4b09',
        colorErrorBg: dark ? '#3b0509' : '#fdf3f4',
        colorErrorBorder: dark ? '#6e0811' : '#eeacb2',
      },
      Notification: { borderRadiusLG: corner.large, colorBgElevated: raised },
      Message: { borderRadiusLG: corner.small, contentBg: raised },
      Progress: { defaultColor: c.primary, remainingColor: c.surfaceContainerHighest, lineBorderRadius: 2 },
      Avatar: { colorTextPlaceholder: c.onSurface },
      Segmented: { borderRadius: corner.small, borderRadiusSM: corner.small, itemSelectedBg: c.surface, trackBg: c.surfaceContainer },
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
    '--dlp-header': c.header,
    '--dlp-surface': c.surface,
    '--dlp-surface-low': c.surfaceContainerLow,
    '--dlp-surface-2': c.surfaceContainer,
    '--dlp-surface-3': c.surfaceContainerHigh,
    '--dlp-surface-4': c.surfaceContainerHighest,
    '--dlp-elevated': dark ? c.surfaceContainerLow : c.surface,
    '--dlp-border': c.fieldLine,
    '--dlp-field-bottom': c.fieldBottom,
    '--dlp-border-soft': c.outlineVariant,
    '--dlp-line': c.hairline,
    '--dlp-text': c.onSurface,
    '--dlp-text-2': c.onSurfaceVariant,
    '--dlp-text-3': c.outline,
    '--dlp-primary': c.primary,
    '--dlp-blue': c.info,
    '--dlp-on-primary': c.onPrimary,
    '--dlp-primary-text': c.primaryText,
    '--dlp-primary-soft': c.primaryContainer,
    '--dlp-on-primary-soft': c.onPrimaryContainer,
    '--dlp-primary-soft-hover': over(c.primaryText, 24),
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
    '--dlp-focus': c.focus,
    // What lies under the pointer, and what is pressed.
    '--dlp-hover': dark ? '#3d3d3d' : '#f5f5f5',
    '--dlp-pressed': dark ? '#1f1f1f' : '#e0e0e0',
    // The navigation; app.css gives the common variables these values inside it.
    '--dlp-sidebar': c.nav,
    '--dlp-sidebar-text': c.onNav,
    '--dlp-nav-strong': c.onNavStrong,
    '--dlp-nav-quiet': c.onNavQuiet,
    '--dlp-nav-hover': c.navHover,
    '--dlp-nav-current': c.navSelected,
    '--dlp-on-nav-selected': c.onNavSelected,
    '--dlp-nav-accent': c.navAccent,
    '--dlp-nav-line': c.hairline,
    '--dlp-nav-ok': c.navOk,
    '--dlp-nav-mark': c.navMark,
    '--dlp-on-nav-mark': c.onNavMark,
    '--dlp-rail': c.rail,
    '--dlp-rail-text': c.onRail,
    '--dlp-rail-strong': c.onRailStrong,
    '--dlp-rail-hover': c.railHover,
    '--dlp-rail-current': c.railCurrent,
    '--dlp-rail-accent': c.railAccent,
    '--dlp-rail-badge': c.railBadge,
    '--dlp-glow': over(c.primaryText, 30),
    '--dlp-radius-xs': corner.extraSmall + 'px',
    '--dlp-radius': corner.small + 'px',
    '--dlp-radius-md': corner.medium + 'px',
    '--dlp-radius-lg': corner.large + 'px',
    '--dlp-radius-xl': corner.extraLarge + 'px',
    '--dlp-font': token.fontFamily,
    '--dlp-mono': mono,
    // Fluent's shadows: a card lies on the canvas (shadow4), what floats over the page is higher (shadow16).
    '--dlp-shadow-card': shadow(dark, 2, 1),
    '--dlp-shadow-raised': shadow(dark, 4, 2),
    '--dlp-shadow': shadow(dark, 16, 8),
    // The sign-in page: a panel of the darkest blue of the Fluent brand ramp, the same in both schemes, with the mark
    // of the system and the channels as chips.
    '--dlp-hero': '#0a2e4a',
    '--dlp-on-hero': '#ffffff',
    '--dlp-on-hero-2': '#96c6fa',
    // The mark of the system is red, as in the top bar; the seal in the middle of the picture is the blue of the brand.
    '--dlp-hero-mark': c.navMark,
    '--dlp-hero-seal': '#0f6cbd',
    '--dlp-hero-chip': '#ebf3fc',
    '--dlp-hero-chip-2': '#cfe4fa',
    '--dlp-on-hero-chip': '#0c3b5e',
    '--dlp-hero-line': over('#ffffff', 16),
  };
  const root = document.documentElement;
  for (const [key, value] of Object.entries(values)) root.style.setProperty(key, value);
  root.dataset.theme = dark ? 'dark' : 'light';
  root.style.colorScheme = root.dataset.theme;
  // The bar of a phone's browser takes the colour of the top bar.
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', c.header);
}

/** Chart colours follow the theme through the CSS variables; severity keeps its fixed hues. */
export const chartColors = {
  line: 'var(--dlp-primary-text)',
  bars: 'var(--dlp-primary-text)',
  grid: 'var(--dlp-line)',
  severity: { critical: 'var(--dlp-mark-danger)', high: 'var(--dlp-mark-severe)', medium: 'var(--dlp-mark-warning)', low: 'var(--dlp-mark-success)' } as Record<string, string>,
};
