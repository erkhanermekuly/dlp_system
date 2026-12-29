import { theme as antd, type ThemeConfig } from 'antd';

/** The console palette is shared by Ant Design and the CSS components through publishVariables(). */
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
  // A visible keyboard focus ring for both schemes.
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
  | 'navMark'
  | 'onNavMark'
  // Navigation and its counters.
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
  light: {
    primary: '#245cb4',
    primaryText: '#1e54a6',
    onPrimary: '#ffffff',
    primaryContainer: '#edf3fd',
    onPrimaryContainer: '#204a8b',
    secondaryContainer: '#e7effb',
    onSecondaryContainer: '#204a8b',
    tertiary: '#0e700e',
    tertiaryContainer: '#f1faf1',
    onTertiaryContainer: '#0a5a0a',
    error: '#b10e1c',
    onError: '#ffffff',
    errorContainer: '#fdf3f4',
    onErrorContainer: '#6e0811',
    info: '#245cb4',
    surface: '#ffffff',
    onSurface: '#18263a',
    onSurfaceVariant: '#46566c',
    surfaceContainerLow: '#f9fbfd',
    surfaceContainer: '#f1f5fa',
    surfaceContainerHigh: '#e8eef6',
    surfaceContainerHighest: '#dce5f0',
    outline: '#5c6b80',
    outlineVariant: '#cbd6e4',
    fieldLine: '#cbd6e4',
    fieldBottom: '#718096',
    hairline: '#dce4ee',
    inverseSurface: '#18263a',
    inverseOnSurface: '#ffffff',
    focus: '#245cb4',
    warning: '#8a5300',
    severe: '#c43501',
    note: '#6e44ae',
    markRed: '#c50f1f',
    markOrange: '#f7630c',
    markYellow: '#eaa300',
    markGreen: '#107c10',
    canvas: '#f2f5f9',
    header: '#ffffff',
    nav: '#f9fbfd',
    onNav: '#46566c',
    onNavStrong: '#18263a',
    onNavQuiet: '#5c6b80',
    navHover: '#edf2f8',
    navSelected: '#e5eefb',
    onNavSelected: '#204a8b',
    navAccent: '#245cb4',
    navOk: '#107c10',
    navMark: '#d13438',
    onNavMark: '#ffffff',
    rail: '#142238',
    onRail: '#c5d1e1',
    onRailStrong: '#ffffff',
    railHover: '#1c2c44',
    railCurrent: '#253a59',
    railAccent: '#83b9ff',
    railBadge: '#d13438',
  },
  dark: {
    primary: '#59f5c1',
    primaryText: '#70ffcf',
    onPrimary: '#051912',
    primaryContainer: '#10382e',
    onPrimaryContainer: '#afffe3',
    secondaryContainer: '#12382f',
    onSecondaryContainer: '#bfffea',
    tertiary: '#54f1bb',
    tertiaryContainer: '#103229',
    onTertiaryContainer: '#98ffda',
    error: '#ff8079',
    onError: '#170806',
    errorContainer: '#391c1b',
    onErrorContainer: '#ffaea8',
    info: '#79e9db',
    surface: '#0c1214',
    onSurface: '#f5f7f7',
    onSurfaceVariant: '#c3cccf',
    surfaceContainerLow: '#0d1315',
    surfaceContainer: '#182023',
    surfaceContainerHigh: '#222e31',
    surfaceContainerHighest: '#324143',
    outline: '#a3b1b5',
    outlineVariant: '#526165',
    fieldLine: '#778285',
    fieldBottom: '#92aaa8',
    hairline: '#414b4e',
    inverseSurface: '#f5f7f7',
    inverseOnSurface: '#091011',
    focus: '#67ffcf',
    warning: '#ffc35c',
    severe: '#ff9936',
    note: '#c7afff',
    markRed: '#ff7169',
    markOrange: '#ff952f',
    markYellow: '#ffc461',
    markGreen: '#52f5bb',
    canvas: '#070b0d',
    header: '#0a0f11',
    nav: '#080d0f',
    onNav: '#f2f6f5',
    onNavStrong: '#ffffff',
    onNavQuiet: '#a7b7b6',
    navHover: '#142523',
    navSelected: '#102d26',
    onNavSelected: '#f5fffc',
    navAccent: '#62ffce',
    navOk: '#5affa9',
    navMark: '#62ffce',
    onNavMark: '#091410',
    rail: '#0a0f11',
    onRail: '#f4f7f7',
    onRailStrong: '#ffffff',
    railHover: '#142523',
    railCurrent: '#102820',
    railAccent: '#62ffce',
    railBadge: '#dd4d48',
  },
};

/** System type with Russian and Kazakh support. */
const face = "'Segoe UI Variable Text', 'Segoe UI', system-ui, sans-serif";
const mono = "'Cascadia Mono', Consolas, 'Courier New', ui-monospace, monospace";

const corner = { extraSmall: 3, small: 6, medium: 8, large: 10, extraLarge: 12 };

const shadow = (dark: boolean, near: number, far: number, blur = near * 2) => {
  const [ambient, key] = dark ? [0.18, 0.28] : [0.04, 0.09];
  return `0 1px ${near > 8 ? 8 : 2}px rgba(10, 24, 44, ${ambient}), 0 ${far}px ${blur}px rgba(10, 24, 44, ${key})`;
};

/** A colour laid over what is under it: what lies under the pointer, what is pressed, a light tint of a hue. */
const over = (colour: string, share: number, under = 'transparent') => `color-mix(in srgb, ${colour} ${share}%, ${under})`;

function config(name: 'light' | 'dark'): ThemeConfig {
  const c = schemes[name];
  const dark = name === 'dark';
  // What floats over the page (a menu, a dialog, a notice): white with a shadow in the light scheme, a tone lighter
  // than the cards in the dark one.
  const raised = dark ? c.surfaceContainerLow : c.surface;
  const hover = dark ? '#8cffd5' : '#1c4e9f';
  const pressed = dark ? '#38dba2' : '#183f80';
  const raisedBorder = dark ? '#70ffcf' : '#a8b8cf';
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
      colorLinkHover: dark ? '#a6ffe3' : hover,
      colorLinkActive: dark ? '#ccffed' : pressed,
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
      colorTextPlaceholder: c.outline,
      colorTextLightSolid: c.onPrimary,
      controlItemBgActive: c.secondaryContainer,
      controlItemBgActiveHover: c.surfaceContainerHighest,
      controlItemBgHover: c.surfaceContainer,
      controlOutline: over(c.primary, 20),
      boxShadow: shadow(dark, 16, 8),
      boxShadowSecondary: shadow(dark, 16, 8),
      boxShadowTertiary: shadow(dark, 2, 1),
    },
    components: {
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
        defaultHoverBorderColor: raisedBorder,
        defaultHoverBg: c.surfaceContainer,
        defaultActiveColor: c.onSurface,
        defaultActiveBorderColor: c.fieldBottom,
        defaultActiveBg: c.surfaceContainerHigh,
        textHoverBg: c.surfaceContainer,
        textTextHoverColor: c.onSurface,
      },
      Input: { activeBorderColor: c.fieldLine, hoverBorderColor: raisedBorder, activeShadow: 'none', paddingInline: 10 },
      InputNumber: { activeBorderColor: c.fieldLine, hoverBorderColor: raisedBorder, activeShadow: 'none' },
      DatePicker: { activeBorderColor: c.fieldLine, hoverBorderColor: raisedBorder, activeShadow: 'none' },
      Select: {
        activeBorderColor: c.fieldLine,
        hoverBorderColor: raisedBorder,
        activeOutlineColor: 'transparent',
        optionSelectedBg: c.secondaryContainer,
        optionSelectedColor: c.onSurface,
        optionSelectedFontWeight: 600,
        optionActiveBg: c.surfaceContainer,
        optionPadding: '6px 10px',
      },
      Checkbox: { borderRadiusSM: corner.extraSmall, colorPrimary: c.primary, colorPrimaryHover: hover, colorWhite: c.onPrimary, colorBorder: c.onSurfaceVariant },
      Radio: { colorPrimary: c.primary, colorBorder: c.onSurfaceVariant },
      Switch: { colorPrimary: c.primary, colorPrimaryHover: hover, trackHeight: 20, trackMinWidth: 40, handleSize: 14, colorTextQuaternary: c.onSurfaceVariant, colorTextTertiary: c.onSurface },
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
      Tooltip: { colorBgSpotlight: raised, colorTextLightSolid: c.onSurface, borderRadius: corner.small, boxShadowSecondary: shadow(dark, 16, 8) },
      Alert: {
        borderRadiusLG: corner.small,
        withDescriptionPadding: '12px 16px',
        defaultPadding: '8px 12px',
        colorInfoBg: c.primaryContainer,
        colorInfoBorder: c.hairline,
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
    '--dlp-hover': c.surfaceContainer,
    '--dlp-pressed': c.surfaceContainerHigh,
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
    // Floating menus and dialogs have stronger shadows than panels.
    '--dlp-shadow-card': shadow(dark, 2, 1),
    '--dlp-shadow-raised': shadow(dark, 4, 2),
    '--dlp-shadow': shadow(dark, 16, 8),
    // Sign-in illustration shared by both schemes.
    '--dlp-hero': '#081411',
    '--dlp-on-hero': '#ffffff',
    '--dlp-on-hero-2': '#ace7d5',
    '--dlp-hero-mark': c.navMark,
    '--dlp-hero-seal': '#10795e',
    '--dlp-hero-chip': '#d6fff3',
    '--dlp-hero-chip-2': '#9effda',
    '--dlp-on-hero-chip': '#063429',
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
