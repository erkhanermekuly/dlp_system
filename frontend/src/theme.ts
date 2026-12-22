import { theme as antd, type ThemeConfig } from 'antd';

/**
 * «Контур»: the console drawn as the plan of a building. What is chosen or asks to be opened is lit: a warm light in the
 * dark scheme, solid ink in the light one. The rest stands on the bare ground between thick walls. Ant Design and the
 * CSS share the palette through publishVariables().
 */
type Scheme = Record<
  // The page itself, what floats over it (a menu, a hint), what lies under the pointer and what is pressed.
  | 'ground'
  | 'raised'
  | 'hover'
  | 'pressed'
  // Words: usual ones, captions, quiet notes.
  | 'text'
  | 'textSecondary'
  | 'textQuiet'
  // What is lit: the chosen item, the main button; the words on it; the same under the pointer and pressed.
  | 'lit'
  | 'onLit'
  | 'onLitQuiet'
  | 'litHover'
  | 'litPressed'
  // Lines: the thick wall of a frame, the line between rows, the edge of a field or a button.
  | 'wall'
  | 'line'
  | 'edge'
  // The steps a light loses on its way from a door, and a bar that is not the strongest one.
  | 'glow1'
  | 'glow2'
  | 'glow3'
  | 'bar'
  // The plan of the overview: its outer walls, its rooms and the seams between them.
  | 'planWall'
  | 'room'
  | 'seam'
  // Hues of meaning. They read as words on the ground, so words and marks share them.
  | 'critical'
  | 'high'
  | 'medium'
  | 'success'
  | 'note',
  string
>;

const schemes: Record<'light' | 'dark', Scheme> = {
  light: {
    ground: '#edf0f2',
    raised: '#f8f9fa',
    hover: '#e1e6e9',
    pressed: '#d3d9de',
    text: '#171b20',
    textSecondary: '#454d55',
    textQuiet: '#4f5860',
    lit: '#171b20',
    onLit: '#f4f2ea',
    onLitQuiet: '#b9c0c6',
    litHover: '#2c333b',
    litPressed: '#3d464f',
    wall: '#cdd3d8',
    line: '#cdd3d8',
    edge: '#78828b',
    glow1: '#aab2b9',
    glow2: '#c6ccd1',
    glow3: '#dce0e4',
    bar: '#8d969e',
    planWall: '#5b646d',
    room: '#2c333b',
    seam: '#171b20',
    critical: '#b3180f',
    high: '#984300',
    medium: '#6a5c10',
    success: '#1b6a43',
    note: '#3f6178',
  },
  dark: {
    ground: '#15181c',
    raised: '#1e2328',
    hover: '#20252b',
    pressed: '#2a3037',
    text: '#ece8dc',
    textSecondary: '#b6bbbf',
    textQuiet: '#a3a9af',
    lit: '#f2eddc',
    onLit: '#15181c',
    onLitQuiet: '#4b4a42',
    litHover: '#ffffff',
    litPressed: '#ddd6bf',
    wall: '#2a3037',
    line: '#2a3037',
    edge: '#6b747d',
    glow1: '#cfcab7',
    glow2: '#8b887a',
    glow3: '#4b4b46',
    bar: '#8b887a',
    planWall: '#7d868f',
    room: '#ddd6bf',
    seam: '#15181c',
    critical: '#ff6b57',
    high: '#f0a04b',
    medium: '#d9cb8c',
    success: '#7fc79d',
    note: '#93adc0',
  },
};

/** Marks of an incident in the light of a door: the light is pale in both schemes. */
const inLight = { critical: '#b3180f', high: '#a34a00', medium: '#4b4a42', low: '#4b4a42' };

/** The mark of the system: a red tile with a white shield (owner, 27.11.2026: «пусть будет красным. Это значок»). */
const signRed = '#c8102e';

/** Both faces are part of the console (main.tsx), with the Russian and the Kazakh letters; nothing is loaded from outside. */
const face = "'Onest Variable', 'Segoe UI', system-ui, sans-serif";
const display = "'Advent Pro Variable', 'Onest Variable', 'Segoe UI', system-ui, sans-serif";
const mono = "'Cascadia Mono', Consolas, 'Courier New', ui-monospace, monospace";

const corner = { small: 3, medium: 4 };

/** A colour laid over what is under it. */
const over = (colour: string, share: number, under = 'transparent') => `color-mix(in srgb, ${colour} ${share}%, ${under})`;

function config(name: 'light' | 'dark'): ThemeConfig {
  const c = schemes[name];
  const dark = name === 'dark';
  const field = { activeBorderColor: c.lit, hoverBorderColor: c.textQuiet, activeShadow: 'none' };
  const exact = {
    colorPrimary: c.lit,
    colorPrimaryHover: c.litHover,
    colorPrimaryActive: c.litPressed,
    colorPrimaryText: c.text,
    colorPrimaryBorder: c.edge,
    colorPrimaryBg: c.pressed,
    colorPrimaryBgHover: c.pressed,
    colorLink: c.text,
    colorLinkHover: c.litHover,
    colorLinkActive: c.litPressed,
    colorInfo: c.text,
    colorSuccess: c.success,
    colorWarning: c.high,
    colorError: c.critical,
    colorErrorHover: c.critical,
    colorErrorActive: c.critical,
    colorBgLayout: c.ground,
    colorBgContainer: c.ground,
    colorBgElevated: c.raised,
    colorBorder: c.edge,
    colorBorderSecondary: c.line,
    colorText: c.text,
    colorTextSecondary: c.textSecondary,
    colorTextTertiary: c.textQuiet,
  };
  const tint = (hue: string) => over(hue, dark ? 10 : 7, c.ground);
  return {
    // The dark algorithm mixes its own shades of the seeds; the colours named here are the final ones.
    algorithm: [dark ? antd.darkAlgorithm : antd.defaultAlgorithm, (_, derived) => ({ ...derived!, ...exact })],
    token: {
      borderRadius: corner.medium,
      borderRadiusXS: corner.small,
      borderRadiusSM: corner.small,
      borderRadiusLG: corner.medium,
      fontFamily: face,
      fontFamilyCode: mono,
      fontSize: 14,
      fontWeightStrong: 600,
      lineWidth: 2,
      controlHeight: 38,
      controlHeightSM: 30,
      controlHeightLG: 46,
      wireframe: false,
      motionDurationMid: '0.15s',
      colorPrimary: c.lit,
      colorLink: c.text,
      colorInfo: c.text,
      colorSuccess: c.success,
      colorWarning: c.high,
      colorError: c.critical,
      colorBgBase: c.ground,
      colorTextBase: c.text,
      colorTextTertiary: c.textQuiet,
      colorTextPlaceholder: c.textQuiet,
      colorTextLightSolid: c.onLit,
      colorSplit: c.line,
      controlItemBgActive: c.pressed,
      controlItemBgActiveHover: c.pressed,
      controlItemBgHover: c.hover,
      controlOutline: 'transparent',
      boxShadow: 'none',
      boxShadowSecondary: 'none',
      boxShadowTertiary: 'none',
    },
    components: {
      Button: {
        fontWeight: 600,
        paddingInline: 15,
        paddingInlineSM: 10,
        primaryShadow: 'none',
        defaultShadow: 'none',
        dangerShadow: 'none',
        primaryColor: c.onLit,
        defaultColor: c.text,
        defaultBg: 'transparent',
        defaultBorderColor: c.edge,
        defaultHoverColor: c.text,
        defaultHoverBorderColor: c.lit,
        defaultHoverBg: c.hover,
        defaultActiveColor: c.text,
        defaultActiveBorderColor: c.lit,
        defaultActiveBg: c.pressed,
        textHoverBg: c.hover,
        textTextHoverColor: c.text,
        borderColorDisabled: c.line,
      },
      Input: { ...field, paddingInline: 11 },
      InputNumber: field,
      DatePicker: field,
      Select: {
        activeBorderColor: c.lit,
        hoverBorderColor: c.textQuiet,
        activeOutlineColor: 'transparent',
        optionSelectedBg: c.lit,
        optionSelectedColor: c.onLit,
        optionSelectedFontWeight: 600,
        optionActiveBg: c.hover,
        optionPadding: '7px 10px',
      },
      Checkbox: { colorPrimary: c.lit, colorPrimaryHover: c.litHover, colorWhite: c.onLit },
      Radio: { colorPrimary: c.lit },
      Switch: { colorPrimary: c.lit, colorPrimaryHover: c.litHover, handleBg: c.ground, trackHeight: 22, trackMinWidth: 42, handleSize: 16, colorTextQuaternary: c.edge, colorTextTertiary: c.textQuiet },
      Tabs: {
        itemSelectedColor: c.onLit,
        itemHoverColor: c.text,
        itemActiveColor: c.text,
        itemColor: c.text,
        horizontalItemPadding: '9px 16px',
        horizontalItemGutter: 2,
        titleFontSize: 14,
      },
      Modal: { contentBg: c.ground, headerBg: c.ground, footerBg: c.ground, titleFontSize: 28, titleLineHeight: 1.2, fontWeightStrong: 500 },
      Drawer: { colorBgElevated: c.ground },
      Dropdown: { paddingBlock: 7, controlPaddingHorizontal: 12 },
      Tooltip: { colorBgSpotlight: c.raised, colorTextLightSolid: c.text },
      Alert: {
        withDescriptionPadding: '14px 16px',
        defaultPadding: '10px 14px',
        colorInfoBg: 'transparent',
        colorInfoBorder: c.edge,
        colorSuccessBg: tint(c.success),
        colorSuccessBorder: c.success,
        colorWarningBg: tint(c.high),
        colorWarningBorder: c.high,
        colorErrorBg: tint(c.critical),
        colorErrorBorder: c.critical,
      },
      Progress: { defaultColor: c.lit, remainingColor: c.pressed, lineBorderRadius: 0 },
    },
  };
}

export const themes: Record<string, ThemeConfig> = { light: config('light'), dark: config('dark') };

type Tokens = ReturnType<typeof antd.useToken>['token'];

/** Publishes the active scheme as CSS variables on <html>, so plain CSS (and everything in a portal) can use it. */
export function publishVariables(name: string, token: Tokens): void {
  const dark = name === 'dark';
  const c = schemes[dark ? 'dark' : 'light'];
  // The hues of the other scheme read on what is lit in this one.
  const onLit = schemes[dark ? 'light' : 'dark'];
  const night = schemes.dark;
  const values: Record<string, string> = {
    '--dlp-bg': c.ground,
    '--dlp-surface': c.ground,
    '--dlp-elevated': c.raised,
    '--dlp-surface-2': c.hover,
    '--dlp-hover': c.hover,
    '--dlp-pressed': c.pressed,
    '--dlp-wall': c.wall,
    '--dlp-line': c.line,
    '--dlp-border': c.edge,
    '--dlp-text': c.text,
    '--dlp-text-2': c.textSecondary,
    '--dlp-text-3': c.textQuiet,
    '--dlp-lit': c.lit,
    '--dlp-on-lit': c.onLit,
    '--dlp-on-lit-2': c.onLitQuiet,
    '--dlp-lit-hover': c.litHover,
    '--dlp-glow-1': c.glow1,
    '--dlp-glow-2': c.glow2,
    '--dlp-glow-3': c.glow3,
    '--dlp-bar': c.bar,
    '--dlp-plan-wall': c.planWall,
    '--dlp-room': c.room,
    '--dlp-seam': c.seam,
    '--dlp-danger': c.critical,
    '--dlp-severe': c.high,
    '--dlp-warning': c.medium,
    '--dlp-success': c.success,
    '--dlp-info': c.note,
    '--dlp-on-danger': dark ? c.ground : '#ffffff',
    '--dlp-lit-danger': onLit.critical,
    '--dlp-lit-severe': onLit.high,
    '--dlp-lit-warning': onLit.medium,
    '--dlp-lit-success': onLit.success,
    '--dlp-lit-info': onLit.note,
    '--dlp-door-critical': inLight.critical,
    '--dlp-door-high': inLight.high,
    '--dlp-door-medium': inLight.medium,
    '--dlp-door-low': inLight.low,
    '--dlp-focus': c.lit,
    '--dlp-sign': signRed,
    '--dlp-on-sign': '#ffffff',
    '--dlp-radius-sm': corner.small + 'px',
    '--dlp-radius': corner.medium + 'px',
    '--dlp-font': token.fontFamily,
    '--dlp-display': display,
    '--dlp-mono': mono,
    // The sign-in page is one picture in both schemes: a dark plan, and the light of its open door on the form.
    '--dlp-gate': night.ground,
    '--dlp-on-gate': night.text,
    '--dlp-on-gate-2': night.textQuiet,
    '--dlp-gate-wall': night.planWall,
    '--dlp-gate-glow-1': night.glow1,
    '--dlp-gate-glow-2': night.glow2,
    '--dlp-gate-glow-3': night.glow3,
    '--dlp-gate-light': night.lit,
    '--dlp-on-gate-light': night.onLit,
    '--dlp-on-gate-light-2': night.onLitQuiet,
    '--dlp-gate-danger': inLight.critical,
  };
  const root = document.documentElement;
  for (const [key, value] of Object.entries(values)) root.style.setProperty(key, value);
  root.dataset.theme = dark ? 'dark' : 'light';
  root.style.colorScheme = root.dataset.theme;
  // The bar of a phone's browser takes the colour of the page.
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', c.ground);
}

/** Chart colours follow the theme through the CSS variables; severity keeps its hues. */
export const chartColors = {
  line: 'var(--dlp-lit)',
  bars: 'var(--dlp-bar)',
  grid: 'var(--dlp-line)',
  severity: { critical: 'var(--dlp-danger)', high: 'var(--dlp-severe)', medium: 'var(--dlp-warning)', low: 'var(--dlp-text-3)' } as Record<string, string>,
};
