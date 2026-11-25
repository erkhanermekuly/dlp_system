import { theme as antd, type ThemeConfig } from 'antd';

/**
 * Look of the console: the identity of the university's site (kaztbu.edu.kz) on Ant Design — deep navy, one gold
 * accent, headings in a serif face, square corners, labels in spaced capitals (decision of the owner of 25.11.2026:
 * «редизайн по сайту»). Dark by default, as the site opens; a light theme, like the inner pages of the site, for
 * bright rooms and printing. Colours live here and nowhere else; pages use components and the CSS variables that
 * publishVariables() derives from the active theme.
 *
 * The colours are the CSS variables of the site: --navy, --navy-dark, --blue, --gold, --gold-dark, --text, --bg.
 * Its faces are Literata for headings and Manrope for text; Manrope has no Kazakh letters (ә, ғ, қ, ң, ұ), so the
 * text is set in Onest, a face of the same build that has them. Both are served by the console itself
 * (public/brand/fonts, SIL Open Font License): the console works without the internet.
 */
const site = {
  navy: '#16355a',
  navyDark: '#0f243f',
  night: '#0b1830',
  blue: '#1e3f6e',
  gold: '#e8a020',
  goldLight: '#f0b445',
  goldDark: '#d08c12',
  text: '#172033',
  paper: '#f6f8fb',
};

const text = "'Onest', 'Segoe UI Variable Text', 'Segoe UI', system-ui, -apple-system, 'Roboto', sans-serif";
const heading = "'Literata', Georgia, Cambria, 'Times New Roman', serif";

const shared: ThemeConfig['token'] = {
  borderRadius: 0,
  fontFamily: text,
  fontSize: 14,
  controlHeight: 34,
  wireframe: false,
};

/** A button that calls to action is the gold of the site with navy lettering in both themes; none casts a shadow. */
const flat = {
  primaryShadow: 'none',
  defaultShadow: 'none',
  dangerShadow: 'none',
  primaryColor: site.navyDark,
  fontWeight: 600,
  colorPrimary: site.gold,
  colorPrimaryHover: site.goldLight,
  colorPrimaryActive: site.goldDark,
};

export const themes: Record<string, ThemeConfig> = {
  dark: {
    algorithm: antd.darkAlgorithm,
    token: {
      ...shared,
      // The dark palette mixes a colour with the background: this seed comes out as the gold of the site.
      colorPrimary: '#ffb81d',
      colorLink: site.goldLight,
      colorInfo: '#6aa9e9',
      colorSuccess: '#3ecf8e',
      colorWarning: '#ffd166',
      colorError: '#ff6b6b',
      colorBgBase: site.night,
      colorBgLayout: site.night,
      colorBgContainer: '#0f2744',
      colorBgElevated: '#143258',
      colorBorder: '#2b4a72',
      colorBorderSecondary: '#1c3557',
      colorTextBase: '#f4f7fa',
    },
    components: {
      Button: flat,
      Tabs: { inkBarColor: site.gold },
      Drawer: { colorBgElevated: '#0d213f' },
      Modal: { contentBg: '#0f2744', headerBg: '#0f2744' },
      Tooltip: { colorBgSpotlight: site.blue },
    },
  },
  light: {
    algorithm: antd.defaultAlgorithm,
    token: {
      ...shared,
      // Navy carries what is read (links, the open tab, a field in focus): gold on white is too pale to read.
      colorPrimary: site.navy,
      colorLink: site.navy,
      colorInfo: site.blue,
      colorSuccess: '#1a7f4e',
      colorWarning: '#b7791f',
      colorError: '#c53030',
      colorBgLayout: site.paper,
      colorBgContainer: '#ffffff',
      colorBorder: '#cdd6e2',
      colorBorderSecondary: '#e2e8f0',
      colorTextBase: site.text,
    },
    components: {
      Button: flat,
      Tabs: { inkBarColor: site.gold },
    },
  },
};

/**
 * The fixed colours of meaning and of the frame. A hue of meaning stands for a state and is not used for
 * decoration. The navigation column and its accents are those of the site's header in both themes.
 */
const semantic = {
  dark: { severe: '#ff7a45', info: '#a78bfa', sidebar: '#081428', sidebarText: '#b9c5d6', sidebarMuted: '#8494ab', grid: 'rgba(255, 255, 255, 0.028)', glow: 'rgba(232, 160, 32, 0.35)' },
  light: { severe: '#c2410c', info: '#6d28d9', sidebar: site.navyDark, sidebarText: '#c3cddb', sidebarMuted: '#8fa0b8', grid: 'rgba(22, 53, 90, 0.035)', glow: 'rgba(22, 53, 90, 0.25)' },
};

type Tokens = ReturnType<typeof antd.useToken>['token'];

/** Publishes the active theme as CSS variables on <html>, so plain CSS (and everything in a portal) can use it. */
export function publishVariables(name: string, token: Tokens): void {
  const light = name === 'light';
  const extra = semantic[light ? 'light' : 'dark'];
  const values: Record<string, string> = {
    '--dlp-bg': token.colorBgLayout,
    '--dlp-surface': token.colorBgContainer,
    '--dlp-surface-2': token.colorFillQuaternary,
    '--dlp-surface-3': token.colorFillTertiary,
    '--dlp-elevated': token.colorBgElevated,
    '--dlp-border': token.colorBorder,
    '--dlp-border-soft': token.colorBorderSecondary,
    '--dlp-text': token.colorText,
    '--dlp-text-2': token.colorTextSecondary,
    '--dlp-text-3': token.colorTextTertiary,
    '--dlp-primary': light ? token.colorPrimary : site.gold,
    '--dlp-primary-text': light ? token.colorPrimaryText : site.goldLight,
    '--dlp-primary-soft': token.colorPrimaryBg,
    '--dlp-primary-soft-hover': token.colorPrimaryBgHover,
    '--dlp-danger': token.colorError,
    '--dlp-danger-soft': token.colorErrorBg,
    '--dlp-warning': token.colorWarning,
    '--dlp-success': token.colorSuccess,
    '--dlp-success-soft': token.colorSuccessBg,
    '--dlp-severe': extra.severe,
    '--dlp-info': extra.info,
    // The accent of the site: gold, and the navy that is written on it.
    '--dlp-accent': site.gold,
    '--dlp-accent-strong': site.goldDark,
    '--dlp-on-accent': site.navyDark,
    '--dlp-sidebar': extra.sidebar,
    '--dlp-sidebar-text': extra.sidebarText,
    '--dlp-sidebar-muted': extra.sidebarMuted,
    '--dlp-sidebar-active': 'rgba(232, 160, 32, 0.13)',
    // The first screen of the site, for the sign-in page: the same in both themes.
    '--dlp-hero': site.night,
    '--dlp-hero-light': site.blue,
    '--dlp-grid': extra.grid,
    '--dlp-glow': extra.glow,
    '--dlp-radius': token.borderRadius + 'px',
    '--dlp-radius-lg': token.borderRadiusLG + 'px',
    '--dlp-font': token.fontFamily,
    '--dlp-heading': heading,
    '--dlp-mono': "'JetBrains Mono', 'Cascadia Mono', 'Consolas', ui-monospace, monospace",
    '--dlp-shadow': token.boxShadowSecondary,
  };
  const root = document.documentElement;
  for (const [key, value] of Object.entries(values)) root.style.setProperty(key, value);
  root.dataset.theme = light ? 'light' : 'dark';
  root.style.colorScheme = root.dataset.theme;
}

/** Chart colours follow the theme through the CSS variables; severity keeps its fixed hues. */
export const chartColors = {
  line: 'var(--dlp-primary)',
  bars: 'var(--dlp-primary)',
  grid: 'var(--dlp-border-soft)',
  severity: { critical: 'var(--dlp-danger)', high: 'var(--dlp-severe)', medium: 'var(--dlp-warning)', low: 'var(--dlp-success)' } as Record<string, string>,
};
