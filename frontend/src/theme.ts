import { theme as antd, type ThemeConfig } from 'antd';

/**
 * Look of the console: Ant Design with a dark, dense, "control room" theme by default and a light one for
 * bright rooms and printing. Colours live here and nowhere else; pages use components and the CSS
 * variables that publishVariables() derives from the active theme.
 */
const shared: ThemeConfig['token'] = {
  borderRadius: 8,
  fontFamily: "'Inter', 'Segoe UI Variable Text', 'Segoe UI', system-ui, -apple-system, 'Roboto', sans-serif",
  fontSize: 14,
  controlHeight: 34,
  wireframe: false,
};

export const themes: Record<string, ThemeConfig> = {
  dark: {
    algorithm: antd.darkAlgorithm,
    token: {
      ...shared,
      colorPrimary: '#4f8cff',
      colorInfo: '#4f8cff',
      colorSuccess: '#3ecf8e',
      colorWarning: '#f5b83d',
      colorError: '#ff5c5c',
      colorBgBase: '#0a0d14',
      colorBgLayout: '#0a0d14',
      colorBgContainer: '#10151f',
      colorBgElevated: '#161c29',
      colorBorder: '#283248',
      colorBorderSecondary: '#1b2333',
      colorTextBase: '#e8edf7',
    },
    components: {
      Drawer: { colorBgElevated: '#0e131c' },
      Modal: { contentBg: '#141a26', headerBg: '#141a26' },
      Tooltip: { colorBgSpotlight: '#232c3f' },
    },
  },
  light: {
    algorithm: antd.defaultAlgorithm,
    token: {
      ...shared,
      colorPrimary: '#2563eb',
      colorInfo: '#2563eb',
      colorSuccess: '#16a34a',
      colorWarning: '#d97706',
      colorError: '#dc2626',
      colorBgLayout: '#f3f5f9',
      colorBgContainer: '#ffffff',
      colorBorder: '#d5dbe6',
      colorBorderSecondary: '#e6eaf1',
      colorTextBase: '#0f172a',
    },
  },
};

/** The fixed colours of meaning. A hue here stands for a state and is not used for decoration. */
const semantic = {
  dark: { severe: '#ff8a3d', info: '#a78bfa', sidebar: '#080b11', sidebarText: '#aab4c8', sidebarActive: '#16203a', glow: 'rgba(79, 140, 255, 0.35)' },
  light: { severe: '#ea580c', info: '#7c3aed', sidebar: '#0b1220', sidebarText: '#aab4c8', sidebarActive: '#1b2a4d', glow: 'rgba(37, 99, 235, 0.25)' },
};

type Tokens = ReturnType<typeof antd.useToken>['token'];

/** Publishes the active theme as CSS variables on <html>, so plain CSS (and everything in a portal) can use it. */
export function publishVariables(name: string, token: Tokens): void {
  const extra = semantic[name === 'light' ? 'light' : 'dark'];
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
    '--dlp-primary': token.colorPrimary,
    '--dlp-primary-text': token.colorPrimaryText,
    '--dlp-primary-soft': token.colorPrimaryBg,
    '--dlp-primary-soft-hover': token.colorPrimaryBgHover,
    '--dlp-danger': token.colorError,
    '--dlp-danger-soft': token.colorErrorBg,
    '--dlp-warning': token.colorWarning,
    '--dlp-success': token.colorSuccess,
    '--dlp-success-soft': token.colorSuccessBg,
    '--dlp-severe': extra.severe,
    '--dlp-info': extra.info,
    '--dlp-sidebar': extra.sidebar,
    '--dlp-sidebar-text': extra.sidebarText,
    '--dlp-sidebar-active': extra.sidebarActive,
    '--dlp-glow': extra.glow,
    '--dlp-radius': token.borderRadius + 'px',
    '--dlp-radius-lg': token.borderRadiusLG + 4 + 'px',
    '--dlp-font': token.fontFamily,
    '--dlp-mono': "'JetBrains Mono', 'Cascadia Mono', 'Consolas', ui-monospace, monospace",
    '--dlp-shadow': token.boxShadowSecondary,
  };
  const root = document.documentElement;
  for (const [key, value] of Object.entries(values)) root.style.setProperty(key, value);
  root.dataset.theme = name === 'light' ? 'light' : 'dark';
  root.style.colorScheme = root.dataset.theme;
}

/** Chart colours follow the theme through the CSS variables; severity keeps its fixed hues. */
export const chartColors = {
  line: 'var(--dlp-primary)',
  bars: 'var(--dlp-primary)',
  grid: 'var(--dlp-border-soft)',
  severity: { critical: 'var(--dlp-danger)', high: 'var(--dlp-severe)', medium: 'var(--dlp-warning)', low: 'var(--dlp-success)' } as Record<string, string>,
};
