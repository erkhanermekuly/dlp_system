import { webDarkTheme, webLightTheme, type Theme } from '@fluentui/react-components';

/** Microsoft Fluent 2 themes, unchanged: the console follows the system the university's Windows estate already uses. */
export const themes: Record<string, Theme> = { light: webLightTheme, dark: webDarkTheme };

/** Chart colours are plain values because the chart library writes them into SVG attributes. */
export const chartColors = {
  events: '#0f6cbd',
  incidents: '#da3b01',
  grid: '#8a8886',
  severity: { critical: '#c50f1f', high: '#da3b01', medium: '#eaa300', low: '#107c10' } as Record<string, string>,
};
