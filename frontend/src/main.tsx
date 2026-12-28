import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { loadTranslations, tr } from './services/i18n';
import '@fontsource-variable/advent-pro/wght.css';
import '@fontsource-variable/onest/wght.css';
import './app.css';

const root = createRoot(document.getElementById('root')!);

async function start() {
  await loadTranslations();
  const { App } = await import('./App');
  root.render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

void start().catch(() => {
  root.render(
    <main role="alert" style={{ maxWidth: '40rem', margin: '2rem auto', padding: '0 1rem' }}>
      <p>{tr("Этот раздел не загрузился: обновите страницу.")}</p>
      <button type="button" onClick={() => window.location.reload()}>{tr("Обновить")}</button>
    </main>,
  );
});
