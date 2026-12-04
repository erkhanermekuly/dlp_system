import { language, tr } from './services/i18n';
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState, type ComponentType, type LazyExoticComponent, type ReactNode } from 'react';
import { Alert, App as AntApp, Button, ConfigProvider, Spin, theme as antdTheme } from 'antd';
import ruRU from 'antd/locale/ru_RU';
import kkKZ from 'antd/locale/kk_KZ';
import enUS from 'antd/locale/en_US';
import { api, query, type Row } from './services/api';
import { clearRouteParams, useHashRoute, useStored } from './services/hooks';
import { builtIn, stateIcon } from './components/icons';
import { publishVariables, themes } from './theme';
import { AppContext, lockMessage, type AppState, type Intent, type Lock } from './components/app-context';
import { allSections } from './components/navigation';
import { Shell } from './components/Shell';
import { ConfirmPassword } from './components/ConfirmPassword';
import { LoginPage } from './pages/LoginPage';

/**
 * A section whose code could not be loaded. Usually the page was opened before the server got a new build of the
 * console: the files of the old build are gone, and without this the whole console would turn into a blank page.
 */
function SectionUnavailable() {
  return (
    <Alert
      type="warning"
      showIcon
      title={tr("Консоль на сервере обновлена.")}
      description={tr("Этот раздел не загрузился: обновите страницу.")}
      action={
        <Button size="small" type="primary" onClick={() => window.location.reload()}>
          
          {tr("Обновить")}
        </Button>
      }
    />
  );
}

/** Orders dotted versions such as "0.8.0": negative when `a` is older than `b`. */
function compareVersions(a: string, b: string): number {
  const left = a.split('.').map((part) => Number.parseInt(part, 10) || 0);
  const right = b.split('.').map((part) => Number.parseInt(part, 10) || 0);
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const difference = (left[i] ?? 0) - (right[i] ?? 0);
    if (difference) return difference;
  }
  return 0;
}

/** Every section is loaded when it is first opened: the sign-in page stays small. */
function section<K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K): LazyExoticComponent<ComponentType> {
  return lazy(async () => {
    try {
      return { default: (await load())[name] };
    } catch {
      return { default: SectionUnavailable };
    }
  });
}

const pages: Record<string, LazyExoticComponent<ComponentType>> = {
  dashboard: section(async () => ({ DashboardPage: (await import('./pages/DashboardPage')).DashboardPage }), 'DashboardPage'),
  incidents: section(async () => ({ IncidentsPage: (await import('./pages/IncidentsPage')).IncidentsPage }), 'IncidentsPage'),
  assistant: section(async () => ({ AssistantPage: (await import('./pages/AssistantPage')).AssistantPage }), 'AssistantPage'),
  events: section(async () => ({ EventsPage: (await import('./pages/EventsPage')).EventsPage }), 'EventsPage'),
  people: section(async () => ({ PeoplePage: (await import('./modules/people')).PeoplePage }), 'PeoplePage'),
  approvals: section(async () => ({ ApprovalsPage: (await import('./modules/approvals')).ApprovalsPage }), 'ApprovalsPage'),
  notifications: section(async () => ({ NotificationsPage: (await import('./modules/notifications')).NotificationsPage }), 'NotificationsPage'),
  acts: section(async () => ({ ActsPage: (await import('./modules/acts')).ActsPage }), 'ActsPage'),
  watch: section(async () => ({ WatchPage: (await import('./modules/watch')).WatchPage }), 'WatchPage'),
  control: section(async () => ({ ControlPage: (await import('./modules/control')).ControlPage }), 'ControlPage'),
  servers: section(async () => ({ SessionsPage: (await import('./modules/sessions')).SessionsPage }), 'SessionsPage'),
  policies: section(async () => ({ PoliciesPage: (await import('./pages/PoliciesPage')).PoliciesPage }), 'PoliciesPage'),
  content: section(async () => ({ ContentSetsPage: (await import('./modules/content')).ContentSetsPage }), 'ContentSetsPage'),
  discovery: section(async () => ({ DiscoveryPage: (await import('./modules/discovery')).DiscoveryPage }), 'DiscoveryPage'),
  endpoints: section(async () => ({ EndpointsPage: (await import('./pages/EndpointsPage')).EndpointsPage }), 'EndpointsPage'),
  media: section(async () => ({ MediaPage: (await import('./modules/media')).MediaPage }), 'MediaPage'),
  bulk: section(async () => ({ BulkExportPage: (await import('./modules/bulk')).BulkExportPage }), 'BulkExportPage'),
  mail: section(async () => ({ MailPage: (await import('./modules/mail')).MailPage }), 'MailPage'),
  alerts: section(async () => ({ AlertsPage: (await import('./modules/alerts')).AlertsPage }), 'AlertsPage'),
  coverage: section(async () => ({ CoveragePage: (await import('./modules/coverage')).CoveragePage }), 'CoveragePage'),
  reports: section(async () => ({ ReportsPage: (await import('./pages/ReportsPage')).ReportsPage }), 'ReportsPage'),
  users: section(async () => ({ UsersPage: (await import('./modules/users')).UsersPage }), 'UsersPage'),
  mailservices: section(async () => ({ MailServicesPage: (await import('./modules/mailservices')).MailServicesPage }), 'MailServicesPage'),
  retention: section(async () => ({ RetentionPage: (await import('./modules/retention')).RetentionPage }), 'RetentionPage'),
  audit: section(async () => ({ AuditPage: (await import('./pages/AuditPage')).AuditPage }), 'AuditPage'),
  account: section(async () => ({ AccountPage: (await import('./pages/AccountPage')).AccountPage }), 'AccountPage'),
};

const centered = { minHeight: '60vh', display: 'flex', alignItems: 'center', justifyContent: 'center' } as const;

/** Publishes the colours of the active theme for plain CSS (see theme.ts). */
function ThemeVariables({ name }: { name: string }) {
  const { token } = antdTheme.useToken();
  useEffect(() => publishVariables(name, token), [name, token]);
  return null;
}

function Console({ theme, setTheme }: { theme: string; setTheme: (theme: string) => void }) {
  const { notification } = AntApp.useApp();
  const [me, setMe] = useState<Row | null>(null);
  const [booting, setBooting] = useState(true);
  const [version, setVersion] = useState('');
  const [route, navigate, visit] = useHashRoute('dashboard');
  const [counters, setCounters] = useState({ openIncidents: 0, unread: 0, watch: 0, sessions: 0, media: 0, mail: 0, approvals: 0 });
  // The server serves a newer build of the console than the one this page runs (restarted after an update).
  const [newerConsole, setNewerConsole] = useState(false);
  // Requests for access to a medium this console has already told the officer about.
  const toldRequests = useRef<Set<string> | null>(null);

  useEffect(() => {
    api<Row>('/auth/me')
      .then(setMe)
      .catch(() => setMe(null))
      .finally(() => setBooting(false));
    // The server version is asked again every minute and when the window comes back into view: the warning
    // about a server that was not restarted disappears by itself once it is restarted, without reloading the page.
    // An unanswered check keeps the last known version rather than raising or hiding the warning.
    // A server restarted with a new build of the same version is not told by the version: the page it serves now
    // names another main script than the one this page was loaded with, and the new sections stay invisible here
    // until the page is reloaded.
    const loadedScript = document.querySelector('script[type="module"][src^="/assets/"]')?.getAttribute('src') ?? '';
    const checkVersion = () => {
      api<Row>('/health', 'GET', undefined, { background: true })
        .then((health) => setVersion(String(health.version ?? '')))
        .catch(() => undefined);
      if (loadedScript)
        fetch('/', { cache: 'no-store', credentials: 'same-origin' })
          .then((response) => (response.ok ? response.text() : ''))
          .then((page) => {
            const served = /<script[^>]*\ssrc="(\/assets\/[^"]+\.js)"/.exec(page)?.[1];
            if (served && served !== loadedScript) setNewerConsole(true);
          })
          .catch(() => undefined);
    };
    checkVersion();
    const timer = window.setInterval(checkVersion, 60000);
    const onVisible = () => {
      if (document.visibilityState === 'visible') checkVersion();
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', checkVersion);
    const expired = () => setMe(null);
    window.addEventListener('dlp-session-expired', expired);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', checkVersion);
      window.removeEventListener('dlp-session-expired', expired);
    };
  }, []);

  const can = useCallback((permission: string) => permission === '' || permission.split('|').some((one) => Boolean(me?.permissions?.includes(one))), [me]);
  // Until the account is safe to use, only the profile page works on the server side as well.
  const locked: Lock = !me ? '' : me.must_change_password ? 'password' : me.mfa_required && !me.mfa_enabled ? 'mfa' : '';

  // The counters of the top bar are refreshed by the console itself: these requests do not keep the session alive.
  const refreshCounters = useCallback(() => {
    if (!me || locked) return;
    const holds = (permission: string) => Boolean(me.permissions?.includes(permission));
    const background = { background: true };
    if (holds('read'))
      // The open incidents are counted by the server: a list of the newest would miss the older open ones.
      Promise.all([api<Row>('/incidents' + query({ view: 'open', limit: 1 }), 'GET', undefined, background), api<Row[]>('/notifications', 'GET', undefined, background)])
        .then(([incidents, notifications]) => {
          const requests = notifications.filter((notification) => notification.kind === 'media_request');
          // Somebody is waiting at a computer: say so at once, wherever in the console the officer is.
          const told = toldRequests.current;
          if (told) for (const request of requests) if (!told.has(request.id)) notification.open({ type: 'warning', icon: stateIcon.warning, title: String(request.title), description: tr("Решение: «Съёмные носители» → «Доступ к носителям»"), placement: 'bottomRight', duration: 15 });
          toldRequests.current = new Set(requests.map((request) => String(request.id)));
          setCounters((now) => ({
            ...now,
            openIncidents: Number(incidents.total ?? 0),
            unread: notifications.filter((notification) => !notification.read).length,
            media: requests.length,
          }));
        })
        .catch(() => undefined);
    if (holds('read'))
      // Letters the mail server holds until the officer decides.
      api<Row>('/mail/status', 'GET', undefined, background)
        .then((status) => setCounters((now) => ({ ...now, mail: Number(status.waiting ?? 0) })))
        .catch(() => undefined);
    if (holds('read'))
      // People who wait for a decision on what a rule held in their browser.
      api<Row>('/web-approvals/attention', 'GET', undefined, background)
        .then((attention) => setCounters((now) => ({ ...now, approvals: Number(attention.pending ?? 0) })))
        .catch(() => undefined);
    // Special control: orders of a colleague that wait for this officer's decision, and own orders about to end.
    if (holds('watch') || holds('watch_approve'))
      api<Row>('/watch/attention')
        .then((attention) => setCounters((now) => ({ ...now, watch: Number(attention.pending_approval ?? 0) + Number(attention.expiring ?? 0) })))
        .catch(() => undefined);
    // Sessions on protected servers: how many administrators are logged on right now.
    if (['watch', 'watch_approve', 'recordings', 'watch_audit'].some(holds))
      api<Row>('/server-sessions/attention')
        .then((attention) => setCounters((now) => ({ ...now, sessions: Number(attention.open ?? 0) })))
        .catch(() => undefined);
  }, [me, locked, notification]);

  useEffect(() => {
    refreshCounters();
    const timer = window.setInterval(refreshCounters, 15000);
    return () => window.clearInterval(timer);
  }, [refreshCounters]);

  // Shown in the corner, where it covers neither the page heading nor an open card.
  const notify = useCallback(
    (text: string, intent: Intent = 'info') => notification.open({ type: intent, icon: stateIcon[intent], title: text, placement: 'bottomRight', duration: intent === 'error' || intent === 'warning' ? 8 : 4 }),
    [notification],
  );

  // A locked account stays on its profile; a click on any other section says why instead of doing nothing.
  const open = useCallback(
    (next: string) => {
      if (locked && next !== 'account') notify(lockMessage[locked], 'warning');
      else navigate(next);
    },
    [locked, navigate, notify],
  );

  // The address bar follows what is actually shown.
  useEffect(() => {
    if (locked && route !== 'account') navigate('account');
  }, [locked, route, navigate]);

  // By now the page has read the starting state from its link; a reload should not apply it again.
  useEffect(() => {
    if (me && !locked) clearRouteParams();
  }, [me, locked, route, visit]);

  const state = useMemo<AppState | null>(() => {
    if (!me) return null;
    return {
      me,
      can,
      navigate: open,
      locked,
      counters,
      refreshCounters,
      notify,
      refreshMe: async () => setMe(await api<Row>('/auth/me')),
      signOut: () => {
        // What the user left going on the server (a live viewing) is ended by the server itself at sign-out.
        api<Row>('/auth/logout', 'POST')
          .then((out) => {
            // An account of single sign-on leaves the identity provider too; it sends the browser back here.
            if (typeof out.sso_logout_url === 'string' && out.sso_logout_url) window.location.assign(out.sso_logout_url);
          })
          .catch(() => undefined)
          .finally(() => setMe(null));
      },
    };
  }, [me, can, open, locked, counters, refreshCounters, notify]);

  if (booting) {
    return (
      <div style={{ ...centered, minHeight: '100vh' }}>
        <Spin size="large" />
      </div>
    );
  }
  if (!me || !state) return <LoginPage onSignedIn={setMe} />;

  // The section to show: the requested one if this user may open it, otherwise the first permitted one.
  const allowed = allSections.filter((item) => can(item.permission)).map((item) => item.id);
  const current = locked ? 'account' : allowed.includes(route) ? route : (allowed.find((id) => id !== 'account') ?? 'account');
  const CurrentPage = pages[current] ?? pages.account;
  // Server and console are released together. A different server version means the server was not restarted after an update.
  // An older server was not restarted after an update. A newer page that the server now serves is told by its main
  // script (newerConsole): only then does a reload help, so a mere version number does not ask for one.
  const staleServer = version !== '' && compareVersions(version, __CONSOLE_VERSION__) < 0;
  const notice = (node: ReactNode) => <div style={{ marginBottom: 16 }}>{node}</div>;

  return (
    <AppContext.Provider value={state}>
      <ConfirmPassword />
      <Shell route={current} theme={theme} onTheme={setTheme} version={version ? 'v' + version : ''}>
        {staleServer &&
          notice(
            <Alert
              type="error"
              showIcon
              title={tr("Сервер не обновлён.")}
              description={
                <>
                  
                  {tr("Консоль версии")} {__CONSOLE_VERSION__}{tr(", а сервер отвечает как версия")} {version}{tr(". Часть разделов не будет работать, пока сервер не перезапущен: запустите")} <code>start.cmd</code> {tr("— он остановит прежний сервер, обновит базу и запустит новый.")}
                </>
              }
            />,
          )}
        {newerConsole &&
          notice(
            <Alert
              type="info"
              showIcon
              title={tr("Консоль на сервере обновлена.")}
              description={tr("Обновите страницу, чтобы увидеть новые разделы и исправления.")}
              action={
                <Button size="small" type="primary" onClick={() => window.location.reload()}>
                  
                  {tr("Обновить")}
                </Button>
              }
            />,
          )}
        {!locked &&
          current !== route &&
          route !== 'dashboard' &&
          notice(
            <Alert
              type="info"
              showIcon
              title={tr("Раздел недоступен для вашей роли. Показан доступный раздел.")}
              action={
                <Button size="small" onClick={() => navigate(current)}>
                  
                  {tr("Понятно")}
                </Button>
              }
            />,
          )}
        <Suspense
          fallback={
            <div style={centered}>
              <Spin />
            </div>
          }
        >
          <CurrentPage key={`${current}:${visit}`} />
        </Suspense>
      </Shell>
    </AppContext.Provider>
  );
}

export function App() {
  // Light unless the person chose the dark scheme: Material opens light, as Google's own pages do.
  const [stored, setTheme] = useStored('dlp-theme', 'light');
  const theme = stored === 'dark' ? 'dark' : 'light';
  return (
    <ConfigProvider theme={themes[theme]} locale={language === 'kk' ? kkKZ : language === 'en' ? enUS : ruRU} {...builtIn}>
      <ThemeVariables name={theme} />
      <AntApp notification={{ maxCount: 3 }} style={{ height: '100%' }}>
        <Console theme={theme} setTheme={setTheme} />
      </AntApp>
    </ConfigProvider>
  );
}
