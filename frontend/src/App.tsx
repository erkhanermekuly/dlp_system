import { useCallback, useEffect, useMemo, useState, type ComponentType } from 'react';
import { Button, FluentProvider, MessageBar, MessageBarActions, MessageBarBody, MessageBarTitle, Spinner, Toast, ToastTitle, Toaster, makeStyles, tokens, useId, useToastController } from '@fluentui/react-components';
import { api, type Row } from './services/api';
import { useHashRoute, useStored } from './services/hooks';
import { themes } from './theme';
import { AppContext, lockMessage, type AppState, type Intent, type Lock } from './components/app-context';
import { allSections } from './components/navigation';
import { Shell } from './components/Shell';
import { AccountPage } from './pages/AccountPage';
import { AuditPage } from './pages/AuditPage';
import { DashboardPage } from './pages/DashboardPage';
import { EndpointsPage } from './pages/EndpointsPage';
import { EventsPage } from './pages/EventsPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { LoginPage } from './pages/LoginPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { ReportsPage } from './pages/ReportsPage';
import { AgentPage } from './modules/agent';
import { AlertsPage } from './modules/alerts';
import { CoveragePage } from './modules/coverage';
import { DiagnosticsPage } from './modules/diagnostics';
import { DirectoriesPage } from './modules/directories';
import { IntegrationsPage } from './modules/integrations';
import { MediaPage } from './modules/media';
import { NotificationsPage } from './modules/notifications';
import { RetentionPage } from './modules/retention';
import { UsersPage } from './modules/users';

const pages: Record<string, ComponentType> = {
  dashboard: DashboardPage,
  incidents: IncidentsPage,
  events: EventsPage,
  notifications: NotificationsPage,
  policies: PoliciesPage,
  endpoints: EndpointsPage,
  media: MediaPage,
  alerts: AlertsPage,
  coverage: CoveragePage,
  reports: ReportsPage,
  users: UsersPage,
  directories: DirectoriesPage,
  agent: AgentPage,
  integrations: IntegrationsPage,
  retention: RetentionPage,
  diagnostics: DiagnosticsPage,
  audit: AuditPage,
  account: AccountPage,
};

/*
 * Layout of the provider element goes in `style`, never in `className`: Fluent copies the provider's classes onto every
 * portal (tooltip, toast, dialog, drawer), and a full-height class there would lay an opaque sheet over the whole console.
 */
const rootStyle = { height: '100%', overflowY: 'auto' } as const;

const useStyles = makeStyles({
  boot: { minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', backgroundColor: tokens.colorNeutralBackground3 },
  notice: { marginBottom: tokens.spacingVerticalL },
});

export function App() {
  const styles = useStyles();
  const [theme, setTheme] = useStored('dlp-theme', 'light');
  const [me, setMe] = useState<Row | null>(null);
  const [booting, setBooting] = useState(true);
  const [version, setVersion] = useState('');
  const [route, navigate] = useHashRoute('dashboard');
  const [counters, setCounters] = useState({ openIncidents: 0, unread: 0 });
  const toasterId = useId('toaster');
  const { dispatchToast } = useToastController(toasterId);

  useEffect(() => {
    api<Row>('/auth/me')
      .then(setMe)
      .catch(() => setMe(null))
      .finally(() => setBooting(false));
    api<Row>('/health')
      .then((health) => setVersion(String(health.version ?? '')))
      .catch(() => setVersion(''));
    const expired = () => setMe(null);
    window.addEventListener('dlp-session-expired', expired);
    return () => window.removeEventListener('dlp-session-expired', expired);
  }, []);

  const can = useCallback((permission: string) => permission === '' || Boolean(me?.permissions?.includes(permission)), [me]);
  // Until the account is safe to use, only the profile page works on the server side as well.
  const locked: Lock = !me ? '' : me.must_change_password ? 'password' : me.mfa_required && !me.mfa_enabled ? 'mfa' : '';

  const refreshCounters = useCallback(() => {
    if (!me || locked || !me.permissions?.includes('read')) return;
    Promise.all([api<Row[]>('/incidents'), api<Row[]>('/notifications')])
      .then(([incidents, notifications]) =>
        setCounters({
          openIncidents: incidents.filter((incident) => !['closed', 'false_positive'].includes(incident.status)).length,
          unread: notifications.filter((notification) => !notification.read).length,
        }),
      )
      .catch(() => undefined);
  }, [me, locked]);

  useEffect(() => {
    refreshCounters();
    const timer = window.setInterval(refreshCounters, 60000);
    return () => window.clearInterval(timer);
  }, [refreshCounters]);

  const notify = useCallback(
    (message: string, intent: Intent = 'info') =>
      dispatchToast(
        <Toast>
          <ToastTitle>{message}</ToastTitle>
        </Toast>,
        { intent, timeout: intent === 'error' || intent === 'warning' ? 8000 : 4000 },
      ),
    [dispatchToast],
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
        api('/auth/logout', 'POST')
          .catch(() => undefined)
          .finally(() => setMe(null));
      },
    };
  }, [me, can, open, locked, counters, refreshCounters, notify]);

  // The section to show: the requested one if this user may open it, otherwise the first permitted one.
  const allowed = allSections.filter((section) => can(section.permission)).map((section) => section.id);
  const current = locked ? 'account' : allowed.includes(route) ? route : (allowed.find((id) => id !== 'account') ?? 'account');
  const CurrentPage = pages[current] ?? AccountPage;
  // Server and console are released together. A different server version means the server was not restarted after an update.
  const staleServer = version !== '' && version !== __CONSOLE_VERSION__;

  return (
    <FluentProvider theme={themes[theme] ?? themes.light} style={rootStyle}>
      <Toaster toasterId={toasterId} position="bottom-end" />
      {booting ? (
        <div className={styles.boot}>
          <Spinner label="Загрузка КазУТБ DLP…" />
        </div>
      ) : !me || !state ? (
        <LoginPage onSignedIn={setMe} />
      ) : (
        <AppContext.Provider value={state}>
          <Shell route={current} theme={theme} onTheme={setTheme} version={version ? 'v' + version : ''}>
            {staleServer && (
              <MessageBar intent="error" layout="multiline" className={styles.notice}>
                <MessageBarBody>
                  <MessageBarTitle>Сервер не обновлён.</MessageBarTitle> Консоль версии {__CONSOLE_VERSION__}, а сервер отвечает как версия {version}. Часть разделов не будет работать, пока сервер не
                  перезапущен: запустите <code>start.cmd</code> — он остановит прежний сервер, обновит базу и запустит новый.
                </MessageBarBody>
              </MessageBar>
            )}
            {!locked && current !== route && route !== 'dashboard' && (
              <MessageBar intent="info" className={styles.notice}>
                <MessageBarBody>Раздел недоступен для вашей роли. Показан доступный раздел.</MessageBarBody>
                <MessageBarActions>
                  <Button size="small" onClick={() => navigate(current)}>
                    Понятно
                  </Button>
                </MessageBarActions>
              </MessageBar>
            )}
            <CurrentPage key={current} />
          </Shell>
        </AppContext.Provider>
      )}
    </FluentProvider>
  );
}
