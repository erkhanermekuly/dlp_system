import { useEffect, useState } from 'react';
import { KeyOutlined, LineChartOutlined, LockOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import { ApiError, api, formValues, type Row } from '../services/api';
import { Button, ErrorBar, Field, Input, Muted } from '../components/ui';

const points = [
  { icon: <SafetyCertificateOutlined />, title: 'Контроль каналов передачи', text: 'USB, файловые операции, веб, почта и печать в одном журнале.' },
  { icon: <LineChartOutlined />, title: 'Расследования и отчёты', text: 'Срабатывания правил, ход проверки и показатели за период.' },
  { icon: <LockOutlined />, title: 'Данные внутри университета', text: 'Платформа работает локально, действия записываются в журнал аудита.' },
];

/** Why the identity provider did not let the person in (the server sends the browser back with ?sso_error=). */
const ssoErrors: Record<string, string> = {
  off: 'Единый вход выключен.',
  unavailable: 'Система единого входа недоступна. Повторите позже или войдите паролем консоли.',
  refused: 'Вход через единую систему отменён.',
  expired: 'Вход через единую систему занял слишком много времени или был прерван. Начните заново.',
  failed: 'Не удалось проверить ответ системы единого входа. Обратитесь к администратору.',
  not_admin: 'Ваша учётная запись не входит в группу администраторов DLP.',
  conflict: 'В консоли уже есть учётная запись с таким логином. Войдите её паролем или обратитесь к администратору.',
  disabled: 'Учётная запись отключена в консоли.',
};

function takeSSOError(): string {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('sso_error');
  if (!code) return '';
  params.delete('sso_error');
  const rest = params.toString();
  window.history.replaceState(null, '', window.location.pathname + (rest ? '?' + rest : '') + window.location.hash);
  return ssoErrors[code] ?? 'Вход через единую систему не выполнен.';
}

/**
 * Sign-in. The form asks for the login and the password only; the code field appears as a second step
 * when the server says that this account has two-factor authentication turned on.
 */
export function LoginPage({ onSignedIn }: { onSignedIn: (user: Row) => void }) {
  const [error, setError] = useState(takeSSOError);
  const [busy, setBusy] = useState(false);
  const [needCode, setNeedCode] = useState(false);
  const [sso, setSSO] = useState<{ enabled: boolean; label: string } | null>(null);
  useEffect(() => {
    api<{ enabled: boolean; label: string }>('/auth/sso')
      .then(setSSO)
      .catch(() => setSSO(null));
  }, []);
  return (
    <div className="dlp-login">
      <section className="dlp-login-hero" aria-label="О системе">
        <span className="dlp-login-tag">University DLP</span>
        <h2>Центр защиты данных</h2>
        <p>Локальная платформа защиты данных университета</p>
        <div className="dlp-login-points">
          {points.map((point) => (
            <div key={point.title}>
              {point.icon}
              <span>
                <b>{point.title}</b>
                <Muted>{point.text}</Muted>
              </span>
            </div>
          ))}
        </div>
      </section>
      <div className="dlp-login-side">
        <div className="dlp-login-panel">
          <div className="dlp-login-brand">
            <img src="/brand/kaztbu-logo.png" alt="Логотип университета" />
            <h1>DLP система</h1>
          </div>
          <p>Войдите учётной записью администратора или сотрудника службы безопасности.</p>
          <ErrorBar message={error} />
          <form
            className="dlp-form"
            onSubmit={async (event) => {
              event.preventDefault();
              setBusy(true);
              setError('');
              try {
                onSignedIn(await api<Row>('/auth/login', 'POST', formValues(event.currentTarget)));
              } catch (problem) {
                if (problem instanceof ApiError && problem.payload.mfa_required && !needCode) setNeedCode(true);
                else setError((problem as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            <Field label="Логин" required>
              <Input name="username" autoComplete="username" required autoFocus />
            </Field>
            <Field label="Пароль" required>
              <Input name="password" type="password" autoComplete="current-password" required />
            </Field>
            {needCode && (
              <Field label="Код подтверждения" required hint="Для этой учётной записи включена двухфакторная аутентификация: введите код из приложения-аутентификатора или резервный код.">
                <Input name="otp" autoComplete="one-time-code" maxLength={64} required autoFocus />
              </Field>
            )}
            <Button appearance="primary" size="large" type="submit" disabled={busy}>
              {busy ? 'Проверка…' : needCode ? 'Подтвердить и войти' : 'Войти в систему'}
            </Button>
          </form>
          {sso?.enabled && (
            <>
              <div className="dlp-login-or">
                <span>или</span>
              </div>
              <Button size="large" icon={<KeyOutlined />} href="/api/v1/auth/sso/start">
                {sso.label}
              </Button>
            </>
          )}
          <Muted>Доступ только для уполномоченных сотрудников. Действия записываются в журнал аудита.</Muted>
        </div>
      </div>
    </div>
  );
}
