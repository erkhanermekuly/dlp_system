import { useEffect, useId, useState, type InputHTMLAttributes, type ReactNode } from 'react';
import { Icon } from '../components/icons';
import { LoginShield } from './LoginShield';
import { ApiError, api, formValues, type Row } from '../services/api';
import { Button, ErrorBar, Modal, Stack } from '../components/ui';
import { language, languages, setLanguage, tr, type Language } from '../services/i18n';

/** Why the identity provider did not let the person in (the server sends the browser back with ?sso_error=). */
const ssoErrors: Record<string, string> = {
  off: tr("Единый вход выключен."),
  unavailable: tr("Система единого входа недоступна. Повторите позже или войдите паролем консоли."),
  refused: tr("Вход через единую систему отменён."),
  expired: tr("Вход через единую систему занял слишком много времени или был прерван. Начните заново."),
  failed: tr("Не удалось проверить ответ системы единого входа. Обратитесь к администратору."),
  not_admin: tr("Ваша учётная запись не входит в группу администраторов DLP."),
  conflict: tr("В консоли уже есть учётная запись с таким логином. Войдите её паролем или обратитесь к администратору."),
  disabled: tr("Учётная запись отключена в консоли."),
};

function takeSSOError(): string {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('sso_error');
  if (!code) return '';
  params.delete('sso_error');
  const rest = params.toString();
  window.history.replaceState(null, '', window.location.pathname + (rest ? '?' + rest : '') + window.location.hash);
  return ssoErrors[code] ?? tr("Вход через единую систему не выполнен.");
}

function Mark() {
  return (
    <div className="dlp-login-mark">
      <svg aria-hidden viewBox="0 0 28 28" fill="currentColor">
        <path d="M13.3 1 2 7.5v12l6-3.5v-5l5.3-3zM14.7 1 26 7.5v12L20 16v-5l-5.3-3zM2.7 21l6-3.5 5.3 3 5.3-3 6 3.5L14 27.5z" />
      </svg>
      <b>DLP</b><span>ORBIT</span>
    </div>
  );
}

function LanguageSwitch() {
  return (
    <select aria-label={tr("Язык")} value={language} onChange={(event) => setLanguage(event.target.value as Language)}>
      {languages.map(({ value, label }) => (
        <option key={value} value={value} lang={value} title={label}>{value.toUpperCase()}</option>
      ))}
    </select>
  );
}

function EntryField({ label, hint, trailing, ...input }: { label: string; hint?: string; trailing?: ReactNode } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="dlp-entry">
      <label htmlFor={id}>{label}</label>
      <div className="dlp-entry-box">
        <Icon name={input.name === 'username' ? 'person' : input.name === 'password' ? 'lock' : 'key'} />
        <input id={id} aria-describedby={hint ? id + '-hint' : undefined} {...input} />
        {trailing}
      </div>
      {hint && <small id={id + '-hint'}>{hint}</small>}
    </div>
  );
}

/**
 * Sign-in. The form asks for the login and the password only; the code field appears as a second step
 * when the server says that this account has two-factor authentication turned on.
 */
export function LoginPage({ onSignedIn }: { onSignedIn: (user: Row) => void }) {
  const [error, setError] = useState(takeSSOError);
  const [busy, setBusy] = useState(false);
  const [needCode, setNeedCode] = useState(false);
  const [shown, setShown] = useState(false);
  const [installation, setInstallation] = useState(false);
  const [forgot, setForgot] = useState(false);
  const [sso, setSSO] = useState<{ enabled: boolean; label: string } | null>(null);
  useEffect(() => {
    api<{ enabled: boolean; label: string }>('/auth/sso')
      .then(setSSO)
      .catch(() => setSSO(null));
  }, []);
  return (
    <div className="dlp-login">
      <section className="dlp-login-hero" aria-label={tr("О системе")}>
        <LoginShield />
        <Mark />
        <div className="dlp-login-pitch">
          <h2>{tr("Защита данных организации")}</h2>
          <button type="button" className="dlp-login-link" onClick={() => setInstallation(true)}>
            {tr("Смотреть установку агента")} <Icon name="arrow_forward" />
          </button>
        </div>
      </section>
      <div className="dlp-login-side">
        <div className="dlp-login-top">
          <Mark />
          <span className="dlp-login-version">v{__CONSOLE_VERSION__}</span>
          <LanguageSwitch />
        </div>
        <main className="dlp-login-card">
          <h1>{tr("Вход в консоль")}</h1>
          <p>{tr("Введите логин и пароль.")}</p>
          <ErrorBar message={error} />
          <form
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
            <EntryField
              label={tr("Логин")}
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              required
              autoFocus
            />
            <EntryField
              label={tr("Пароль")}
              name="password"
              type={shown ? 'text' : 'password'}
              autoComplete="current-password"
              required
              trailing={
                <button type="button" aria-label={shown ? tr("Скрыть пароль") : tr("Показать пароль")} aria-pressed={shown} onClick={() => setShown(!shown)}>
                  <Icon name={shown ? 'visibility_off' : 'visibility'} />
                </button>
              }
            />
            {needCode && (
              <EntryField
                label={tr("Код подтверждения")}
                hint={tr("Для этой учётной записи включена двухфакторная аутентификация: введите код из приложения-аутентификатора или резервный код.")}
                name="otp"
                autoComplete="one-time-code"
                maxLength={64}
                required
                autoFocus
              />
            )}
            <div className="dlp-login-row">
              <button type="button" className="dlp-login-link" onClick={() => setForgot(true)}>
                {tr("Забыли пароль?")}
              </button>
            </div>
            <Button appearance="primary" size="large" type="submit" disabled={busy}>
              {busy ? tr("Проверка…") : needCode ? tr("Подтвердить и войти") : tr("Войти")} <Icon name="arrow_forward" />
            </Button>
          </form>
          {sso?.enabled && (
            <>
              <div className="dlp-login-or">
                <span>{tr("или")}</span>
              </div>
              <Button size="large" icon={<Icon name="key" />} href="/api/v1/auth/sso/start">
                {sso.label}
              </Button>
            </>
          )}
        </main>
        <div className="dlp-login-note">
          <Icon name="shield" />
          <span>{tr("Доступ только для уполномоченных сотрудников. Действия записываются в журнал аудита.")}</span>
        </div>
      </div>
      {installation && (
        <Modal title={tr("Установка агента")} onClose={() => setInstallation(false)} closeLabel={tr("Понятно")}>
          <Stack>
            <span>{tr("В разделе «Устройства» получите токен регистрации для компьютера.")}</span>
            <span>{tr("Запустите установщик UniversityDlpAgent.msi с правами администратора. Укажите адрес сервера и токен регистрации.")}</span>
            <span>{tr("После установки проверьте подключение компьютера в разделе «Устройства».")}</span>
          </Stack>
        </Modal>
      )}
      {forgot && (
        <Modal title={tr("Восстановление доступа")} onClose={() => setForgot(false)} closeLabel={tr("Понятно")}>
          <Stack>
            <span>{tr("Сбросить пароль самостоятельно нельзя: так в консоль не войдёт посторонний, получивший чужую почту или телефон.")}</span>
            <span>{tr("Пароль сбрасывает администратор системы в разделе «Пользователи и роли». Он выдаст временный пароль — при первом входе его нужно сменить.")}</span>
            <span>{tr("Если войти не может ни один администратор, доступ восстанавливает администратор сервера. Это действие записывается в журнал аудита.")}</span>
          </Stack>
        </Modal>
      )}
    </div>
  );
}
