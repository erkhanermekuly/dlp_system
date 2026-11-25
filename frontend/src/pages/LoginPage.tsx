import { useEffect, useId, useState, type InputHTMLAttributes, type ReactNode } from 'react';
import { Icon, type IconName } from '../components/icons';
import { symbols } from '../components/symbols';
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

/** The mark of the system: a shield on a tile of the primary colour, and its name. */
function Mark() {
  return (
    <div className="dlp-login-mark">
      <span>
        <Icon name="verified_user" />
      </span>
      <b>{tr("DLP система")}</b>
    </div>
  );
}

/**
 * The channels the system watches, around its mark. A place is given in halves of the picture from its middle:
 * the chips stand on the two orbits. Decoration: a screen reader passes it by.
 */
const channels: { icon: IconName; label: string; x: number; y: number; second?: boolean }[] = [
  { icon: 'mail', label: tr("Почта"), x: -0.79, y: -0.53, second: true },
  { icon: 'language', label: tr("Веб"), x: 0.93, y: -0.7 },
  { icon: 'usb', label: tr("USB-носители"), x: 0.84, y: 0.28, second: true },
  { icon: 'print', label: tr("Печать"), x: -0.69, y: 0.88 },
  { icon: 'cloud', label: tr("Облако"), x: 0.49, y: 0.99, second: true },
];

/** Twelve round petals about a disc: the «cookie» of Material's shapes. */
const petals = Array.from({ length: 12 }, (_, index) => {
  const angle = (index * Math.PI) / 6;
  return { x: 44.6 * Math.cos(angle), y: 44.6 * Math.sin(angle) };
});

function Channels() {
  return (
    <div className="dlp-login-art" aria-hidden>
      <div className="dlp-login-orbit">
        <svg viewBox="-100 -100 200 200" focusable="false">
          <circle className="dlp-login-ring" r="99.5" />
          <circle className="dlp-login-ring" r="73" />
          <circle className="dlp-login-dot" cx="0" cy="-99.5" r="2.2" />
          <circle className="dlp-login-dot" cx="68.6" cy="-25" r="1.8" />
          <circle className="dlp-login-dot" cx="-73.5" cy="67" r="1.6" />
          <g className="dlp-login-seal">
            <circle r="46" />
            {petals.map((petal, index) => (
              <circle key={index} cx={petal.x} cy={petal.y} r="11.8" />
            ))}
          </g>
          <svg x="-28.5" y="-28.5" width="57" height="57" viewBox="0 -960 960 960">
            <path className="dlp-login-shield" d={symbols.shield_lock[0]} />
          </svg>
        </svg>
        {channels.map((channel) => (
          <span
            key={channel.icon}
            className={channel.second ? 'dlp-login-chip is-second' : 'dlp-login-chip'}
            style={{ left: `${50 + channel.x * 50}%`, top: `${50 + channel.y * 50}%` }}
          >
            <Icon name={channel.icon} />
            {channel.label}
          </span>
        ))}
      </div>
    </div>
  );
}

/** The language of the console as a segmented button: Kazakh, Russian, English. Choosing one reloads the page in it. */
function LanguageSwitch() {
  const order: Language[] = ['kk', 'ru', 'en'];
  return (
    <div className="dlp-segments" role="group" aria-label={tr("Язык")}>
      {order.map((code) => {
        const item = languages.find((entry) => entry.value === code);
        if (!item) return null;
        const on = code === language;
        return (
          <button key={code} type="button" lang={code} title={item.label} aria-pressed={on} className={on ? 'is-on' : undefined} onClick={() => !on && setLanguage(code)}>
            {on && <Icon name="check" />}
            {item.short}
          </button>
        );
      })}
    </div>
  );
}

/** A text field of Material with its label on the outline; `trailing` stands at the end of the field. */
function EntryField({ label, hint, trailing, ...input }: { label: string; hint?: string; trailing?: ReactNode } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="dlp-entry">
      <div className="dlp-entry-box">
        <label htmlFor={id}>{label}</label>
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
        <Mark />
        <Channels />
        <div className="dlp-login-pitch">
          <span lang="en">Data Loss Prevention</span>
          <h2>{tr("Защита конфиденциальных данных университета")}</h2>
          <p>{tr("Политики контроля, расследование инцидентов и аудит передачи информации по всем каналам в одной консоли.")}</p>
        </div>
        <small>
          {tr("Версия {0}", __CONSOLE_VERSION__)} · © {new Date().getFullYear()} {tr("Департамент цифрового развития и информационных технологий")}
        </small>
      </section>
      <div className="dlp-login-side">
        <div className="dlp-login-top">
          <Mark />
          <LanguageSwitch />
        </div>
        <main className="dlp-login-card">
          <h1>{tr("Вход в консоль")}</h1>
          <p>{tr("Войдите учётной записью администратора или сотрудника службы безопасности.")}</p>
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
              hint={tr("Логин выдаёт администратор системы.")}
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              required
              autoFocus
              trailing={<Icon name="person" />}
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
              {busy ? tr("Проверка…") : needCode ? tr("Подтвердить и войти") : tr("Войти")}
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
          <div className="dlp-login-note">
            <Icon name="lock" />
            <span>{tr("Доступ только для уполномоченных сотрудников. Действия записываются в журнал аудита.")}</span>
          </div>
        </main>
      </div>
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
