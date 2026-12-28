import { useEffect, useId, useState, type InputHTMLAttributes, type ReactNode } from 'react';
import { Icon } from '../components/icons';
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

/** The mark of the system: a white shield on a red tile, and its name. */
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

/** The light of a small door in its three steps; the shapes are drawn one over another, the strongest at the door. */
const spill = ['var(--dlp-gate-glow-3)', 'var(--dlp-gate-glow-2)', 'var(--dlp-gate-glow-1)'];

/**
 * The room the system guards: its shield stands inside, and every door is a channel it watches. The door on the right is
 * wide open; its light widens up to the edge and becomes the page with the form. Decoration: a screen reader passes it by.
 */
function Plan() {
  const [left, top, right, bottom, wall] = [230, 110, 500, 380, 9];
  const [first, second, side, exit] = [[264, 312], [408, 456], [218, 272], [200, 290]];
  const light = (door: number[], place: 'top' | 'bottom' | 'left') =>
    [1, 0.66, 0.34].map((part, step) => {
      const far = wall + 70 * part;
      const wide = 17 * part;
      const [from, to] = door;
      const shape =
        place === 'left'
          ? `${left},${from} ${left - far},${from - wide} ${left - far},${to + wide} ${left},${to}`
          : place === 'top'
            ? `${from},${top} ${from - wide},${top - far} ${to + wide},${top - far} ${to},${top}`
            : `${from},${bottom} ${from - wide},${bottom + far} ${to + wide},${bottom + far} ${to},${bottom}`;
      return <polygon key={place + from + step} points={shape} fill={spill[step]} />;
    });
  const half = wall / 2;
  const flat = [top - half, bottom + half].map((y) => `M${left - wall} ${y}H${first[0]}M${first[1]} ${y}H${second[0]}M${second[1]} ${y}H${right + wall}`).join('');
  const upright = `M${left - half} ${top}V${side[0]}M${left - half} ${side[1]}V${bottom}M${right + half} ${top}V${exit[0]}M${right + half} ${exit[1]}V${bottom}`;
  return (
    <svg className="dlp-login-plan" viewBox="-40 0 800 470" preserveAspectRatio="xMaxYMid meet" aria-hidden focusable="false">
      {light(first, 'top')}
      {light(second, 'top')}
      {light(side, 'left')}
      {light(first, 'bottom')}
      {light(second, 'bottom')}
      <polygon points={`${right - 4},${exit[0]} ${right},${exit[0]} 762,56 762,434 ${right},${exit[1]} ${right - 4},${exit[1]}`} fill="var(--dlp-gate-light)" />
      <rect x={left} y={top} width={right - left} height={bottom - top} fill="var(--dlp-gate-light)" />
      <path d={flat + upright} stroke="var(--dlp-gate-wall)" strokeWidth={wall} fill="none" />
      <g transform="translate(281 161) scale(7)">
        <path d="M12 2.200 20 5v6.400c0 5-3.300 8.700-8 10.400-4.700-1.700-8-5.400-8-10.400V5z" fill="var(--dlp-sign)" />
        <path d="m8.400 11.900 2.500 2.500 4.800-5" fill="none" stroke="var(--dlp-on-sign)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      </g>
      <text x={first[0] - 26} y="62" textAnchor="end">{tr("Почта")}</text>
      <text x={second[1] + 26} y="62">{tr("Веб")}</text>
      <text x={left - 94} y="251" textAnchor="end">{tr("USB-носители")}</text>
      <text x={first[0] - 26} y="440" textAnchor="end">{tr("Печать")}</text>
      <text x={second[1] + 26} y="440">{tr("Облако")}</text>
    </svg>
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
            {item.short}
          </button>
        );
      })}
    </div>
  );
}

/** A field of the sign-in with its name above it; `trailing` stands at the end of the field. */
function EntryField({ label, hint, trailing, ...input }: { label: string; hint?: string; trailing?: ReactNode } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="dlp-entry">
      <label htmlFor={id}>{label}</label>
      <div className="dlp-entry-box">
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
        <Plan />
        <div className="dlp-login-pitch">
          <h2>{tr("Защита конфиденциальных данных университета")}</h2>
          <p>{tr("Политики контроля, расследование инцидентов и аудит передачи информации по всем каналам в одной консоли.")}</p>
          <small>
            {tr("Версия {0}", __CONSOLE_VERSION__)} · © {new Date().getFullYear()} {tr("Департамент цифрового развития и информационных технологий")}
          </small>
        </div>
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
          <div className="dlp-login-note">{tr("Доступ только для уполномоченных сотрудников. Действия записываются в журнал аудита.")}</div>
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
