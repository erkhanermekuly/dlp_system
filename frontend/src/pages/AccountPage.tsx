import { useState } from 'react';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime, roleLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, CopyButton, ErrorBar, FormGrid, KeyValues, Modal, Muted, Note, Page, Panel, QrCode, Secret, Stack, ToneBadge, useFormStyles, Button, Field, Input } from '../components/ui';
import { tr } from '../services/i18n';

/** Own account: password, two-factor authentication, recovery codes and sessions. */
export function AccountPage() {
  const form = useFormStyles();
  const { me, notify, refreshMe, signOut, locked } = useApp();
  const security = useLoader<Row>(() => api('/auth/security'), []);
  const sessions = useLoader<Row[]>(() => api('/auth/sessions'), []);
  const [mfa, setMfa] = useState<Row | null>(null);
  const [codes, setCodes] = useState<string[]>([]);

  const guard = async (work: () => Promise<void>) => {
    try {
      await work();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };
  const startMfa = () => guard(async () => setMfa(await api<Row>('/auth/mfa/setup', 'POST')));
  // With MFA switched off for the installation the page says nothing about it - unless this account still has it on.
  const mfaShown = me.mfa_available !== false || Boolean(me.mfa_enabled);

  return (
    <Page title={tr("Профиль и безопасность")} description={mfaShown ? tr("Пароль, двухфакторная аутентификация, резервные коды и сессии.") : tr("Пароль и активные сессии.")}>
      <ErrorBar message={security.error || sessions.error} />
      {locked === 'mfa' && (
        // Stays in view while the page scrolls: it is the one thing a locked account has to do.
        <div className="dlp-sticky-note">
          <Note
            intent="warning"
            title={tr("Остался один шаг: включите двухфакторную аутентификацию.")}
            actions={
              <Button appearance="primary" onClick={startMfa}>
                
                {tr("Настроить MFA")}
              </Button>
            }
          >
            
            {tr("Для вашей роли она обязательна, поэтому остальные разделы пока закрыты. Нужен телефон с приложением-аутентификатором; настройка занимает около минуты.")}
          </Note>
        </div>
      )}
      {locked === 'password' && (
        <div className="dlp-sticky-note">
          <Note intent="warning" title={tr("Смените временный пароль.")}>
            
            {tr("Пока действует пароль, выданный администратором, остальные разделы закрыты. Форма смены пароля — ниже на этой странице.")}
          </Note>
        </div>
      )}
      <Panel title={tr("Учётная запись")}>
        <KeyValues
          items={[
            [tr("Имя"), me.name],
            [tr("Логин"), me.username],
            [tr("Роли"), (me.roles ?? [me.role]).map((role: string) => roleLabel[role] ?? role).join(', ')],
            [tr("Подразделение"), me.department],
          ]}
        />
      </Panel>

      {mfaShown && (
      <Panel title={tr("Двухфакторная аутентификация")} description={tr("Одноразовые коды из приложения-аутентификатора (TOTP)")}>
        {me.mfa_enabled ? (
          <Stack>
            <div>
              <ToneBadge tone="success">{tr("Включена")}</ToneBadge>
            </div>
            {security.data && !security.data.recovery_codes_remaining && <Note intent="warning">{tr("Резервных кодов нет. Выпустите их ниже и сохраните вне компьютера: без телефона и без кодов войти не получится.")}</Note>}
          </Stack>
        ) : (
          <Stack>
            <Muted>{me.mfa_required ? tr("Для вашей роли обязательна: без неё разделы консоли недоступны.") : tr("Не включена. При входе запрашивается только пароль.")}</Muted>
            <div>
              <Button appearance={locked === 'mfa' ? 'secondary' : 'primary'} onClick={startMfa}>
                
                {tr("Настроить MFA")}
              </Button>
            </div>
          </Stack>
        )}
      </Panel>
      )}

      <Panel title={tr("Смена пароля")} description={tr("После смены все ваши сессии завершатся")}>
        <form
          className={form}
          onSubmit={(event) => {
            event.preventDefault();
            const values = formValues(event.currentTarget);
            void guard(async () => {
              await api('/auth/password', 'POST', values);
              signOut();
            });
          }}
        >
          <FormGrid>
            <Field label={tr("Текущий пароль")} required>
              <Input name="current_password" type="password" autoComplete="current-password" required />
            </Field>
            <Field label={tr("Новый пароль")} required hint={tr("Не короче 14 символов.")}>
              <Input name="new_password" type="password" autoComplete="new-password" minLength={14} required />
            </Field>
          </FormGrid>
          <div>
            <Button type="submit" appearance={locked === 'password' ? 'primary' : 'secondary'}>
              
              {tr("Сменить пароль и завершить сессии")}
            </Button>
          </div>
        </form>
      </Panel>

      {mfaShown && (
      <Panel
        title={tr("Резервные коды MFA")}
        description={tr("Каждый код заменяет код аутентификатора один раз. Осталось: {0}. Перевыпуск отменяет прежние коды.", security.data?.recovery_codes_remaining ?? 0)}
      >
        <form
          className={form}
          onSubmit={(event) => {
            event.preventDefault();
            const target = event.currentTarget;
            void guard(async () => {
              setCodes((await api<Row>('/auth/recovery-codes', 'POST', formValues(target))).codes);
              target.reset();
              await security.reload();
            });
          }}
        >
          <FormGrid>
            <Field label={tr("Подтвердите пароль")} required>
              <Input name="current_password" type="password" autoComplete="current-password" required />
            </Field>
          </FormGrid>
          <div>
            <Button type="submit" disabled={!me.mfa_enabled}>
              
              {tr("Выпустить новые коды")}
            </Button>
          </div>
        </form>
        {codes.length > 0 && (
          <Stack>
            <Note intent="warning">{tr("Сохраните коды вне компьютера. Они показываются только сейчас.")}</Note>
            <Secret>{codes.join('  ')}</Secret>
          </Stack>
        )}
      </Panel>
      )}

      <Panel title={tr("Активные сессии")} description={tr("Сессия завершается через 30 минут без действий и не позже чем через 8 часов")}>
        <Stack>
          {(sessions.data ?? []).map((session) => (
            <Actions key={session.id}>
              <ToneBadge tone={session.current ? 'brand' : 'subtle'}>{session.current ? tr("Текущая сессия") : tr("Другая сессия")}</ToneBadge>
              <Muted>{tr("Последняя активность:")} {formatDateTime(session.last_seen * 1000)}</Muted>
              <Button
                size="small"
                onClick={() =>
                  guard(async () => {
                    await api('/auth/sessions/' + session.id, 'DELETE');
                    if (session.current) signOut();
                    else await sessions.reload();
                  })
                }
              >
                
                {tr("Завершить")}
              </Button>
            </Actions>
          ))}
        </Stack>
      </Panel>

      {mfa && (
        <Modal
          title={tr("Настройка двухфакторной аутентификации")}
          onClose={() => setMfa(null)}
          onSubmit={(target) =>
            guard(async () => {
              const wasLocked = locked === 'mfa';
              await api('/auth/mfa/confirm', 'POST', { otp: formValues(target).otp });
              setMfa(null);
              await refreshMe();
              await security.reload();
              notify(wasLocked ? tr("MFA включена. Разделы консоли открыты.") : tr("Двухфакторная аутентификация включена"), 'success');
            })
          }
          actions={
            <Button appearance="primary" type="submit">
              
              {tr("Включить MFA")}
            </Button>
          }
        >
          <Stack>
          <div className="dlp-setup">
            {mfa.uri && <QrCode value={mfa.uri} label={tr("QR-код для приложения-аутентификатора")} />}
            <div className="dlp-setup-steps">
              <ol className="dlp-list">
                <li>{tr("Откройте на телефоне приложение-аутентификатор: Microsoft Authenticator, Google Authenticator или другое с поддержкой TOTP.")}</li>
                <li>{tr("Добавьте учётную запись и отсканируйте QR-код.")}</li>
                <li>{tr("Введите шестизначный код, который покажет приложение.")}</li>
              </ol>
              <Field label={tr("Код из приложения")} required>
                <Input name="otp" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} placeholder="000000" autoFocus required />
              </Field>
            </div>
          </div>
            <Muted>{tr("Не получается отсканировать? Введите этот ключ в приложении вручную. Ключ — секрет: никому его не передавайте.")}</Muted>
            <Secret>{mfa.secret}</Secret>
            <div>
              <CopyButton value={mfa.secret} label={tr("Копировать ключ")} />
            </div>
          </Stack>
        </Modal>
      )}
    </Page>
  );
}
