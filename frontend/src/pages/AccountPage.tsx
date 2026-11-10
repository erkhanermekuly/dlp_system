import { useState } from 'react';
import { Button, Field, Input, MessageBar, MessageBarActions, MessageBarBody, MessageBarTitle, makeStyles, tokens } from '@fluentui/react-components';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime, roleLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, CopyButton, ErrorBar, FormGrid, KeyValues, Modal, Muted, Note, Page, Panel, QrCode, Secret, Stack, ToneBadge, useFormStyles } from '../components/ui';

const useStyles = makeStyles({
  // Stays in view while the page scrolls: it is the one thing a locked account has to do.
  lock: { position: 'sticky', top: 0, zIndex: 2, boxShadow: tokens.shadow8 },
  setup: { display: 'flex', gap: tokens.spacingHorizontalXL, alignItems: 'flex-start', flexWrap: 'wrap' },
  steps: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM, flexGrow: 1, flexBasis: '240px', minWidth: 0 },
  list: { margin: 0, paddingLeft: tokens.spacingHorizontalXL, display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
});

/** Own account: password, two-factor authentication, recovery codes and sessions. */
export function AccountPage() {
  const form = useFormStyles();
  const styles = useStyles();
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
    <Page title="Профиль и безопасность" description={mfaShown ? 'Пароль, двухфакторная аутентификация, резервные коды и сессии.' : 'Пароль и активные сессии.'}>
      <ErrorBar message={security.error || sessions.error} />
      {locked === 'mfa' && (
        <MessageBar intent="warning" layout="multiline" className={styles.lock}>
          <MessageBarBody>
            <MessageBarTitle>Остался один шаг: включите двухфакторную аутентификацию.</MessageBarTitle> Для вашей роли она обязательна, поэтому остальные разделы пока закрыты. Нужен телефон с
            приложением-аутентификатором; настройка занимает около минуты.
          </MessageBarBody>
          <MessageBarActions>
            <Button appearance="primary" onClick={startMfa}>
              Настроить MFA
            </Button>
          </MessageBarActions>
        </MessageBar>
      )}
      {locked === 'password' && (
        <MessageBar intent="warning" layout="multiline" className={styles.lock}>
          <MessageBarBody>
            <MessageBarTitle>Смените временный пароль.</MessageBarTitle> Пока действует пароль, выданный администратором, остальные разделы закрыты. Форма смены пароля — ниже на этой странице.
          </MessageBarBody>
        </MessageBar>
      )}
      <Panel title="Учётная запись">
        <KeyValues
          items={[
            ['Имя', me.name],
            ['Логин', me.username],
            ['Роли', (me.roles ?? [me.role]).map((role: string) => roleLabel[role] ?? role).join(', ')],
            ['Подразделение', me.department],
          ]}
        />
      </Panel>

      {mfaShown && (
      <Panel title="Двухфакторная аутентификация" description="Одноразовые коды из приложения-аутентификатора (TOTP)">
        {me.mfa_enabled ? (
          <Stack>
            <div>
              <ToneBadge tone="success">Включена</ToneBadge>
            </div>
            {security.data && !security.data.recovery_codes_remaining && <Note intent="warning">Резервных кодов нет. Выпустите их ниже и сохраните вне компьютера: без телефона и без кодов войти не получится.</Note>}
          </Stack>
        ) : (
          <Stack>
            <Muted>{me.mfa_required ? 'Для вашей роли обязательна: без неё разделы консоли недоступны.' : 'Не включена. При входе запрашивается только пароль.'}</Muted>
            <div>
              <Button appearance={locked === 'mfa' ? 'secondary' : 'primary'} onClick={startMfa}>
                Настроить MFA
              </Button>
            </div>
          </Stack>
        )}
      </Panel>
      )}

      <Panel title="Смена пароля" description="После смены все ваши сессии завершатся">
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
            <Field label="Текущий пароль" required>
              <Input name="current_password" type="password" autoComplete="current-password" required />
            </Field>
            <Field label="Новый пароль" required hint="Не короче 14 символов.">
              <Input name="new_password" type="password" autoComplete="new-password" minLength={14} required />
            </Field>
          </FormGrid>
          <div>
            <Button type="submit" appearance={locked === 'password' ? 'primary' : 'secondary'}>
              Сменить пароль и завершить сессии
            </Button>
          </div>
        </form>
      </Panel>

      {mfaShown && (
      <Panel
        title="Резервные коды MFA"
        description={`Каждый код заменяет код аутентификатора один раз. Осталось: ${security.data?.recovery_codes_remaining ?? 0}. Перевыпуск отменяет прежние коды.`}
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
            <Field label="Подтвердите пароль" required>
              <Input name="current_password" type="password" autoComplete="current-password" required />
            </Field>
          </FormGrid>
          <div>
            <Button type="submit" disabled={!me.mfa_enabled}>
              Выпустить новые коды
            </Button>
          </div>
        </form>
        {codes.length > 0 && (
          <Stack>
            <Note intent="warning">Сохраните коды вне компьютера. Они показываются только сейчас.</Note>
            <Secret>{codes.join('  ')}</Secret>
          </Stack>
        )}
      </Panel>
      )}

      <Panel title="Активные сессии" description="Сессия завершается через 30 минут без действий и не позже чем через 8 часов">
        <Stack>
          {(sessions.data ?? []).map((session) => (
            <Actions key={session.id}>
              <ToneBadge tone={session.current ? 'brand' : 'subtle'}>{session.current ? 'Текущая сессия' : 'Другая сессия'}</ToneBadge>
              <Muted>Последняя активность: {formatDateTime(session.last_seen * 1000)}</Muted>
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
                Завершить
              </Button>
            </Actions>
          ))}
        </Stack>
      </Panel>

      {mfa && (
        <Modal
          title="Настройка двухфакторной аутентификации"
          onClose={() => setMfa(null)}
          onSubmit={(target) =>
            guard(async () => {
              const wasLocked = locked === 'mfa';
              await api('/auth/mfa/confirm', 'POST', { otp: formValues(target).otp });
              setMfa(null);
              await refreshMe();
              await security.reload();
              notify(wasLocked ? 'MFA включена. Разделы консоли открыты.' : 'Двухфакторная аутентификация включена', 'success');
            })
          }
          actions={
            <Button appearance="primary" type="submit">
              Включить MFA
            </Button>
          }
        >
          <Stack>
          <div className={styles.setup}>
            {mfa.uri && <QrCode value={mfa.uri} label="QR-код для приложения-аутентификатора" />}
            <div className={styles.steps}>
              <ol className={styles.list}>
                <li>Откройте на телефоне приложение-аутентификатор: Microsoft Authenticator, Google Authenticator или другое с поддержкой TOTP.</li>
                <li>Добавьте учётную запись и отсканируйте QR-код.</li>
                <li>Введите шестизначный код, который покажет приложение.</li>
              </ol>
              <Field label="Код из приложения" required>
                <Input name="otp" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} placeholder="000000" autoFocus required />
              </Field>
            </div>
          </div>
            <Muted>Не получается отсканировать? Введите этот ключ в приложении вручную. Ключ — секрет: никому его не передавайте.</Muted>
            <Secret>{mfa.secret}</Secret>
            <div>
              <CopyButton value={mfa.secret} label="Копировать ключ" />
            </div>
          </Stack>
        </Modal>
      )}
    </Page>
  );
}
