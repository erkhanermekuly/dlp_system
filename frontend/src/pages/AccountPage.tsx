import { useState } from 'react';
import { Button, Field, Input } from '@fluentui/react-components';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime, roleLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, ErrorBar, FormGrid, KeyValues, Modal, Muted, Note, Page, Panel, Secret, Stack, ToneBadge, useFormStyles } from '../components/ui';

/** Own account: password, two-factor authentication, recovery codes and sessions. */
export function AccountPage() {
  const form = useFormStyles();
  const { me, notify, refreshMe, signOut } = useApp();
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

  return (
    <Page title="Профиль и безопасность" description="Пароль, двухфакторная аутентификация, резервные коды и сессии.">
      <ErrorBar message={security.error || sessions.error} />
      {security.data?.must_change_password && <Note intent="warning">Смените временный пароль, чтобы продолжить работу.</Note>}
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

      <Panel title="Двухфакторная аутентификация" description="Одноразовые коды из приложения-аутентификатора (TOTP)">
        {me.mfa_enabled ? (
          <ToneBadge tone="success">Включена</ToneBadge>
        ) : (
          <Stack>
            {me.mfa_required && <Note intent="warning">Для вашей роли двухфакторная аутентификация обязательна: без неё разделы консоли недоступны.</Note>}
            <div>
              <Button appearance="primary" onClick={() => guard(async () => setMfa(await api<Row>('/auth/mfa/setup', 'POST')))}>
                Настроить MFA
              </Button>
            </div>
          </Stack>
        )}
      </Panel>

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
            <Button type="submit">Сменить пароль и завершить сессии</Button>
          </div>
        </form>
      </Panel>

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
          title="Настройка MFA"
          onClose={() => setMfa(null)}
          onSubmit={(target) =>
            guard(async () => {
              await api('/auth/mfa/confirm', 'POST', { otp: formValues(target).otp });
              setMfa(null);
              await refreshMe();
              notify('Двухфакторная аутентификация включена', 'success');
            })
          }
          actions={
            <Button appearance="primary" type="submit">
              Подтвердить
            </Button>
          }
        >
          <Stack>
            <span>Добавьте ключ в приложение-аутентификатор и введите код из него. Никому не передавайте ключ.</span>
            <Secret>{mfa.secret}</Secret>
            <Field label="Одноразовый код" required>
              <Input name="otp" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required />
            </Field>
          </Stack>
        </Modal>
      )}
    </Page>
  );
}
