import { useState } from 'react';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { useApp } from '../components/app-context';
import { Actions, Busy, Button, Caption1, Checkbox, ErrorBar, Field, FormGrid, Input, KeyValues, Mono, Page, Panel, Textarea, useFormStyles } from '../components/ui';
import { tr } from '../services/i18n';

/** Single sign-on through Keycloak or another OpenID Connect provider (ТЗ 2.1: AC-01). */
export function SSOPage() {
  const form = useFormStyles();
  const { notify, can } = useApp();
  const settings = useLoader<Row>(() => api('/sso/settings'), []);
  const [busy, setBusy] = useState(false);
  const data = settings.data;
  const editable = can('settings');

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Page title={tr("Единый вход (Keycloak)")} description={tr("Вход администраторов через систему единого входа университета по OpenID Connect.")}>
      <ErrorBar message={settings.error} onRetry={() => void settings.reload()} />
      {!data && !settings.error && <Busy />}
      {data && (
        <Panel title={tr("Регистрация в Keycloak")} description={tr("Эти адреса указываются в настройках клиента в Keycloak.")}>
          <KeyValues
            items={[
              ['Valid redirect URIs', <Mono key="r">{data.redirect_uri}</Mono>],
              ['Valid post logout redirect URIs', <Mono key="l">{data.post_logout_redirect_uri}</Mono>],
              ['Client authentication', tr("On (конфиденциальный клиент), Standard flow, PKCE S256")],
              [tr("Состав группы в токене"), tr("Mapper «Group Membership», Token Claim Name groups, Full group path — по желанию, Add to ID token — On")],
            ]}
          />
        </Panel>
      )}
      {data && (
        <Panel title={tr("Подключение")}>
          <form
            className={form}
            key={JSON.stringify(data)}
            onSubmit={(event) => {
              event.preventDefault();
              const values = formValues(event.currentTarget);
              const body = {
                enabled: new FormData(event.currentTarget).get('enabled') === 'on',
                issuer: values.issuer,
                client_id: values.client_id,
                secret: values.secret,
                claim: values.claim,
                value: values.value,
                label: values.label,
                ca_pem: values.ca_pem,
              };
              void run(async () => {
                await api('/sso/settings', 'PUT', body);
                await settings.reload();
                notify(tr("Настройки единого входа сохранены"), 'success');
              });
            }}
          >
            <Checkbox name="enabled" label={tr("Единый вход включён")} defaultChecked={data.enabled} disabled={!editable} />
            <FormGrid>
              <Field label={tr("Издатель (Issuer)")} required hint={tr("Адрес области Keycloak: https://sso.kaztbu.edu.kz/realms/kaztbu")}>
                <Input name="issuer" defaultValue={data.issuer} required disabled={!editable} />
              </Field>
              <Field label={tr("Идентификатор клиента")} required hint={tr("Client ID в Keycloak, например university-dlp")}>
                <Input name="client_id" defaultValue={data.client_id} required disabled={!editable} />
              </Field>
              <Field label={tr("Секрет клиента")} hint={data.has_secret ? tr("Сохранён; оставьте пустым, чтобы не менять") : tr("Вкладка Credentials клиента; хранится зашифрованным")}>
                <Input name="secret" type="password" autoComplete="new-password" disabled={!editable} />
              </Field>
              <Field label={tr("Надпись на кнопке входа")} required>
                <Input name="label" defaultValue={data.label} required maxLength={60} disabled={!editable} />
              </Field>
              <Field label={tr("Утверждение в токене")} required hint={tr("groups — группы; realm_access.roles — роли области; resource_access.university-dlp.roles — роли клиента")}>
                <Input name="claim" defaultValue={data.claim} required disabled={!editable} />
              </Field>
              <Field label={tr("Значение для допуска")} required hint={tr("Группа или роль, члены которой входят как «Администратор», например dlp-admins")}>
                <Input name="value" defaultValue={data.value} required disabled={!editable} />
              </Field>
            </FormGrid>
            <Field label={tr("Сертификат центра сертификации (PEM)")} hint={tr("Если сертификат Keycloak выпущен ЦС университета")}>
              <Textarea name="ca_pem" defaultValue={data.ca_pem} rows={4} disabled={!editable} />
            </Field>
            <Caption1>
              
              {tr("Пароль и второй фактор проверяет Keycloak: обязательную настройку OTP включите в Keycloak (Required actions → Configure OTP). Пользователь консоли создаётся при первом входе; локальная учётная запись или учётная запись каталога с тем же логином не подменяется. Выход из консоли завершает и сеанс в Keycloak.")}
            </Caption1>
            {editable && (
              <Actions>
                <Button appearance="primary" type="submit" disabled={busy}>
                  
                  {tr("Сохранить")}
                </Button>
                <Button
                  disabled={busy}
                  onClick={() =>
                    run(async () => {
                      const probe = await api<Row>('/sso/test', 'POST');
                      notify(probe.ok ? tr("Keycloak отвечает: настройки поставщика получены") : probe.error, probe.ok ? 'success' : 'error');
                    })
                  }
                >
                  
                  {tr("Проверить подключение")}
                </Button>
              </Actions>
            )}
          </form>
        </Panel>
      )}
    </Page>
  );
}
