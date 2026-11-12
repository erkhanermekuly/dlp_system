import { useState } from 'react';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Busy, Button, Caption1, Checkbox, ErrorBar, Field, FormGrid, Input, KeyValues, Muted, Note, Page, Panel, Select, Stack, Textarea, ToneBadge, useFormStyles } from '../components/ui';

function List({ items, empty }: { items: string[] | undefined; empty: string }) {
  if (!items?.length) return <Muted>{empty}</Muted>;
  return <span>{items.slice(0, 50).join(', ') + (items.length > 50 ? ` и ещё ${items.length - 50}` : '')}</span>;
}

/** The university directory, Active Directory or LDAP (ТЗ 2.1: AC-01, IG-01, DR-04, PV-01). */
export function DirectoryPage() {
  const form = useFormStyles();
  const { notify, can } = useApp();
  const settings = useLoader<Row>(() => api('/directory/settings'), []);
  const result = useLoader<Row>(() => api('/directory/sync'), []);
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
  const r = result.data;

  return (
    <Page title="Каталог (AD/LDAP)" description="Вход доменной учётной записью, сверка компьютеров с агентами, привилегированные учётные записи из групп.">
      <ErrorBar message={settings.error ?? result.error} onRetry={() => void (settings.reload(), result.reload())} />
      {!data && !settings.error && <Busy />}
      {data && (
        <Panel title="Подключение">
          <form
            className={form}
            key={JSON.stringify(data)}
            onSubmit={(event) => {
              event.preventDefault();
              const values = formValues(event.currentTarget);
              const body = {
                enabled: new FormData(event.currentTarget).get('enabled') === 'on',
                url: values.url,
                flavor: values.flavor,
                ca_pem: values.ca_pem,
                bind_dn: values.bind_dn,
                password: values.password,
                base_dn: values.base_dn,
                admin_group: values.admin_group,
                privileged_groups: String(values.privileged_groups ?? '')
                  .split('\n')
                  .map((line) => line.trim())
                  .filter(Boolean),
                computers_base: values.computers_base,
              };
              void run(async () => {
                await api('/directory/settings', 'PUT', body);
                await settings.reload();
                notify('Настройки каталога сохранены', 'success');
              });
            }}
          >
            <Checkbox name="enabled" label="Каталог включён" defaultChecked={data.enabled} disabled={!editable} />
            <FormGrid>
              <Field label="Адрес контроллера" required hint="ldaps://dc.kaztbu.local:636 или ldap://…:389 (тогда со StartTLS)">
                <Input name="url" defaultValue={data.url} required disabled={!editable} />
              </Field>
              <Field label="Вид каталога">
                <Select name="flavor" defaultValue={data.flavor || 'ad'} disabled={!editable}>
                  <option value="ad">Active Directory (вложенные группы)</option>
                  <option value="ldap">LDAP (OpenLDAP, FreeIPA)</option>
                </Select>
              </Field>
              <Field label="Служебная учётная запись" required hint="Только чтение: svc.dlp@kaztbu.local или её DN">
                <Input name="bind_dn" defaultValue={data.bind_dn} required disabled={!editable} />
              </Field>
              <Field label="Пароль служебной учётной записи" hint={data.has_password ? 'Сохранён; оставьте пустым, чтобы не менять' : 'Хранится зашифрованным'}>
                <Input name="password" type="password" autoComplete="new-password" disabled={!editable} />
              </Field>
              <Field label="База поиска" required hint="DC=kaztbu,DC=local">
                <Input name="base_dn" defaultValue={data.base_dn} required disabled={!editable} />
              </Field>
              <Field label="Компьютеры" hint="Подразделение с компьютерами; пусто — вся база">
                <Input name="computers_base" defaultValue={data.computers_base} disabled={!editable} />
              </Field>
              <Field label="Группа администраторов DLP" hint="Её члены входят в консоль доменным паролем как «Администратор»">
                <Input name="admin_group" defaultValue={data.admin_group} disabled={!editable} />
              </Field>
              <Field label="Группы привилегированных учётных записей" hint="DN групп по одной в строке, например Domain Admins; для записи сеансов на серверах">
                <Textarea name="privileged_groups" defaultValue={(data.privileged_groups ?? []).join('\n')} rows={3} disabled={!editable} />
              </Field>
            </FormGrid>
            <Field label="Сертификат центра сертификации (PEM)" hint="Если сертификат контроллера выпущен ЦС университета">
              <Textarea name="ca_pem" defaultValue={data.ca_pem} rows={4} disabled={!editable} />
            </Field>
            <Caption1>
              Пароль передаётся только по зашифрованному соединению. Локальная учётная запись консоли с тем же именем входит своим паролем: доменная её не заменяет. Учётная запись, исключённая из группы, отключается при ближайшей сверке (раз в час или по кнопке).
            </Caption1>
            {editable && (
              <Actions>
                <Button appearance="primary" type="submit" disabled={busy}>
                  Сохранить
                </Button>
                <Button
                  disabled={busy}
                  onClick={() =>
                    run(async () => {
                      const probe = await api<Row>('/directory/test', 'POST');
                      notify(
                        probe.ok ? `Подключение работает: администраторов в группе ${probe.administrators ?? '—'}, компьютеров ${probe.computers}` : probe.error,
                        probe.ok ? 'success' : 'error',
                      );
                    })
                  }
                >
                  Проверить подключение
                </Button>
                <Button
                  disabled={busy || !data.enabled}
                  onClick={() =>
                    run(async () => {
                      await api('/directory/sync', 'POST');
                      await result.reload();
                      notify('Сверка выполнена', 'success');
                    })
                  }
                >
                  Сверить сейчас
                </Button>
              </Actions>
            )}
          </form>
        </Panel>
      )}
      {r && r.at && (
        <Panel title="Последняя сверка" description={formatDateTime(r.at)}>
          <Stack>
            {!r.ok && <Note intent="error" title="Сверка не выполнена">{r.error}</Note>}
            {r.ok && (
              <KeyValues
                items={[
                  ['Компьютеров в каталоге', String(r.computers)],
                  ['С агентом', String(r.with_agent)],
                  ['Без агента', <List key="no" items={r.no_agent} empty="все компьютеры каталога защищены" />],
                  ['Агенты вне каталога', <List key="out" items={r.not_in_directory} empty="нет" />],
                  ['Отключены в каталоге, агент работает', <List key="dis" items={r.disabled_with_agent} empty="нет" />],
                  ['Привилегированных учётных записей из групп', String(r.privileged)],
                  ['Добавлены в перечень', <List key="add" items={r.privileged_added} empty="нет" />],
                  ['Убраны из перечня', <List key="rm" items={r.privileged_removed} empty="нет" />],
                  ['Администраторы отключены (вышли из группы)', <List key="rev" items={r.administrators_revoked} empty="нет" />],
                ]}
              />
            )}
            {r.ok && (r.no_agent?.length ?? 0) > 0 && <ToneBadge tone="warning">{`Без агента: ${r.no_agent.length}`}</ToneBadge>}
          </Stack>
        </Panel>
      )}
    </Page>
  );
}
