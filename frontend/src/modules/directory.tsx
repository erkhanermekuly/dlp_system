import { useState } from 'react';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Busy, Button, Caption1, Checkbox, ErrorBar, Field, FormGrid, Input, KeyValues, Muted, Note, Panel, Select, Stack, Textarea, ToneBadge, useFormStyles } from '../components/ui';
import { tr } from '../services/i18n';

function List({ items, empty }: { items: string[] | undefined; empty: string }) {
  if (!items?.length) return <Muted>{empty}</Muted>;
  return <span>{items.slice(0, 50).join(', ') + (items.length > 50 ? tr(" и ещё {0}", items.length - 50) : '')}</span>;
}

/**
 * «Устройства → Каталог AD»: the domain of the university (ТЗ 2.1: IG-01, DR-04, SP-05, PV-01). Computers of the domain are
 * reconciled with the agents, a silent agent of a working computer opens an incident, members of the privileged groups
 * fill the list of privileged accounts. Signing in to the console with a domain account is not used (decision of the
 * project owner, 19 Nov 2026): the console does not set the group of DLP administrators, so the domain lets nobody in.
 */
export function DirectoryTab() {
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
    <Stack>
      <Note>
        {tr("Каталог нужен для сверки компьютеров домена с агентами, инцидента о пропавшем агенте работающего компьютера и перечня привилегированных учётных записей из групп. Вход в консоль доменной учётной записью не используется.")}
      </Note>
      <ErrorBar message={settings.error ?? result.error} onRetry={() => void (settings.reload(), result.reload())} />
      {!data && !settings.error && <Busy />}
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
                url: values.url,
                flavor: values.flavor,
                ca_pem: values.ca_pem,
                bind_dn: values.bind_dn,
                password: values.password,
                base_dn: values.base_dn,
                admin_group: '',
                privileged_groups: String(values.privileged_groups ?? '')
                  .split('\n')
                  .map((line) => line.trim())
                  .filter(Boolean),
                computers_base: values.computers_base,
              };
              void run(async () => {
                await api('/directory/settings', 'PUT', body);
                await settings.reload();
                notify(tr("Настройки каталога сохранены"), 'success');
              });
            }}
          >
            <Checkbox name="enabled" label={tr("Каталог включён")} defaultChecked={data.enabled} disabled={!editable} />
            <FormGrid>
              <Field label={tr("Адрес контроллера")} required hint={tr("ldaps://dc.kaztbu.local:636 или ldap://…:389 (тогда со StartTLS)")}>
                <Input name="url" defaultValue={data.url} required disabled={!editable} />
              </Field>
              <Field label={tr("Вид каталога")}>
                <Select name="flavor" defaultValue={data.flavor || 'ad'} disabled={!editable}>
                  <option value="ad">{tr("Active Directory (вложенные группы)")}</option>
                  <option value="ldap">LDAP (OpenLDAP, FreeIPA)</option>
                </Select>
              </Field>
              <Field label={tr("Служебная учётная запись")} required hint={tr("Только чтение: svc.dlp@kaztbu.local или её DN")}>
                <Input name="bind_dn" defaultValue={data.bind_dn} required disabled={!editable} />
              </Field>
              <Field label={tr("Пароль служебной учётной записи")} hint={data.has_password ? tr("Сохранён; оставьте пустым, чтобы не менять") : tr("Хранится зашифрованным")}>
                <Input name="password" type="password" autoComplete="new-password" disabled={!editable} />
              </Field>
              <Field label={tr("База поиска")} required hint="DC=kaztbu,DC=local">
                <Input name="base_dn" defaultValue={data.base_dn} required disabled={!editable} />
              </Field>
              <Field label={tr("Компьютеры")} hint={tr("Подразделение с компьютерами; пусто — вся база")}>
                <Input name="computers_base" defaultValue={data.computers_base} disabled={!editable} />
              </Field>
              <Field label={tr("Группы привилегированных учётных записей")} hint={tr("DN групп по одной в строке, например Domain Admins; их члены попадают в «Пользователи и роли → Привилегированные»")}>
                <Textarea name="privileged_groups" defaultValue={(data.privileged_groups ?? []).join('\n')} rows={3} disabled={!editable} />
              </Field>
            </FormGrid>
            <Field label={tr("Сертификат центра сертификации (PEM)")} hint={tr("Если сертификат контроллера выпущен ЦС университета")}>
              <Textarea name="ca_pem" defaultValue={data.ca_pem} rows={4} disabled={!editable} />
            </Field>
            <Caption1>
              
              {tr("Каталог читается только по зашифрованному соединению. Сверка выполняется раз в час и по кнопке.")}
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
                      const probe = await api<Row>('/directory/test', 'POST');
                      notify(
                        probe.ok ? tr("Подключение работает: компьютеров в каталоге {0}", probe.computers) : probe.error,
                        probe.ok ? 'success' : 'error',
                      );
                    })
                  }
                >
                  
                  {tr("Проверить подключение")}
                </Button>
                <Button
                  disabled={busy || !data.enabled}
                  onClick={() =>
                    run(async () => {
                      await api('/directory/sync', 'POST');
                      await result.reload();
                      notify(tr("Сверка выполнена"), 'success');
                    })
                  }
                >
                  
                  {tr("Сверить сейчас")}
                </Button>
              </Actions>
            )}
          </form>
        </Panel>
      )}
      {r && r.at && (
        <Panel title={tr("Последняя сверка")} description={formatDateTime(r.at)}>
          <Stack>
            {!r.ok && <Note intent="error" title={tr("Сверка не выполнена")}>{r.error}</Note>}
            {r.ok && (
              <KeyValues
                items={[
                  [tr("Компьютеров в каталоге"), String(r.computers)],
                  [tr("С агентом"), String(r.with_agent)],
                  [tr("Без агента"), <List key="no" items={r.no_agent} empty={tr("все компьютеры каталога защищены")} />],
                  [tr("Агенты вне каталога"), <List key="out" items={r.not_in_directory} empty={tr("нет")} />],
                  [tr("Отключены в каталоге, агент работает"), <List key="dis" items={r.disabled_with_agent} empty={tr("нет")} />],
                  [tr("Агент молчит, компьютер работает (инцидент)"), <List key="silent" items={r.silent_agents ?? []} empty={tr("нет")} />],
                  [tr("Привилегированных учётных записей из групп"), String(r.privileged)],
                  [tr("Добавлены в перечень"), <List key="add" items={r.privileged_added} empty={tr("нет")} />],
                  [tr("Убраны из перечня"), <List key="rm" items={r.privileged_removed} empty={tr("нет")} />],
                ]}
              />
            )}
            {r.ok && (r.no_agent?.length ?? 0) > 0 && <ToneBadge tone="warning">{tr("Без агента: {0}", r.no_agent.length)}</ToneBadge>}
          </Stack>
        </Panel>
      )}
    </Stack>
  );
}
