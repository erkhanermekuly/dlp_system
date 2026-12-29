import { Scene, Fact } from '../components/Scene';
import { useState } from 'react';
import { Icon } from '../components/icons';
import { api, formValues, type Row } from '../services/api';
import { routeParams, useLoader } from '../services/hooks';
import { roleLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Cell, DataTable, EmptyState, ErrorBar, FormGrid, Modal, Mono, Note, Page, Panel, Stack, ToneBadge, type Column, Button, Caption1, Field, Input, NewPassword, Tab, TabList, Textarea } from '../components/ui';
import { tr } from '../services/i18n';
import { PrivilegedAccounts } from './privileged';
import { ExternalSystems } from './integrations';

// New accounts receive the built-in administrator role.
function OneRole() {
  return (
    <>
      <input type="hidden" name="role" value="admin" />
      <Caption1>{tr("Роль:")} {roleLabel.admin}</Caption1>
    </>
  );
}

function Users() {
  const { me, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/users'), []);
  const [dialog, setDialog] = useState<{ kind: 'create' | 'access' | 'password' | 'emergency'; user?: Row } | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (work: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await work();
      notify(done, 'success');
      setDialog(null);
      await list.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const allColumns: Column<Row>[] = [
    { key: 'name', title: tr("Пользователь"), render: (u) => <Cell primary={u.name} secondary={<><Mono>{u.username}</Mono>{u.source === 'directory' ? tr(" · из каталога") : u.source === 'sso' ? tr(" · единый вход") : ''}</>} />, sort: (u) => u.name },
    {
      key: 'roles',
      title: tr("Роли"),
      render: (u) => (
        <Cell
          primary={roleLabel[u.role] ?? u.role}
          secondary={(u.roles as string[]).filter((role) => role !== u.role).length ? tr("также: ") + (u.roles as string[]).filter((role) => role !== u.role).map((role) => roleLabel[role] ?? role).join(', ') : ''}
        />
      ),
      sort: (u) => u.role,
    },
    { key: 'department', title: tr("Подразделение"), render: (u) => u.department || '—', sort: (u) => u.department },
    { key: 'mfa', title: 'MFA', render: (u) => <ToneBadge tone={u.mfa_enabled ? 'success' : u.mfa_required ? 'danger' : 'subtle'}>{u.mfa_enabled ? tr("Включена") : tr("Не настроена")}</ToneBadge>, width: '170px' },
    {
      key: 'state',
      title: tr("Доступ"),
      render: (u) => (
        <Actions>
          <ToneBadge tone={u.enabled ? 'success' : 'subtle'}>{u.enabled ? tr("Включён") : tr("Отключён")}</ToneBadge>
          {u.emergency && <ToneBadge tone="danger">{tr("Аварийная")}</ToneBadge>}
        </Actions>
      ),
      width: '150px',
    },
    {
      key: 'actions',
      title: '',
      width: '350px',
      render: (u) =>
        u.id === me.id ? (
          <Actions>
            <Button size="small" onClick={() => setDialog({ kind: 'access', user: u })}>
              
              {tr("Изменить сведения")}
            </Button>
          </Actions>
        ) : (
          <Actions>
            <Button size="small" onClick={() => setDialog({ kind: 'access', user: u })}>
              
              {tr("Изменить доступ")}
            </Button>
            {(u.source ?? 'local') === 'local' && (
              <Button size="small" onClick={() => setDialog({ kind: 'emergency', user: u })}>
                {u.emergency ? tr("Снять «аварийная»") : tr("Сделать аварийной")}
              </Button>
            )}
            {(u.source ?? 'local') === 'local' && (
              <Button size="small" onClick={() => setDialog({ kind: 'password', user: u })}>
                
                {tr("Сбросить пароль")}
              </Button>
            )}
            <Button size="small" appearance="subtle" onClick={() => submit(() => api('/users/' + u.id, 'PATCH', { enabled: !u.enabled }), u.enabled ? tr("Пользователь отключён") : tr("Пользователь включён"))}>
              {u.enabled ? tr("Отключить") : tr("Включить")}
            </Button>
          </Actions>
        ),
    },
  ];
  // With MFA switched off for the installation the column would only repeat «не настроена».
  const columns = me.mfa_available === false ? allColumns.filter((column) => column.key !== 'mfa') : allColumns;

  const ownRecord = list.data?.find((user) => user.id === me.id);
  const account = ownRecord ?? me;
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Scene art="roles">
        <Fact icon="person" label={tr("Учётная запись")}>{account.name}</Fact>
        <Fact icon="group" label={tr("Роли")}>{(account.roles ?? [account.role]).map((role: string) => roleLabel[role] ?? role).join(', ')}</Fact>
        {account.department && <Fact icon="dns" label={tr("Подразделение")}>{account.department}</Fact>}
        {me.mfa_available !== false && account.mfa_enabled != null && (
          <Fact icon="verified_user" label="MFA">{account.mfa_enabled ? tr("Включена") : tr("Не настроена")}</Fact>
        )}
        <Fact icon="group" label={tr("Учётные записи")}>{list.data?.length ?? '—'}</Fact>
        {ownRecord && <Button onClick={() => setDialog({ kind: 'access', user: ownRecord })}>{tr("Изменить сведения")}</Button>}
      </Scene>
      <Panel
        flush
        title={tr("Учётные записи")}
        count={list.data?.length}
        actions={
          <Button appearance="primary" icon={<Icon name="person_add" />} onClick={() => setDialog({ kind: 'create' })}>
            
            {tr("Добавить пользователя")}
          </Button>
        }
      >
        <DataTable label={tr("Пользователи")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Пользователей нет")} />} />
      </Panel>

      {dialog?.kind === 'create' && (
        <Modal
          title={tr("Новый пользователь")}
          onClose={() => setDialog(null)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(() => api('/users', 'POST', { ...values, extra_roles: [] }), tr("Пользователь создан"));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Создать пользователя")}
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label={tr("Имя")} required>
                <Input name="name" required minLength={2} />
              </Field>
              <Field label={tr("Логин")} required hint={tr("Латинские буквы, цифры, точка, дефис.")}>
                <Input name="username" pattern="[a-zA-Z0-9._\-]+" minLength={3} required />
              </Field>
              <Field label={tr("Пароль")} required hint={tr("Не короче 12 символов.")}>
                <NewPassword name="password" minLength={12} />
              </Field>
              <Field label={tr("Подразделение")}>
                <Input name="department" />
              </Field>
            </FormGrid>
            <OneRole />
          </Stack>
        </Modal>
      )}

      {dialog?.kind === 'access' && dialog.user && (
        <Modal
          title={tr("Доступ: {0}", dialog.user.name)}
          onClose={() => setDialog(null)}
          onSubmit={(target) => {
            const values = formValues(target);
            const user = dialog.user!;
            void submit(
              () => api('/users/' + user.id + '/access', 'PUT', { ...values, expected_version: user.access_version }),
              tr("Сведения сохранены"),
            );
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Сохранить сведения")}
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label={tr("Отображаемое имя")} required>
                <Input name="name" defaultValue={dialog.user.name} minLength={2} required />
              </Field>
              <Field label={tr("Подразделение")}>
                <Input name="department" defaultValue={dialog.user.department} />
              </Field>
            </FormGrid>
            <Caption1>{tr("Роль:")} {roleLabel[dialog.user.role] ?? dialog.user.role}</Caption1>
            <Field label={tr("Основание изменения")} required>
              <Textarea name="reason" minLength={5} required resize="vertical" />
            </Field>
            <Note>{tr("Изменение завершает все сессии пользователя и записывается в аудит. Устаревшая форма не перезапишет более новое изменение.")}</Note>
          </Stack>
        </Modal>
      )}

      {dialog?.kind === 'emergency' && dialog.user && (
        <Modal
          title={dialog.user.emergency ? tr("Снять признак аварийной: {0}", dialog.user.name) : tr("Аварийная учётная запись: {0}", dialog.user.name)}
          onClose={() => setDialog(null)}
          onSubmit={(target) =>
            void submit(
              () => api('/users/' + dialog.user!.id + '/emergency', 'PUT', { emergency: !dialog.user!.emergency, reason: formValues(target).reason }),
              dialog.user!.emergency ? tr("Признак снят") : tr("Учётная запись стала аварийной"),
            )
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {dialog.user.emergency ? tr("Снять признак") : tr("Сделать аварийной")}
            </Button>
          }
        >
          <Stack>
            <Note intent="warning">
              {tr("Аварийная — локальная учётная запись на случай, когда вход через каталог AD или Keycloak недоступен. О каждом её действии сразу сообщается руководителю ИБ: письмом, тревогой в SIEM и Telegram, записью в журнале аудита.")}
            </Note>
            <Field label={tr("Основание")} required>
              <Textarea name="reason" minLength={3} required resize="vertical" />
            </Field>
          </Stack>
        </Modal>
      )}

      {dialog?.kind === 'password' && dialog.user && (
        <Modal
          title={tr("Сброс пароля: {0}", dialog.user.name)}
          onClose={() => setDialog(null)}
          onSubmit={(target) => void submit(() => api('/users/' + dialog.user!.id + '/reset-password', 'POST', { new_password: formValues(target).new_password }), tr("Пароль сброшен, сессии завершены"))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Сбросить пароль")}
            </Button>
          }
        >
          <Stack>
            <Field label={tr("Новый временный пароль")} required hint={tr("Не короче 14 символов. При следующем входе пользователь обязан его сменить.")}>
              <NewPassword name="new_password" minLength={14} />
            </Field>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

function Roles() {
  const list = useLoader<Row[]>(() => api('/roles'), []);
  const columns: Column<Row>[] = [
    { key: 'role', title: tr("Роль"), render: (r) => <Cell primary={r.name} secondary={<Mono>{r.id}</Mono>} /> },
    { key: 'users', title: tr("Пользователей"), render: (r) => r.users, width: '140px' },
    { key: 'permissions', title: tr("Что разрешено"), render: (r) => (r.permissions.length ? (r.permissions as Row[]).map((permission) => permission.name).join(' · ') : tr("Доступа к консоли нет")) },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>{tr("Состав ролей задан моделью системы по ТЗ. Пользователю можно назначить несколько ролей — права суммируются.")}</Note>
      <Scene art="roles">
        {(list.data ?? []).map(role => (
          <Fact key={role.id} icon="group" label={role.name}>{tr("Пользователей")} · {role.users}</Fact>
        ))}
      </Scene>
      <Panel flush title={tr("Роли и права")}>
        <DataTable label={tr("Роли и права")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} />
      </Panel>
    </Stack>
  );
}

export function UsersPage() {
  const { can } = useApp();
  const [params] = useState(routeParams);
  const tabs = ['users', 'roles', 'privileged', ...(can('integrations') ? ['external'] : [])];
  const [tab, setTab] = useState(tabs.includes(params.get('tab') ?? '') ? String(params.get('tab')) : 'users');
  return (
    <Page title={tr("Пользователи и роли")} description={tr("Учётные записи, роли и область доступа по принципу минимально необходимых полномочий.")}>
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="users">{tr("Пользователи")}</Tab>
        <Tab value="roles">{tr("Роли и права")}</Tab>
        <Tab value="privileged">{tr("Привилегированные")}</Tab>
        {can('integrations') && <Tab value="external">{tr("Внешние системы")}</Tab>}
      </TabList>
      {tab === 'users' && <Users />}
      {tab === 'roles' && <Roles />}
      {tab === 'privileged' && <PrivilegedAccounts />}
      {tab === 'external' && <ExternalSystems />}
    </Page>
  );
}
