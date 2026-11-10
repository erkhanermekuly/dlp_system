import { useState } from 'react';
import { Button, Caption1, Checkbox, Field, Input, Label, Select, Tab, TabList, Textarea, makeStyles, tokens, useId } from '@fluentui/react-components';
import { PersonAdd20Regular } from '@fluentui/react-icons';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { roleLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Cell, DataTable, EmptyState, ErrorBar, FormGrid, Modal, Mono, Muted, Note, Page, Panel, Stack, ToneBadge, type Column } from '../components/ui';

const useStyles = makeStyles({
  group: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXXS },
  roles: { display: 'flex', flexWrap: 'wrap', gap: `${tokens.spacingVerticalXS} ${tokens.spacingHorizontalL}` },
  hint: { color: tokens.colorNeutralForeground3 },
});

/** Extra roles as checkboxes; the primary role is excluded when the form is read. */
function ExtraRoles({ selected = [], primary = '' }: { selected?: string[]; primary?: string }) {
  const styles = useStyles();
  const labelId = useId('extra-roles');
  // A plain group, not a Field: a Field gives its single control one id, which would tie every label to the first box.
  return (
    <div role="group" aria-labelledby={labelId} className={styles.group}>
      <Label id={labelId}>Дополнительные роли</Label>
      <div className={styles.roles}>
        {Object.entries(roleLabel).map(([role, label]) => (
          <Checkbox key={role} name="extra_roles" value={role} label={label} defaultChecked={selected.includes(role) && role !== primary} />
        ))}
      </div>
      <Caption1 className={styles.hint}>Права суммируются: пользователь получает всё, что разрешает любая из его ролей.</Caption1>
    </div>
  );
}

function readRoles(form: HTMLFormElement, primary: string): string[] {
  return new FormData(form)
    .getAll('extra_roles')
    .map(String)
    .filter((role) => role !== primary);
}

function Users() {
  const { me, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/users'), []);
  const [dialog, setDialog] = useState<{ kind: 'create' | 'access' | 'password'; user?: Row } | null>(null);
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
    { key: 'name', title: 'Пользователь', render: (u) => <Cell primary={u.name} secondary={<Mono>{u.username}</Mono>} />, sort: (u) => u.name },
    {
      key: 'roles',
      title: 'Роли',
      render: (u) => (
        <Cell
          primary={roleLabel[u.role] ?? u.role}
          secondary={(u.roles as string[]).filter((role) => role !== u.role).length ? 'также: ' + (u.roles as string[]).filter((role) => role !== u.role).map((role) => roleLabel[role] ?? role).join(', ') : ''}
        />
      ),
      sort: (u) => u.role,
    },
    { key: 'department', title: 'Подразделение', render: (u) => u.department || '—', sort: (u) => u.department },
    { key: 'mfa', title: 'MFA', render: (u) => <ToneBadge tone={u.mfa_enabled ? 'success' : u.mfa_required ? 'danger' : 'subtle'}>{u.mfa_enabled ? 'Включена' : 'Не настроена'}</ToneBadge>, width: '130px' },
    { key: 'state', title: 'Доступ', render: (u) => <ToneBadge tone={u.enabled ? 'success' : 'subtle'}>{u.enabled ? 'Включён' : 'Отключён'}</ToneBadge>, width: '110px' },
    {
      key: 'actions',
      title: '',
      width: '360px',
      render: (u) =>
        u.id === me.id ? (
          <Muted>Собственные права меняет другой администратор</Muted>
        ) : (
          <Actions>
            <Button size="small" onClick={() => setDialog({ kind: 'access', user: u })}>
              Изменить доступ
            </Button>
            <Button size="small" onClick={() => setDialog({ kind: 'password', user: u })}>
              Сбросить пароль
            </Button>
            <Button size="small" appearance="subtle" onClick={() => submit(() => api('/users/' + u.id, 'PATCH', { enabled: !u.enabled }), u.enabled ? 'Пользователь отключён' : 'Пользователь включён')}>
              {u.enabled ? 'Отключить' : 'Включить'}
            </Button>
          </Actions>
        ),
    },
  ];
  // With MFA switched off for the installation the column would only repeat «не настроена».
  const columns = me.mfa_available === false ? allColumns.filter((column) => column.key !== 'mfa') : allColumns;

  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title="Учётные записи"
        count={list.data?.length}
        actions={
          <Button appearance="primary" icon={<PersonAdd20Regular />} onClick={() => setDialog({ kind: 'create' })}>
            Добавить пользователя
          </Button>
        }
      >
        <DataTable label="Пользователи" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title="Пользователей нет" />} />
      </Panel>

      {dialog?.kind === 'create' && (
        <Modal
          title="Новый пользователь"
          onClose={() => setDialog(null)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(() => api('/users', 'POST', { ...values, extra_roles: readRoles(target, values.role) }), 'Пользователь создан');
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Создать пользователя
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label="Имя" required>
                <Input name="name" required minLength={2} />
              </Field>
              <Field label="Логин" required hint="Латинские буквы, цифры, точка, дефис.">
                <Input name="username" pattern="[a-zA-Z0-9._-]+" minLength={3} required />
              </Field>
              <Field label="Пароль" required hint="Не короче 12 символов.">
                <Input name="password" type="password" minLength={12} autoComplete="new-password" required />
              </Field>
              <Field label="Основная роль">
                <Select name="role" defaultValue="analyst">
                  {Object.entries(roleLabel).map(([role, label]) => (
                    <option key={role} value={role}>
                      {label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Подразделение" hint="Обязательно для руководителя подразделения.">
                <Input name="department" />
              </Field>
            </FormGrid>
            <ExtraRoles />
          </Stack>
        </Modal>
      )}

      {dialog?.kind === 'access' && dialog.user && (
        <Modal
          title={`Доступ: ${dialog.user.name}`}
          onClose={() => setDialog(null)}
          onSubmit={(target) => {
            const values = formValues(target);
            const user = dialog.user!;
            void submit(
              () => api('/users/' + user.id + '/access', 'PUT', { ...values, extra_roles: readRoles(target, values.role), expected_version: user.access_version }),
              'Полномочия изменены, сессии пользователя завершены',
            );
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Изменить права и отозвать сессии
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label="Отображаемое имя" required>
                <Input name="name" defaultValue={dialog.user.name} minLength={2} required />
              </Field>
              <Field label="Основная роль">
                <Select name="role" defaultValue={dialog.user.role}>
                  {Object.entries(roleLabel).map(([role, label]) => (
                    <option key={role} value={role}>
                      {label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Подразделение" hint="Обязательно для руководителя подразделения.">
                <Input name="department" defaultValue={dialog.user.department} />
              </Field>
            </FormGrid>
            <ExtraRoles selected={dialog.user.roles} primary={dialog.user.role} />
            <Field label="Основание изменения" required>
              <Textarea name="reason" minLength={5} required resize="vertical" />
            </Field>
            <Note>Изменение завершает все сессии пользователя и записывается в аудит. Устаревшая форма не перезапишет более новое изменение.</Note>
          </Stack>
        </Modal>
      )}

      {dialog?.kind === 'password' && dialog.user && (
        <Modal
          title={`Сброс пароля: ${dialog.user.name}`}
          onClose={() => setDialog(null)}
          onSubmit={(target) => void submit(() => api('/users/' + dialog.user!.id + '/reset-password', 'POST', { new_password: formValues(target).new_password }), 'Пароль сброшен, сессии завершены')}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Сбросить пароль
            </Button>
          }
        >
          <Stack>
            <Field label="Новый временный пароль" required hint="Не короче 14 символов. При следующем входе пользователь обязан его сменить.">
              <Input name="new_password" type="password" autoComplete="new-password" minLength={14} required />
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
    { key: 'role', title: 'Роль', render: (r) => <Cell primary={r.name} secondary={<Mono>{r.id}</Mono>} /> },
    { key: 'users', title: 'Пользователей', render: (r) => r.users, width: '140px' },
    { key: 'permissions', title: 'Что разрешено', render: (r) => (r.permissions.length ? (r.permissions as Row[]).map((permission) => permission.name).join(' · ') : 'Доступа к консоли нет') },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>Состав ролей задан моделью системы по ТЗ. Пользователю можно назначить несколько ролей — права суммируются.</Note>
      <Panel flush title="Роли и права">
        <DataTable label="Роли и права" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} />
      </Panel>
    </Stack>
  );
}

export function UsersPage() {
  const [tab, setTab] = useState('users');
  return (
    <Page title="Пользователи и роли" description="Учётные записи, роли и область доступа по принципу минимально необходимых полномочий.">
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="users">Пользователи</Tab>
        <Tab value="roles">Роли и права</Tab>
      </TabList>
      {tab === 'users' ? <Users /> : <Roles />}
    </Page>
  );
}
