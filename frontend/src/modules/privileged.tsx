import { useState } from 'react';
import { PlusOutlined } from '@ant-design/icons';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Cell, DataTable, EmptyState, ErrorBar, FormGrid, Modal, Muted, Note, Panel, Stack, type Column, Button, Field, Input, Textarea } from '../components/ui';
import { tr } from '../services/i18n';

/**
 * «Пользователи и роли → Привилегированные» (ТЗ 2.1, PV-01): system administrators, DLP administrators, administrators of
 * databases and applications. Accounts are entered here or come from the privileged groups of the directory; an
 * incident of an account on the list is of high severity at least.
 */
export function PrivilegedAccounts() {
  const { can, me, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/privileged-accounts'), []);
  const [add, setAdd] = useState(false);
  const [remove, setRemove] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const own = String(me.username ?? '').toLowerCase();
  const act = async (work: () => Promise<unknown>, done: string, close: () => void) => {
    setBusy(true);
    try {
      await work();
      close();
      await list.reload();
      notify(done, 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const columns: Column<Row>[] = [
    { key: 'account', title: tr("Учётная запись"), render: (a) => <Cell primary={a.account} secondary={a.name} />, sort: (a) => a.account },
    { key: 'source', title: tr("Откуда"), render: (a) => (a.source ? tr("группа каталога {0}", a.source) : tr("внесена вручную")) },
    { key: 'comment', title: tr("Комментарий"), render: (a) => a.comment || '—' },
    { key: 'added', title: tr("Внёс"), render: (a) => <Cell primary={a.added_by} secondary={formatDateTime(a.added_at, true)} />, width: '170px' },
    {
      key: 'actions',
      title: '',
      width: '140px',
      render: (a) =>
        can('users') &&
        (a.account === own ? (
          <Muted>{tr("своя учётная запись")}</Muted>
        ) : a.source ? (
          <Muted>{tr("из каталога")}</Muted>
        ) : (
          <Button size="small" onClick={() => setRemove(a)}>
            {tr("Исключить")}
          </Button>
        )),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>
        {tr("Инцидент учётной записи из перечня получает критичность не ниже высокой. Имя указывается без домена: «KAZUTB\\a.ivanov» и «a.ivanov@kaztbu.edu.kz» — одна учётная запись.")}
      </Note>
      <Panel
        flush
        title={tr("Привилегированные учётные записи")}
        count={list.data?.length}
        actions={
          can('users') && (
            <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setAdd(true)}>
              {tr("Добавить учётную запись")}
            </Button>
          )
        }
      >
        <DataTable
          label={tr("Привилегированные учётные записи")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState title={tr("Перечень пуст")} hint={tr("Добавьте учётные записи администраторов или назовите группы каталога в настройках каталога.")} />}
        />
      </Panel>
      {add && (
        <Modal
          title={tr("Привилегированная учётная запись")}
          onClose={() => setAdd(false)}
          onSubmit={(target) => void act(() => api('/privileged-accounts', 'POST', formValues(target)), tr("Учётная запись внесена в перечень"), () => setAdd(false))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {tr("Добавить")}
            </Button>
          }
        >
          <FormGrid>
            <Field label={tr("Учётная запись")} required hint={tr("Например a.ivanov, administrator, root.")}>
              <Input name="account" required maxLength={200} />
            </Field>
            <Field label={tr("Кто это")}>
              <Input name="name" maxLength={200} placeholder={tr("Фамилия И. О., должность")} />
            </Field>
            <Field label={tr("Комментарий")}>
              <Input name="comment" maxLength={500} placeholder={tr("Например: администратор базы данных")} />
            </Field>
          </FormGrid>
        </Modal>
      )}
      {remove && (
        <Modal
          title={tr("Исключить {0}", remove.account)}
          onClose={() => setRemove(null)}
          onSubmit={(target) =>
            void act(() => api(`/privileged-accounts/${remove.id}/remove`, 'POST', { reason: formValues(target).reason }), tr("Учётная запись исключена из перечня"), () => setRemove(null))
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {tr("Исключить")}
            </Button>
          }
        >
          <Field label={tr("Основание")} required>
            <Textarea name="reason" required minLength={5} maxLength={1000} />
          </Field>
        </Modal>
      )}
    </Stack>
  );
}
