import { useState } from 'react';
import { Button, Field, Input, Select, Tab, TabList, Textarea } from '@fluentui/react-components';
import { Add20Regular } from '@fluentui/react-icons';
import { api, formValues, localToIso, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Cell, DataTable, EmptyState, ErrorBar, Filters, FormGrid, Modal, Mono, Note, Page, Panel, Search, Stack, ToneBadge, type Column } from '../components/ui';

/** Form shared by "add a trusted medium" and "trust a medium seen by an agent". */
function TrustDialog({ serial = '', name = '', onClose, onSaved }: { serial?: string; name?: string; onClose: () => void; onSaved: () => void }) {
  const { notify } = useApp();
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title="Разрешение для носителя"
      onClose={onClose}
      onSubmit={async (target) => {
        const values = formValues(target);
        setBusy(true);
        try {
          await api('/trusted-devices', 'POST', { ...values, expires_at: localToIso(values.expires_at) });
          notify('Носитель добавлен в доверенные', 'success');
          onSaved();
          onClose();
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          Сохранить разрешение
        </Button>
      }
    >
      <Stack>
        <FormGrid>
          <Field label="Серийный номер" required>
            <Input name="serial" defaultValue={serial} minLength={2} required />
          </Field>
          <Field label="Название носителя" required>
            <Input name="name" defaultValue={name} minLength={2} required />
          </Field>
          <Field label="Подразделение" hint="Пусто — все подразделения.">
            <Input name="department" />
          </Field>
          <Field label="Группа устройств" hint="Пусто — все группы.">
            <Input name="group" />
          </Field>
          <Field label="Разрешён до" required hint="Не более одного года.">
            <Input name="expires_at" type="datetime-local" required />
          </Field>
        </FormGrid>
        <Field label="Основание" required>
          <Textarea name="reason" required minLength={5} resize="vertical" />
        </Field>
      </Stack>
    </Modal>
  );
}

function Trusted() {
  const { can, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/trusted-devices'), []);
  const [add, setAdd] = useState(false);
  const columns: Column<Row>[] = [
    { key: 'name', title: 'Носитель', render: (d) => <Cell primary={d.name} secondary={<Mono>{d.serial}</Mono>} />, sort: (d) => d.name },
    { key: 'scope', title: 'Где действует', render: (d) => [d.department || 'все подразделения', d.group ? 'группа ' + d.group : ''].filter(Boolean).join(' · ') },
    { key: 'expires', title: 'Разрешён до', render: (d) => formatDateTime(d.expires_at), sort: (d) => d.expires_at },
    { key: 'reason', title: 'Основание', render: (d) => <Cell primary={d.reason} secondary={'согласовал ' + d.approved_by} /> },
    {
      key: 'state',
      title: 'Состояние',
      render: (d) => <ToneBadge tone={d.expired ? 'warning' : d.enabled ? 'success' : 'subtle'}>{d.expired ? 'Истёк' : d.enabled ? 'Доверенный' : 'Отозван'}</ToneBadge>,
      width: '130px',
    },
    {
      key: 'actions',
      title: '',
      width: '120px',
      render: (d) =>
        can('devices') && (
          <Button
            size="small"
            onClick={async () => {
              try {
                await api('/trusted-devices/' + d.id, 'PATCH', { enabled: !d.enabled });
                await list.reload();
              } catch (problem) {
                notify((problem as Error).message, 'error');
              }
            }}
          >
            {d.enabled ? 'Отозвать' : 'Включить'}
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>Разрешение привязано к серийному номеру, сроку и области. Оно учитывается правилами DLP и не отменяет запреты сторонних политик Windows.</Note>
      <Panel
        flush
        title="Доверенные носители"
        count={list.data?.length}
        actions={
          can('devices') && (
            <Button appearance="primary" icon={<Add20Regular />} onClick={() => setAdd(true)}>
              Добавить разрешение
            </Button>
          )
        }
      >
        <DataTable label="Доверенные носители" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title="Доверенных носителей пока нет" />} />
      </Panel>
      {add && <TrustDialog onClose={() => setAdd(false)} onSaved={list.reload} />}
    </Stack>
  );
}

function Inventory() {
  const { can } = useApp();
  const [search, setSearch] = useState('');
  const [trusted, setTrusted] = useState('');
  const [trust, setTrust] = useState<Row | null>(null);
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/device-inventory' + query({ q, trusted })), [q, trusted], 60);
  const columns: Column<Row>[] = [
    { key: 'device', title: 'Носитель', render: (d) => <Cell primary={d.model || 'Модель неизвестна'} secondary={<Mono>{d.serial || d.pnp_device_id}</Mono>} />, sort: (d) => d.model },
    { key: 'host', title: 'Компьютер', render: (d) => <Cell primary={d.hostname} secondary={d.department} />, sort: (d) => d.hostname },
    { key: 'count', title: 'Подключений', render: (d) => d.connections, sort: (d) => d.connections, width: '130px' },
    { key: 'first', title: 'Впервые', render: (d) => formatDateTime(d.first_seen, true), sort: (d) => d.first_seen, width: '130px' },
    { key: 'last', title: 'Последнее', render: (d) => formatDateTime(d.last_seen, true), sort: (d) => d.last_seen, width: '130px' },
    { key: 'trust', title: 'Доверие', render: (d) => <ToneBadge tone={d.trusted ? 'success' : 'warning'}>{d.trusted ? 'Доверенный' : 'Не в списке доверенных'}</ToneBadge>, width: '200px' },
    {
      key: 'actions',
      title: '',
      width: '130px',
      render: (d) =>
        can('devices') &&
        !d.trusted &&
        d.serial && (
          <Button size="small" onClick={() => setTrust(d)}>
            Доверить…
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>Реестр пополняется событиями подключения от агентов. Носитель без серийного номера и PnP-идентификатора сюда не попадает и считается недоверенным.</Note>
      <Panel
        flush
        title="Обнаруженные съёмные носители"
        count={list.data?.length}
        actions={
          <Filters>
            <Search placeholder="Серийный номер, модель, компьютер" value={search} onChange={setSearch} />
            <Select aria-label="Доверие" value={trusted} onChange={(_, data) => setTrusted(data.value)}>
              <option value="">Все носители</option>
              <option value="false">Не в списке доверенных</option>
              <option value="true">Доверенные</option>
            </Select>
          </Filters>
        }
      >
        <DataTable
          label="Обнаруженные съёмные носители"
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState title="Подключений съёмных носителей не зафиксировано" />}
        />
      </Panel>
      {trust && <TrustDialog serial={trust.serial} name={trust.model} onClose={() => setTrust(null)} onSaved={list.reload} />}
    </Stack>
  );
}

function Approvals() {
  const { can, me, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/approvals'), []);
  const [request, setRequest] = useState(false);
  const [decide, setDecide] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (work: () => Promise<unknown>, done: string, close: () => void) => {
    setBusy(true);
    try {
      await work();
      notify(done, 'success');
      close();
      await list.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const columns: Column<Row>[] = [
    { key: 'serial', title: 'Носитель', render: (a) => <Cell primary={<Mono>{a.serial}</Mono>} secondary={a.department || 'все подразделения'} /> },
    { key: 'reason', title: 'Обоснование', render: (a) => <Cell primary={a.reason} secondary={`запросил ${a.requester} · ${formatDateTime(a.created_at, true)}`} /> },
    { key: 'expires', title: 'Срок до', render: (a) => formatDateTime(a.expires_at), sort: (a) => a.expires_at },
    {
      key: 'status',
      title: 'Решение',
      render: (a) => (
        <Cell
          primary={<ToneBadge tone={a.status === 'approved' ? 'success' : a.status === 'rejected' ? 'danger' : 'warning'}>{{ pending: 'Ожидает', approved: 'Согласован', rejected: 'Отклонён' }[a.status as string] ?? a.status}</ToneBadge>}
          secondary={a.decision?.by ? `${a.decision.by}: ${a.decision.comment}` : ''}
        />
      ),
    },
    {
      key: 'actions',
      title: '',
      width: '150px',
      render: (a) =>
        a.status === 'pending' &&
        can('devices') &&
        a.requester !== me.username && (
          <Button size="small" onClick={() => setDecide(a)}>
            Принять решение
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>Заявитель и согласующий должны быть разными людьми. Согласование добавляет носитель в доверенные на запрошенный срок.</Note>
      <Panel
        flush
        title="Запросы временного разрешения"
        count={list.data?.length}
        actions={
          <Button appearance="primary" icon={<Add20Regular />} onClick={() => setRequest(true)}>
            Новый запрос
          </Button>
        }
      >
        <DataTable label="Запросы временного разрешения" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title="Запросов нет" />} />
      </Panel>
      {request && (
        <Modal
          title="Запрос разрешения носителя"
          onClose={() => setRequest(false)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(() => api('/approvals', 'POST', { ...values, expires_at: localToIso(values.expires_at) }), 'Запрос отправлен на согласование', () => setRequest(false));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Отправить на согласование
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label="Серийный номер" required>
                <Input name="serial" required minLength={2} />
              </Field>
              <Field label="Подразделение">
                <Input name="department" />
              </Field>
              <Field label="Запрашиваемый срок" required>
                <Input name="expires_at" type="datetime-local" required />
              </Field>
            </FormGrid>
            <Field label="Обоснование" required>
              <Textarea name="reason" required minLength={5} resize="vertical" />
            </Field>
          </Stack>
        </Modal>
      )}
      {decide && (
        <Modal
          title={`Решение по носителю ${decide.serial}`}
          onClose={() => setDecide(null)}
          onSubmit={(target) => void submit(() => api('/approvals/' + decide.id + '/decision', 'POST', formValues(target)), 'Решение записано', () => setDecide(null))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Записать решение
            </Button>
          }
        >
          <Stack>
            <Field label="Решение">
              <Select name="decision">
                <option value="approved">Разрешить</option>
                <option value="rejected">Отклонить</option>
              </Select>
            </Field>
            <Field label="Основание решения" required>
              <Input name="comment" required minLength={5} />
            </Field>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

export function MediaPage() {
  const [tab, setTab] = useState('trusted');
  return (
    <Page title="Съёмные носители" description="Доверенные носители, обнаруженные подключения и согласования.">
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="trusted">Доверенные</Tab>
        <Tab value="inventory">Обнаруженные</Tab>
        <Tab value="approvals">Согласования</Tab>
      </TabList>
      {tab === 'trusted' && <Trusted />}
      {tab === 'inventory' && <Inventory />}
      {tab === 'approvals' && <Approvals />}
    </Page>
  );
}
