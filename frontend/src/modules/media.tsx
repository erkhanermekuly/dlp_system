import { useState } from 'react';
import { PlusOutlined } from '@ant-design/icons';
import { api, formValues, localToIso, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Cell, DataTable, EmptyState, ErrorBar, Filters, FormGrid, Modal, Mono, Note, Page, Panel, Search, Stack, ToneBadge, type Column, FilterSelect, Button, Field, Input, Select, Tab, TabList, Textarea } from '../components/ui';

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
            <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setAdd(true)}>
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
            <FilterSelect aria-label="Доверие" value={trusted} onChange={(_, data) => setTrusted(data.value)}>
              <option value="">Все носители</option>
              <option value="false">Не в списке доверенных</option>
              <option value="true">Доверенные</option>
            </FilterSelect>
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
  const { can, notify } = useApp();
  const all = useLoader<Row[]>(() => api('/approvals'), []);
  const list = { ...all, data: all.data?.filter((a) => !a.endpoint_id) };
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
        can('devices') && (
          <Button size="small" onClick={() => setDecide(a)}>
            Принять решение
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>Согласование добавляет носитель в доверенные для подразделения на запрошенный срок. Доступ для одного компьютера открывается на вкладке «Доступ к носителям».</Note>
      <Panel
        flush
        title="Запросы временного разрешения"
        count={list.data?.length}
        actions={
          <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setRequest(true)}>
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

const accessTerms: [number, string][] = [
  [15, '15 минут'],
  [30, '30 минут'],
  [60, '1 час'],
  [240, '4 часа'],
  [480, 'до конца рабочего дня (8 часов)'],
  [1440, 'сутки'],
];

/** The term of access in minutes: one of the usual terms, or any number of minutes. */
function TermField() {
  const [choice, setChoice] = useState('30');
  return (
    <>
      <Field label="На какой срок" hint="По истечении срока носитель снова блокируется">
        <Select name="term" value={choice} onChange={(_, data) => setChoice(data.value)}>
          {accessTerms.map(([minutes, label]) => (
            <option key={minutes} value={minutes}>
              {label}
            </option>
          ))}
          <option value="other">Другой срок…</option>
        </Select>
      </Field>
      {choice === 'other' && (
        <Field label="Сколько минут" required>
          <Input name="term_minutes" type="number" min={1} max={527040} defaultValue="10" required />
        </Field>
      )}
    </>
  );
}

const termOf = (values: Record<string, unknown>) => Number(values.term === 'other' ? values.term_minutes : values.term);

/**
 * Removable media are closed by default: the agent takes away a medium that is not allowed on its computer, and
 * the person may ask for access from there. Here the security officer opens one medium on one computer for a time
 * (or refuses), sees what is open now and closes it early.
 */
function Access() {
  const { can, notify, refreshCounters } = useApp();
  const requests = useLoader<Row[]>(() => api('/approvals'), [], 15);
  const grants = useLoader<Row[]>(() => api('/media-grants'), [], 15);
  const [decide, setDecide] = useState<{ request: Row; decision: 'approved' | 'rejected' } | null>(null);
  const [open, setOpen] = useState(false);
  const endpoints = useLoader<Row[]>(() => (open ? api('/endpoints') : Promise.resolve([])), [open]);
  const [busy, setBusy] = useState(false);
  const submit = async (work: () => Promise<unknown>, done: string, close: () => void) => {
    setBusy(true);
    try {
      await work();
      notify(done, 'success');
      close();
      await Promise.all([requests.reload(), grants.reload()]);
      refreshCounters();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const fromComputers = (requests.data ?? []).filter((r) => r.endpoint_id);
  const waiting = fromComputers.filter((r) => r.status === 'pending').length;
  const requestColumns: Column<Row>[] = [
    { key: 'serial', title: 'Носитель', render: (r) => <Cell primary={r.model || 'Модель неизвестна'} secondary={<Mono>{r.serial}</Mono>} /> },
    { key: 'computer', title: 'Компьютер', render: (r) => <Cell primary={r.hostname || '—'} secondary={`${r.requester} · ${r.department || 'без подразделения'}`} /> },
    { key: 'created', title: 'Запрошен', render: (r) => formatDateTime(r.created_at, true), sort: (r) => r.created_at },
    {
      key: 'status',
      title: 'Решение',
      render: (r) => (
        <Cell
          primary={<ToneBadge tone={r.status === 'approved' ? 'success' : r.status === 'rejected' ? 'danger' : 'warning'}>{{ pending: 'Ждёт решения', approved: 'Доступ открыт', rejected: 'Отклонён' }[r.status as string] ?? r.status}</ToneBadge>}
          secondary={r.decision?.by ? `${r.decision.by}${r.decision.until ? ' · до ' + formatDateTime(r.decision.until, true) : ''}: ${r.decision.comment}` : ''}
        />
      ),
    },
    {
      key: 'actions',
      title: '',
      width: '250px',
      render: (r) =>
        r.status === 'pending' &&
        can('devices') && (
          <Actions>
            <Button size="small" appearance="primary" onClick={() => setDecide({ request: r, decision: 'approved' })}>
              Открыть доступ
            </Button>
            <Button size="small" onClick={() => setDecide({ request: r, decision: 'rejected' })}>
              Отклонить
            </Button>
          </Actions>
        ),
    },
  ];
  const grantColumns: Column<Row>[] = [
    { key: 'serial', title: 'Носитель', render: (g) => <Mono>{g.serial}</Mono> },
    { key: 'computer', title: 'Компьютер', render: (g) => g.hostname || '—' },
    { key: 'until', title: 'Открыт до', render: (g) => formatDateTime(g.expires_at, true), sort: (g) => g.expires_at },
    { key: 'by', title: 'Кто открыл', render: (g) => <Cell primary={g.granted_by} secondary={g.reason} /> },
    {
      key: 'state',
      title: 'Состояние',
      render: (g) => <ToneBadge tone={g.state === 'active' ? 'success' : 'subtle'}>{{ active: 'Открыт', expired: 'Срок истёк', revoked: 'Закрыт досрочно' }[g.state as string] ?? g.state}</ToneBadge>,
    },
    {
      key: 'actions',
      title: '',
      width: '150px',
      render: (g) =>
        g.state === 'active' &&
        can('devices') && (
          <Button size="small" disabled={busy} onClick={() => void submit(() => api('/media-grants/' + g.id + '/revoke', 'POST'), 'Доступ закрыт', () => undefined)}>
            Закрыть доступ
          </Button>
        ),
    },
  ];
  const term = <TermField />;
  return (
    <Stack>
      <ErrorBar message={requests.error ?? grants.error} onRetry={() => void (requests.reload(), grants.reload())} />
      <Note>
        Съёмные носители закрыты по умолчанию: агент извлекает носитель, не разрешённый на компьютере, и предлагает человеку запросить доступ. Доступ открывается для одного носителя на одном
        компьютере на срок. Файлы, которые записывают на открытый носитель, по-прежнему проверяются: документ с ИИН, ключом ЭЦП, номером карты или счётом на носителе не останется.
      </Note>
      <Panel flush title="Запросы с компьютеров" count={waiting || undefined}>
        <DataTable
          label="Запросы доступа к носителям"
          columns={requestColumns}
          rows={fromComputers}
          rowKey={(row) => row.id}
          loading={requests.loading}
          empty={<EmptyState title="Запросов нет" hint="Запрос появится, когда человек вставит носитель и попросит доступ." />}
        />
      </Panel>
      <Panel
        flush
        title="Открытый доступ"
        actions={
          can('devices') && (
            <Button icon={<PlusOutlined />} onClick={() => setOpen(true)}>
              Открыть без запроса
            </Button>
          )
        }
      >
        <DataTable label="Открытый доступ к носителям" columns={grantColumns} rows={grants.data ?? []} rowKey={(row) => row.id} loading={grants.loading} empty={<EmptyState title="Доступ никому не открыт" />} />
      </Panel>
      {decide && (
        <Modal
          title={decide.decision === 'approved' ? `Открыть носитель на ${decide.request.hostname}` : `Отклонить запрос с ${decide.request.hostname}`}
          onClose={() => setDecide(null)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(
              () => api('/approvals/' + decide.request.id + '/decision', 'POST', { decision: decide.decision, comment: values.comment, minutes: decide.decision === 'approved' ? termOf(values) : undefined }),
              decide.decision === 'approved' ? 'Доступ открыт: человеку нужно вставить носитель заново' : 'Запрос отклонён',
              () => setDecide(null),
            );
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {decide.decision === 'approved' ? 'Открыть доступ' : 'Отклонить'}
            </Button>
          }
        >
          <Stack>
            <Cell primary={decide.request.model || 'Съёмный носитель'} secondary={<Mono>{decide.request.serial}</Mono>} />
            {decide.decision === 'approved' && term}
            <Field label={decide.decision === 'approved' ? 'Для чего открывается' : 'Причина отказа'} required>
              <Input name="comment" required minLength={5} defaultValue={decide.decision === 'approved' ? 'По запросу пользователя' : ''} />
            </Field>
          </Stack>
        </Modal>
      )}
      {open && (
        <Modal
          title="Открыть носитель на компьютере"
          onClose={() => setOpen(false)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(() => api('/media-grants', 'POST', { serial: values.serial, endpoint_id: values.endpoint_id, minutes: termOf(values), reason: values.reason }), 'Доступ открыт', () => setOpen(false));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Открыть доступ
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label="Серийный номер носителя" required hint="Виден в разделе «Обнаруженные» и в событиях">
                <Input name="serial" required minLength={2} />
              </Field>
              <Field label="Компьютер" required>
                <Select name="endpoint_id" required>
                  {(endpoints.data ?? []).map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.hostname}
                    </option>
                  ))}
                </Select>
              </Field>
              {term}
            </FormGrid>
            <Field label="Для чего открывается" required>
              <Input name="reason" required minLength={5} />
            </Field>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

export function MediaPage() {
  const [tab, setTab] = useState('access');
  return (
    <Page title="Съёмные носители" description="Доступ к носителям на компьютерах, доверенные носители, обнаруженные подключения.">
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="access">Доступ к носителям</Tab>
        <Tab value="trusted">Доверенные</Tab>
        <Tab value="inventory">Обнаруженные</Tab>
        <Tab value="approvals">Согласования</Tab>
      </TabList>
      {tab === 'access' && <Access />}
      {tab === 'trusted' && <Trusted />}
      {tab === 'inventory' && <Inventory />}
      {tab === 'approvals' && <Approvals />}
    </Page>
  );
}
