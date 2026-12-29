import { Scene, Fact } from '../components/Scene';
import { useState } from 'react';
import { Icon } from '../components/icons';
import { api, formValues, localToIso, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Cell, DataTable, EmptyState, ErrorBar, Filters, FormGrid, Modal, Mono, Note, Page, Panel, Search, Stack, ToneBadge, type Column, FilterSelect, Button, Field, Input, Select, Tab, TabList, Textarea } from '../components/ui';
import { tr } from '../services/i18n';
import { Quarantine } from './quarantine';

/** Form shared by "add a trusted medium" and "trust a medium seen by an agent". */
function TrustDialog({ serial = '', name = '', onClose, onSaved }: { serial?: string; name?: string; onClose: () => void; onSaved: () => void }) {
  const { notify } = useApp();
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={tr("Разрешение для носителя")}
      onClose={onClose}
      onSubmit={async (target) => {
        const values = formValues(target);
        setBusy(true);
        try {
          await api('/trusted-devices', 'POST', { ...values, expires_at: localToIso(values.expires_at) });
          notify(tr("Носитель добавлен в доверенные"), 'success');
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
          
          {tr("Сохранить разрешение")}
        </Button>
      }
    >
      <Stack>
        <FormGrid>
          <Field label={tr("Серийный номер")} required>
            <Input name="serial" defaultValue={serial} minLength={2} required />
          </Field>
          <Field label={tr("Название носителя")} required>
            <Input name="name" defaultValue={name} minLength={2} required />
          </Field>
          <Field label={tr("Подразделение")} hint={tr("Пусто — все подразделения.")}>
            <Input name="department" />
          </Field>
          <Field label={tr("Группа устройств")} hint={tr("Пусто — все группы.")}>
            <Input name="group" />
          </Field>
          <Field label={tr("Разрешён до")} required hint={tr("Не более одного года.")}>
            <Input name="expires_at" type="datetime-local" required />
          </Field>
        </FormGrid>
        <Field label={tr("Основание")} required>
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
    { key: 'name', title: tr("Носитель"), render: (d) => <Cell primary={d.name} secondary={<Mono>{d.serial}</Mono>} />, sort: (d) => d.name },
    { key: 'scope', title: tr("Где действует"), render: (d) => [d.department || tr("все подразделения"), d.group ? tr("группа ") + d.group : ''].filter(Boolean).join(' · ') },
    { key: 'expires', title: tr("Разрешён до"), render: (d) => formatDateTime(d.expires_at), sort: (d) => d.expires_at },
    { key: 'reason', title: tr("Основание"), render: (d) => <Cell primary={d.reason} secondary={tr("согласовал ") + d.approved_by} /> },
    {
      key: 'state',
      title: tr("Состояние"),
      render: (d) => <ToneBadge tone={d.expired ? 'warning' : d.enabled ? 'success' : 'subtle'}>{d.expired ? tr("Истёк") : d.enabled ? tr("Доверенный") : tr("Отозван")}</ToneBadge>,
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
            {d.enabled ? tr("Отозвать") : tr("Включить")}
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>{tr("Разрешение привязано к серийному номеру, сроку и области. Оно учитывается правилами DLP и не отменяет запреты сторонних политик Windows.")}</Note>
      <Panel
        flush
        title={tr("Доверенные носители")}
        count={list.data?.length}
        actions={
          can('devices') && (
            <Button appearance="primary" icon={<Icon name="add" />} onClick={() => setAdd(true)}>
              
              {tr("Добавить разрешение")}
            </Button>
          )
        }
      >
        <DataTable label={tr("Доверенные носители")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Доверенных носителей пока нет")} />} />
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
    { key: 'device', title: tr("Носитель"), render: (d) => <Cell primary={d.model || tr("Модель неизвестна")} secondary={<Mono>{d.serial || d.pnp_device_id}</Mono>} />, sort: (d) => d.model },
    { key: 'host', title: tr("Компьютер"), render: (d) => <Cell primary={d.hostname} secondary={d.department} />, sort: (d) => d.hostname },
    { key: 'count', title: tr("Подключений"), render: (d) => d.connections, sort: (d) => d.connections, width: '130px' },
    { key: 'first', title: tr("Впервые"), render: (d) => formatDateTime(d.first_seen, true), sort: (d) => d.first_seen, width: '130px' },
    { key: 'last', title: tr("Последнее"), render: (d) => formatDateTime(d.last_seen, true), sort: (d) => d.last_seen, width: '130px' },
    { key: 'trust', title: tr("Доверие"), render: (d) => <ToneBadge tone={d.trusted ? 'success' : 'warning'}>{d.trusted ? tr("Доверенный") : tr("Не в списке доверенных")}</ToneBadge>, width: '200px' },
    {
      key: 'actions',
      title: '',
      width: '130px',
      render: (d) =>
        can('devices') &&
        !d.trusted &&
        d.serial && (
          <Button size="small" onClick={() => setTrust(d)}>
            
            {tr("Доверить…")}
          </Button>
        ),
    },
  ];
  const device = list.data?.[0];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>{tr("Реестр пополняется событиями подключения от агентов. Носитель без серийного номера и PnP-идентификатора сюда не попадает и считается недоверенным.")}</Note>
      <Scene art="drive">
        {device ? (
          <>
            <Fact icon="usb">{device.model || device.serial || tr("Модель неизвестна")}</Fact>
            <Fact icon="shield">{device.trusted ? tr("Доверенный") : tr("Не в списке доверенных")}</Fact>
            <Fact icon="desktop_windows">{device.hostname}</Fact>
            <Fact icon="history" label={tr("Последнее")}>{formatDateTime(device.last_seen, true)}</Fact>
          </>
        ) : <Fact icon="usb" label={tr("Обнаруженные")}>{list.data?.length ?? '—'}</Fact>}
      </Scene>
      <Panel
        flush
        title={tr("Обнаруженные съёмные носители")}
        count={list.data?.length}
        actions={
          <Filters>
            <Search placeholder={tr("Серийный номер, модель, компьютер")} value={search} onChange={setSearch} />
            <FilterSelect aria-label={tr("Доверие")} value={trusted} onChange={(_, data) => setTrusted(data.value)}>
              <option value="">{tr("Все носители")}</option>
              <option value="false">{tr("Не в списке доверенных")}</option>
              <option value="true">{tr("Доверенные")}</option>
            </FilterSelect>
          </Filters>
        }
      >
        <DataTable
          label={tr("Обнаруженные съёмные носители")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState title={tr("Подключений съёмных носителей не зафиксировано")} />}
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
    { key: 'serial', title: tr("Носитель"), render: (a) => <Cell primary={<Mono>{a.serial}</Mono>} secondary={a.department || tr("все подразделения")} /> },
    { key: 'reason', title: tr("Обоснование"), render: (a) => <Cell primary={a.reason} secondary={tr("запросил {0} · {1}", a.requester, formatDateTime(a.created_at, true))} /> },
    { key: 'expires', title: tr("Срок до"), render: (a) => formatDateTime(a.expires_at), sort: (a) => a.expires_at },
    {
      key: 'status',
      title: tr("Решение"),
      render: (a) => (
        <Cell
          primary={<ToneBadge tone={a.status === 'approved' ? 'success' : a.status === 'rejected' ? 'danger' : 'warning'}>{{ pending: tr("Ожидает"), approved: tr("Согласован"), rejected: tr("Отклонён") }[a.status as string] ?? a.status}</ToneBadge>}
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
            
            {tr("Принять решение")}
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>{tr("Согласование добавляет носитель в доверенные для подразделения на запрошенный срок. Доступ для одного компьютера открывается на вкладке «Доступ к носителям».")}</Note>
      <Panel
        flush
        title={tr("Запросы временного разрешения")}
        count={list.data?.length}
        actions={
          <Button appearance="primary" icon={<Icon name="add" />} onClick={() => setRequest(true)}>
            
            {tr("Новый запрос")}
          </Button>
        }
      >
        <DataTable label={tr("Запросы временного разрешения")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Запросов нет")} />} />
      </Panel>
      {request && (
        <Modal
          title={tr("Запрос разрешения носителя")}
          onClose={() => setRequest(false)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(() => api('/approvals', 'POST', { ...values, expires_at: localToIso(values.expires_at) }), tr("Запрос отправлен на согласование"), () => setRequest(false));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Отправить на согласование")}
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label={tr("Серийный номер")} required>
                <Input name="serial" required minLength={2} />
              </Field>
              <Field label={tr("Подразделение")}>
                <Input name="department" />
              </Field>
              <Field label={tr("Запрашиваемый срок")} required>
                <Input name="expires_at" type="datetime-local" required />
              </Field>
            </FormGrid>
            <Field label={tr("Обоснование")} required>
              <Textarea name="reason" required minLength={5} resize="vertical" />
            </Field>
          </Stack>
        </Modal>
      )}
      {decide && (
        <Modal
          title={tr("Решение по носителю {0}", decide.serial)}
          onClose={() => setDecide(null)}
          onSubmit={(target) => void submit(() => api('/approvals/' + decide.id + '/decision', 'POST', formValues(target)), tr("Решение записано"), () => setDecide(null))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Записать решение")}
            </Button>
          }
        >
          <Stack>
            <Field label={tr("Решение")}>
              <Select name="decision">
                <option value="approved">{tr("Разрешить")}</option>
                <option value="rejected">{tr("Отклонить")}</option>
              </Select>
            </Field>
            <Field label={tr("Основание решения")} required>
              <Input name="comment" required minLength={5} />
            </Field>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

const accessTerms: [number, string][] = [
  [15, tr("15 минут")],
  [30, tr("30 минут")],
  [60, tr("1 час")],
  [240, tr("4 часа")],
  [480, tr("до конца рабочего дня (8 часов)")],
  [1440, tr("сутки")],
];

/** The term of access in minutes: one of the usual terms, or any number of minutes. */
function TermField() {
  const [choice, setChoice] = useState('30');
  return (
    <>
      <Field label={tr("На какой срок")} hint={tr("По истечении срока носитель снова блокируется")}>
        <Select name="term" value={choice} onChange={(_, data) => setChoice(data.value)}>
          {accessTerms.map(([minutes, label]) => (
            <option key={minutes} value={minutes}>
              {label}
            </option>
          ))}
          <option value="other">{tr("Другой срок…")}</option>
        </Select>
      </Field>
      {choice === 'other' && (
        <Field label={tr("Сколько минут")} required>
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
    { key: 'serial', title: tr("Носитель"), render: (r) => <Cell primary={r.model || tr("Модель неизвестна")} secondary={<Mono>{r.serial}</Mono>} /> },
    { key: 'computer', title: tr("Компьютер"), render: (r) => <Cell primary={r.hostname || '—'} secondary={`${r.requester} · ${r.department || tr("без подразделения")}`} /> },
    { key: 'created', title: tr("Запрошен"), render: (r) => formatDateTime(r.created_at, true), sort: (r) => r.created_at },
    {
      key: 'status',
      title: tr("Решение"),
      render: (r) => (
        <Cell
          primary={<ToneBadge tone={r.status === 'approved' ? 'success' : r.status === 'rejected' ? 'danger' : 'warning'}>{{ pending: tr("Ждёт решения"), approved: tr("Доступ открыт"), rejected: tr("Отклонён") }[r.status as string] ?? r.status}</ToneBadge>}
          secondary={r.decision?.by ? `${r.decision.by}${r.decision.until ? tr(" · до ") + formatDateTime(r.decision.until, true) : ''}: ${r.decision.comment}` : ''}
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
              
              {tr("Открыть доступ")}
            </Button>
            <Button size="small" onClick={() => setDecide({ request: r, decision: 'rejected' })}>
              
              {tr("Отклонить")}
            </Button>
          </Actions>
        ),
    },
  ];
  const grantColumns: Column<Row>[] = [
    { key: 'serial', title: tr("Носитель"), render: (g) => <Mono>{g.serial}</Mono> },
    { key: 'computer', title: tr("Компьютер"), render: (g) => g.hostname || '—' },
    { key: 'until', title: tr("Открыт до"), render: (g) => formatDateTime(g.expires_at, true), sort: (g) => g.expires_at },
    { key: 'by', title: tr("Кто открыл"), render: (g) => <Cell primary={g.granted_by} secondary={g.reason} /> },
    {
      key: 'state',
      title: tr("Состояние"),
      render: (g) => <ToneBadge tone={g.state === 'active' ? 'success' : 'subtle'}>{{ active: tr("Открыт"), expired: tr("Срок истёк"), revoked: tr("Закрыт досрочно") }[g.state as string] ?? g.state}</ToneBadge>,
    },
    {
      key: 'actions',
      title: '',
      width: '150px',
      render: (g) =>
        g.state === 'active' &&
        can('devices') && (
          <Button size="small" disabled={busy} onClick={() => void submit(() => api('/media-grants/' + g.id + '/revoke', 'POST'), tr("Доступ закрыт"), () => undefined)}>
            
            {tr("Закрыть доступ")}
          </Button>
        ),
    },
  ];
  const term = <TermField />;
  return (
    <Stack>
      <Scene art="drive">
        <Fact icon="usb" label={tr("Запросы с компьютеров")}>{requests.data ? fromComputers.length : '—'}</Fact>
        <Fact icon="history" label={tr("Ждут решения")}>{requests.data ? waiting : '—'}</Fact>
        <Fact icon="verified_user" label={tr("Открытый доступ к носителям")}>{grants.data?.length ?? '—'}</Fact>
      </Scene>
      <ErrorBar message={requests.error || grants.error} onRetry={() => void (requests.reload(), grants.reload())} />
      <Note>
        
        {tr("Съёмные носители закрыты по умолчанию: агент извлекает носитель, не разрешённый на компьютере, и предлагает человеку запросить доступ. Доступ открывается для одного носителя на одном компьютере на срок. Файлы, которые записывают на открытый носитель, по-прежнему проверяются: документ с ИИН, ключом ЭЦП, номером карты или счётом на носителе не останется.")}
      </Note>
      <Panel flush title={tr("Запросы с компьютеров")} count={waiting || undefined}>
        <DataTable
          label={tr("Запросы доступа к носителям")}
          columns={requestColumns}
          rows={fromComputers}
          rowKey={(row) => row.id}
          loading={requests.loading}
          empty={<EmptyState title={tr("Запросов нет")} hint={tr("Запрос появится, когда человек вставит носитель и попросит доступ.")} />}
        />
      </Panel>
      <Panel
        flush
        title={tr("Открытый доступ")}
        actions={
          can('devices') && (
            <Button icon={<Icon name="add" />} onClick={() => setOpen(true)}>
              
              {tr("Открыть без запроса")}
            </Button>
          )
        }
      >
        <DataTable label={tr("Открытый доступ к носителям")} columns={grantColumns} rows={grants.data ?? []} rowKey={(row) => row.id} loading={grants.loading} empty={<EmptyState title={tr("Доступ никому не открыт")} />} />
      </Panel>
      {decide && (
        <Modal
          title={decide.decision === 'approved' ? tr("Открыть носитель на {0}", decide.request.hostname) : tr("Отклонить запрос с {0}", decide.request.hostname)}
          onClose={() => setDecide(null)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(
              () => api('/approvals/' + decide.request.id + '/decision', 'POST', { decision: decide.decision, comment: values.comment, minutes: decide.decision === 'approved' ? termOf(values) : undefined }),
              decide.decision === 'approved' ? tr("Доступ открыт: человеку нужно вставить носитель заново") : tr("Запрос отклонён"),
              () => setDecide(null),
            );
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {decide.decision === 'approved' ? tr("Открыть доступ") : tr("Отклонить")}
            </Button>
          }
        >
          <Stack>
            <Cell primary={decide.request.model || tr("Съёмный носитель")} secondary={<Mono>{decide.request.serial}</Mono>} />
            {decide.decision === 'approved' && term}
            <Field label={decide.decision === 'approved' ? tr("Для чего открывается") : tr("Причина отказа")} required>
              <Input name="comment" required minLength={5} defaultValue={decide.decision === 'approved' ? tr("По запросу пользователя") : ''} />
            </Field>
          </Stack>
        </Modal>
      )}
      {open && (
        <Modal
          title={tr("Открыть носитель на компьютере")}
          onClose={() => setOpen(false)}
          onSubmit={(target) => {
            const values = formValues(target);
            void submit(() => api('/media-grants', 'POST', { serial: values.serial, endpoint_id: values.endpoint_id, minutes: termOf(values), reason: values.reason }), tr("Доступ открыт"), () => setOpen(false));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Открыть доступ")}
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label={tr("Серийный номер носителя")} required hint={tr("Виден в разделе «Обнаруженные» и в событиях")}>
                <Input name="serial" required minLength={2} />
              </Field>
              <Field label={tr("Компьютер")} required>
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
            <Field label={tr("Для чего открывается")} required>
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
    <Page title={tr("Съёмные носители")} description={tr("Доступ к носителям на компьютерах, доверенные носители, обнаруженные подключения.")}>
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="access">{tr("Доступ к носителям")}</Tab>
        <Tab value="quarantine">{tr("Карантин")}</Tab>
        <Tab value="trusted">{tr("Доверенные")}</Tab>
        <Tab value="inventory">{tr("Обнаруженные")}</Tab>
        <Tab value="approvals">{tr("Согласования")}</Tab>
      </TabList>
      {tab === 'access' && <Access />}
      {tab === 'quarantine' && <Quarantine />}
      {tab === 'trusted' && <Trusted />}
      {tab === 'inventory' && <Inventory />}
      {tab === 'approvals' && <Approvals />}
    </Page>
  );
}
