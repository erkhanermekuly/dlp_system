import { useMemo, useRef, useState } from 'react';
import { DownloadOutlined, PlusOutlined } from '@ant-design/icons';
import { api, fileUrl, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader } from '../services/hooks';
import {
  endpointStatusLabel,
  endpointStatusTone,
  eventSubject,
  eventTypeName,
  formatDateTime,
  outcomeLabel,
  outcomeTone,
  relativeTime,
  watchPermissions,
} from '../services/labels';
import { useApp } from '../components/app-context';
import { PlaceWatchDialog } from '../modules/watch-place';
import {
  Actions,
  Busy,
  Cell,
  Confirm,
  CopyButton,
  DataTable,
  EmptyState,
  ErrorBar,
  Filters,
  KeyValues,
  Modal,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  QuickFilters,
  Search,
  Secret,
  SectionTitle,
  SideSheet,
  Stack,
  StatusBadge,
  Timeline,
  rowStep,
  useFormStyles,
  type Column,
  type SheetStepper,
  FilterSelect,
  RefreshButton,
  Button,
  Field,
  Input,
  Link,
} from '../components/ui';

const updateStatusLabel: Record<string, string> = {
  downloaded: 'загружено',
  verified: 'подпись и хеш проверены',
  installed: 'установлено',
  failed: 'ошибка',
  unsupported: 'не поддерживается',
};

/** Device card: registry fields, groups, policies, history and the administrative operations. */
export function EndpointSheet({ endpointId, onClose, onChanged, step }: { endpointId: string; onClose: () => void; onChanged?: () => void; step?: SheetStepper }) {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const detail = useLoader<Row>(
    async () => {
      const [endpoint, history] = await Promise.all([api<Row>('/endpoints/' + endpointId), api<Row>('/endpoints/' + endpointId + '/history')]);
      return { ...endpoint, history };
    },
    [endpointId],
  );
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  const [confirm, setConfirm] = useState<'' | 'access' | 'unregister'>('');
  const [watch, setWatch] = useState(false);
  // Orders of special control placed on this computer, for those who may know about them.
  const orders = useLoader<Row[]>(() => (can(watchPermissions) ? api('/watch/orders' + query({ endpoint_id: endpointId, status: 'active' })) : Promise.resolve([])), [endpointId]);
  const [busy, setBusy] = useState(false);
  // While moving between records the previous answer must not stay on screen: the buttons below act on what it shows.
  const data = detail.data?.id === endpointId ? detail.data : undefined;

  const act = async (work: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await work();
      setConfirm('');
      await detail.reload();
      onChanged?.();
      notify(done, 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <SideSheet title={data?.hostname ?? 'Устройство'} size="large" onClose={onClose} step={step}>
      <ErrorBar message={detail.error} onRetry={detail.reload} />
      {!data && !detail.error && <Busy />}
      {data && (
        <Stack>
          <div className="dlp-sheet-head">
            <Actions>
              <StatusBadge value={data.status} labels={endpointStatusLabel} tones={endpointStatusTone} />
              {(orders.data ?? []).map((order) => (
                <Link key={order.id} href={'#/watch?open=' + order.id}>
                  Особый контроль до {formatDateTime(order.expires_at, true)}
                </Link>
              ))}
            </Actions>
            {can('watch') && data.registered && <Button onClick={() => setWatch(true)}>Особый контроль…</Button>}
          </div>
          <KeyValues
            items={[
              ['ID устройства', <Mono key="id">{data.id}</Mono>],
              ['Пользователь', data.username],
              ['IP-адрес', data.ip],
              ['Операционная система', data.os],
              ['Версия агента', data.agent_version],
              ['Подразделение', data.department],
              ['Группы устройств', (data.groups ?? []).join(', ')],
              ['Зарегистрировано', formatDateTime(data.enrolled_at)],
              ['Последняя связь', formatDateTime(data.last_seen)],
              ['Возможности агента', (data.capabilities ?? []).join(', ')],
              [
                'Обновление агента',
                data.update_state ? `${data.update_state.version}: ${updateStatusLabel[data.update_state.status] ?? data.update_state.status} · ${formatDateTime(data.update_state.at)}` : '',
              ],
            ]}
          />
          {can('devices') && data.registered && (
            <form
              className={form}
              key={(data.groups ?? []).join()}
              onSubmit={(event) => {
                event.preventDefault();
                const names = formValues(event.currentTarget)
                  .groups.split(',')
                  .map((name) => name.trim())
                  .filter(Boolean);
                void act(async () => {
                  await api('/endpoints/' + data.id + '/groups', 'PUT', { groups: names });
                  await groups.reload();
                }, 'Группы устройства изменены');
              }}
            >
              <Field label="Состав групп, через запятую" hint="Устройство может входить в несколько групп; первая считается основной.">
                <Input name="groups" defaultValue={(data.groups ?? []).join(', ')} list="known-groups" required />
              </Field>
              <datalist id="known-groups">
                {(groups.data ?? []).map((group) => (
                  <option key={group.id} value={group.name} />
                ))}
              </datalist>
              <div>
                <Button type="submit" disabled={busy}>
                  Сохранить группы
                </Button>
              </div>
            </form>
          )}

          <SectionTitle>Назначенные политики</SectionTitle>
          {data.policies.length ? (
            <KeyValues
              items={data.policies.map((policy: Row) => {
                const receipt = data.policy_state?.[policy.id];
                return [
                  `${policy.name} · v${policy.version}`,
                  receipt ? (
                    <StatusBadge key={policy.id} value={receipt.status} labels={{ ...outcomeLabel, audit: 'Подтверждена агентом' }} tones={{ ...outcomeTone, audit: 'success' }} />
                  ) : (
                    'нет подтверждения от агента'
                  ),
                ];
              })}
            />
          ) : (
            <Muted>Действующих политик для этого устройства нет.</Muted>
          )}

          <SectionTitle>История изменений статуса</SectionTitle>
          {data.history.status_changes.length ? (
            <Timeline
              items={data.history.status_changes.map((change: Row, index: number) => ({
                key: String(index),
                title: change.change,
                meta: `${formatDateTime(change.at)} · ${change.actor}`,
                body: (change.details?.reason || change.details?.after) && <Muted>{change.details.reason ?? change.details.after.join(', ')}</Muted>,
              }))}
            />
          ) : (
            <Muted>Изменений статуса не зафиксировано.</Muted>
          )}

          <SectionTitle>
            История событий · последние {data.history.events.length} из {data.history.events_total}
          </SectionTitle>
          {data.history.events.length ? (
            <Timeline
              items={data.history.events.slice(0, 20).map((event: Row) => ({
                key: event.id,
                title: eventTypeName(event.event_type),
                meta: `${formatDateTime(event.occurred_at)} · ${eventSubject(event.details)}`,
                body: <StatusBadge value={event.outcome} labels={outcomeLabel} tones={outcomeTone} />,
              }))}
            />
          ) : (
            <Muted>Событий от устройства пока нет.</Muted>
          )}

          {can('devices') && (
            <>
              <SectionTitle>Управление доступом</SectionTitle>
              {data.registered ? (
                <Actions>
                  <Button onClick={() => setConfirm('access')}>{data.enabled ? 'Отозвать доступ агента' : 'Включить устройство'}</Button>
                  <Button onClick={() => setConfirm('unregister')}>Отозвать регистрацию</Button>
                </Actions>
              ) : (
                <Note intent="warning">Регистрация отозвана. Чтобы вернуть компьютер, выпустите новый токен и установите агент заново.</Note>
              )}
            </>
          )}
        </Stack>
      )}
      {confirm === 'access' && data && (
        <Confirm
          title="Изменение доступа агента"
          confirmLabel="Подтвердить"
          busy={busy}
          onClose={() => setConfirm('')}
          onConfirm={() => act(() => api('/endpoints/' + data.id, 'PATCH', { enabled: !data.enabled }), 'Доступ агента изменён')}
        >
          {data.enabled ? 'Агент перестанет передавать события и получать политики. Доступ можно вернуть.' : 'Устройству будет возвращён доступ к серверу.'}
        </Confirm>
      )}
      {confirm === 'unregister' && data && (
        <Modal
          title="Отзыв регистрации"
          onClose={() => setConfirm('')}
          onSubmit={(target) =>
            act(() => api('/endpoints/' + data.id + '/unregister', 'POST', { reason: formValues(target).reason }), 'Регистрация отозвана')
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Отозвать регистрацию
            </Button>
          }
        >
          <Stack>
            <span>
              Учётные данные агента на компьютере {data.hostname} будут уничтожены. Запись останется в реестре со статусом «Не зарегистрирован»; вернуть
              компьютер можно только новой регистрацией.
            </span>
            <Field label="Основание" required>
              <Input name="reason" minLength={5} required placeholder="Например, компьютер списан или переустановлен" />
            </Field>
          </Stack>
        </Modal>
      )}
      {data && watch && (
        <PlaceWatchDialog
          preset={{ endpointId: data.id, username: String(data.username ?? '').replace(/^.*\\/, '') }}
          onClose={() => setWatch(false)}
          onSaved={() => void orders.reload()}
        />
      )}
    </SideSheet>
  );
}

/** One-time enrollment token for installing the agent on a computer. */
function EnrollDialog({ onClose }: { onClose: () => void }) {
  const { notify } = useApp();
  const [token, setToken] = useState('');
  if (token) {
    return (
      <Modal title="Токен регистрации" onClose={onClose} actions={<CopyButton value={token} label="Копировать токен" />}>
        <Stack>
          <Note intent="warning">Одноразовый токен действует 1 час и больше не будет показан.</Note>
          <Secret>{token}</Secret>
          <Muted>Используйте его при установке агента Windows: docs/installation.md. После регистрации компьютер появится в реестре сам.</Muted>
        </Stack>
      </Modal>
    );
  }
  return (
    <Modal
      title="Подключить устройство"
      onClose={onClose}
      onSubmit={async (target) => {
        try {
          setToken((await api<Row>('/enrollment-tokens', 'POST', formValues(target))).token);
        } catch (problem) {
          notify((problem as Error).message, 'error');
        }
      }}
      actions={
        <Button appearance="primary" type="submit">
          Создать токен регистрации
        </Button>
      }
    >
      <Stack>
        <Field label="Подразделение" required>
          <Input name="department" required placeholder="Например, Бухгалтерия" />
        </Field>
        <Field label="Группа устройств" required>
          <Input name="group" defaultValue="Общая" required />
        </Field>
      </Stack>
    </Modal>
  );
}

const columns: Column<Row>[] = [
  { key: 'host', title: 'Устройство', render: (e) => <Cell primary={e.hostname} secondary={e.username || 'пользователь не определён'} />, sort: (e) => e.hostname },
  { key: 'department', title: 'Подразделение', render: (e) => <Cell primary={e.department} secondary={(e.groups ?? [e.group]).join(', ')} />, sort: (e) => e.department },
  {
    key: 'status',
    title: 'Статус',
    render: (e) => <StatusBadge value={e.status} labels={endpointStatusLabel} tones={endpointStatusTone} />,
    sort: (e) => e.status,
    width: '220px',
  },
  { key: 'agent', title: 'Агент', render: (e) => <Mono>v{e.agent_version}</Mono>, sort: (e) => e.agent_version, width: '100px' },
  { key: 'seen', title: 'Последняя связь', render: (e) => relativeTime(e.last_seen), sort: (e) => e.last_seen, width: '160px' },
];

export function EndpointsPage() {
  const { can } = useApp();
  const [search, setSearch] = useState('');
  const [params] = useState(routeParams);
  const [status, setStatus] = useState(params.get('status') ?? '');
  const [department, setDepartment] = useState('');
  const [group, setGroup] = useState('');
  const [open, setOpen] = useState(params.get('open') ?? '');
  const [enroll, setEnroll] = useState(params.has('enroll'));
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  // The status is applied here rather than on the server, so that every quick filter can show its count.
  const list = useLoader<Row[]>(() => api('/endpoints' + query({ q, department, group })), [q, department, group], 60);
  const all = list.data ?? [];
  const rows = useMemo(() => (list.data ?? []).filter((endpoint) => !status || endpoint.status === status), [list.data, status]);
  const statusFilters = Object.entries(endpointStatusLabel)
    .map(([value, label]) => ({ value, label, count: all.filter((endpoint) => endpoint.status === value).length }))
    .filter((option) => option.count > 0 || option.value === status);
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  return (
    <Page
      title="Устройства"
      description="Защищаемые компьютеры и состояние агентов."
      actions={
        <>
          {can('export') && (
            <Button as="a" href={fileUrl('/reports/endpoints.csv')} icon={<DownloadOutlined />}>
              Экспорт CSV
            </Button>
          )}
          <RefreshButton onClick={list.reload} />
          {can('devices') && (
            <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setEnroll(true)}>
              Подключить устройство
            </Button>
          )}
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        lead={<QuickFilters label="Статус устройства" value={status} onChange={setStatus} options={[{ value: '', label: 'Все', count: all.length }, ...statusFilters]} />}
        actions={
          <Filters>
            <Search placeholder="Имя компьютера" value={search} onChange={setSearch} />
            <FilterSelect aria-label="Подразделение" value={department} onChange={(_, data) => setDepartment(data.value)}>
              <option value="">Все подразделения</option>
              {(departments.data ?? []).map((item) => (
                <option key={item.id} value={item.name}>
                  {item.name}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect aria-label="Группа устройств" value={group} onChange={(_, data) => setGroup(data.value)}>
              <option value="">Все группы</option>
              {(groups.data ?? []).map((item) => (
                <option key={item.id} value={item.name}>
                  {item.name}
                </option>
              ))}
            </FilterSelect>
          </Filters>
        }
      >
        <DataTable
          label="Устройства"
          columns={columns}
          rows={rows}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          empty={<EmptyState title="Устройств не найдено" hint="Подключите компьютер или измените фильтры." />}
        />
      </Panel>
      {open && (
        <EndpointSheet
          endpointId={open}
          onClose={() => setOpen('')}
          onChanged={list.reload}
          step={() => rowStep(order.current, (row) => row.id === open, (row) => setOpen(row.id))}
        />
      )}
      {enroll && <EnrollDialog onClose={() => setEnroll(false)} />}
    </Page>
  );
}
