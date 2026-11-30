import { useMemo, useRef, useState } from 'react';
import { Icon } from '../components/icons';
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
import { AgentSettings, AgentUpdates, EnforcementTests } from '../modules/agent';
import { LookSettings } from '../modules/look';
import { LicenseTab } from '../modules/license';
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
  FormGrid,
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
  Tab,
  TabList,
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
  Select,
} from '../components/ui';
import { tr } from '../services/i18n';

const updateStatusLabel: Record<string, string> = {
  downloaded: tr("загружено"),
  verified: tr("подпись и хеш проверены"),
  installed: tr("установлено"),
  failed: tr("ошибка"),
  unsupported: tr("не поддерживается"),
  rolled_back: tr("новая версия не запустилась, возвращена прежняя"),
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
    <SideSheet title={data?.hostname ?? tr("Устройство")} size="large" onClose={onClose} step={step}>
      <ErrorBar message={detail.error} onRetry={detail.reload} />
      {!data && !detail.error && <Busy />}
      {data && (
        <Stack>
          <div className="dlp-sheet-head">
            <Actions>
              <StatusBadge value={data.status} labels={endpointStatusLabel} tones={endpointStatusTone} />
              {(orders.data ?? []).map((order) => (
                <Link key={order.id} href={'#/watch?open=' + order.id}>
                  {tr("Особый контроль до")} {formatDateTime(order.expires_at, true)}
                </Link>
              ))}
            </Actions>
            {can('watch') && data.registered && <Button onClick={() => setWatch(true)}>{tr("Особый контроль…")}</Button>}
          </div>
          {!data.registered && (
            // Revoking the registration tells the server to refuse this agent; nothing reaches the computer. An agent
            // left installed keeps the policies it last received and goes on applying them without the server.
            <Note intent="warning" title={tr("Регистрация отозвана: сервер не принимает этот агент")}>
              {tr("Агент на компьютере, если его не удалили, продолжает применять последние полученные политики и показывать окна о запретах, но события на сервер больше не попадают. Снять защиту можно только на самом компьютере — удалением агента (с паролем удаления агента, если он задан).")}
            </Note>
          )}
          <KeyValues
            items={[
              [tr("ID устройства"), <Mono key="id">{data.id}</Mono>],
              [tr("Пользователь"), data.username],
              [tr("IP-адрес"), data.ip],
              [tr("Операционная система"), data.os],
              [tr("Версия агента"), data.agent_version],
              [
                tr("Сертификат агента (mTLS)"),
                data.certificate?.issued ? tr("действует до {0}", formatDateTime(data.certificate.expires_at)) : tr("не выдан"),
              ],
              [
                tr("Удаление агента без пароля"),
                data.uninstall_allowed_until && new Date(data.uninstall_allowed_until) > new Date() ? tr("разрешено до {0}", formatDateTime(data.uninstall_allowed_until)) : tr("запрещено"),
              ],
              [tr("Подразделение"), data.department],
              [tr("Группы устройств"), (data.groups ?? []).join(', ')],
              [tr("Зарегистрировано"), formatDateTime(data.enrolled_at)],
              [tr("Последняя связь"), formatDateTime(data.last_seen)],
              [tr("Возможности агента"), (data.capabilities ?? []).join(', ')],
              [
                tr("Обновление агента"),
                data.update_state
                  ? `${data.update_state.version}: ${updateStatusLabel[data.update_state.status] ?? data.update_state.status} · ${formatDateTime(data.update_state.at)}` +
                    (data.update_state.message ? ` · ${data.update_state.message}` : '')
                  : '',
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
                }, tr("Группы устройства изменены"));
              }}
            >
              <Field label={tr("Состав групп, через запятую")} hint={tr("Устройство может входить в несколько групп; первая считается основной.")}>
                <Input name="groups" defaultValue={(data.groups ?? []).join(', ')} list="known-groups" required />
              </Field>
              <datalist id="known-groups">
                {(groups.data ?? []).map((group) => (
                  <option key={group.id} value={group.name} />
                ))}
              </datalist>
              <div>
                <Button type="submit" disabled={busy}>
                  
                  {tr("Сохранить группы")}
                </Button>
              </div>
            </form>
          )}

          <SectionTitle>{tr("Назначенные политики")}</SectionTitle>
          {!data.registered && data.policies.length > 0 && (
            <Muted>{tr("Это последний отчёт агента до отзыва регистрации ({0}); новых отчётов сервер не получает.", formatDateTime(data.last_seen))}</Muted>
          )}
          {data.policies.length ? (
            <KeyValues
              items={data.policies.map((policy: Row) => {
                const receipt = data.policy_state?.[policy.id];
                return [
                  `${policy.name} · v${policy.version}`,
                  receipt ? (
                    // A revoked device reports nothing any more: its last receipts are shown without colour.
                    <StatusBadge
                      key={policy.id}
                      value={receipt.status}
                      labels={{ ...outcomeLabel, audit: tr("Подтверждена агентом") }}
                      tones={data.registered ? { ...outcomeTone, audit: 'success' } : {}}
                    />
                  ) : (
                    tr("нет подтверждения от агента")
                  ),
                ];
              })}
            />
          ) : (
            <Muted>{tr("Действующих политик для этого устройства нет.")}</Muted>
          )}

          <SectionTitle>{tr("История изменений статуса")}</SectionTitle>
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
            <Muted>{tr("Изменений статуса не зафиксировано.")}</Muted>
          )}

          <SectionTitle>
            
            {tr("История событий · последние")} {data.history.events.length} {tr("из")} {data.history.events_total}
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
            <Muted>{tr("Событий от устройства пока нет.")}</Muted>
          )}

          {can('devices') && (
            <>
              <SectionTitle>{tr("Управление доступом")}</SectionTitle>
              {data.registered ? (
                <Actions>
                  <Button onClick={() => setConfirm('access')}>{data.enabled ? tr("Отозвать доступ агента") : tr("Включить устройство")}</Button>
                  <Button onClick={() => setConfirm('unregister')}>{tr("Отозвать регистрацию")}</Button>
                  {data.certificate?.issued && (
                    <Button onClick={() => act(() => api('/endpoints/' + data.id + '/certificate/reset', 'POST'), tr("Сертификат сброшен: агент получит новый"))}>
                      {tr("Сбросить сертификат")}
                    </Button>
                  )}
                  {data.uninstall_allowed_until && new Date(data.uninstall_allowed_until) > new Date() ? (
                    <Button onClick={() => act(() => api('/endpoints/' + data.id + '/allow-uninstall', 'POST', { minutes: 0 }), tr("Разрешение на удаление отозвано"))}>
                      {tr("Отозвать разрешение на удаление")}
                    </Button>
                  ) : (
                    <Button onClick={() => act(() => api('/endpoints/' + data.id + '/allow-uninstall', 'POST', { minutes: 60 }), tr("Удаление разрешено на час: агент узнает при следующей проверке политик"))}>
                      {tr("Разрешить удаление агента на час")}
                    </Button>
                  )}
                </Actions>
              ) : (
                <Note intent="warning">{tr("Регистрация отозвана. Чтобы вернуть компьютер, выпустите новый токен и установите агент заново.")}</Note>
              )}
            </>
          )}
        </Stack>
      )}
      {confirm === 'access' && data && (
        <Confirm
          title={tr("Изменение доступа агента")}
          confirmLabel={tr("Подтвердить")}
          busy={busy}
          onClose={() => setConfirm('')}
          onConfirm={() => act(() => api('/endpoints/' + data.id, 'PATCH', { enabled: !data.enabled }), tr("Доступ агента изменён"))}
        >
          {data.enabled ? tr("Агент перестанет передавать события и получать политики. Доступ можно вернуть.") : tr("Устройству будет возвращён доступ к серверу.")}
        </Confirm>
      )}
      {confirm === 'unregister' && data && (
        <Modal
          title={tr("Отзыв регистрации")}
          onClose={() => setConfirm('')}
          onSubmit={(target) =>
            act(() => api('/endpoints/' + data.id + '/unregister', 'POST', { reason: formValues(target).reason }), tr("Регистрация отозвана"))
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Отозвать регистрацию")}
            </Button>
          }
        >
          <Stack>
            <span>
              {tr("Сервер перестанет принимать агента компьютера {0}: события от него больше не придут, новые политики он не получит. Запись останется в реестре со статусом «Не зарегистрирован»; вернуть компьютер можно только новой регистрацией.", data.hostname)}
            </span>
            <Note intent="warning">
              {tr("Сам агент на компьютере не удаляется и продолжает применять последние полученные политики. Чтобы снять защиту с компьютера, сначала разрешите удаление агента на час и удалите его на компьютере, а потом отзовите регистрацию.")}
            </Note>
            <Field label={tr("Основание")} required>
              <Input name="reason" minLength={5} required placeholder={tr("Например, компьютер списан или переустановлен")} />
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

/**
 * Enrollment tokens for installing the agent. The one-time token of an hour registers one computer and is the
 * default; a deployment token goes into a package rolled out by group policy, which cannot carry a token per
 * computer, and registers a number of computers within its term. The tokens in force are listed on the page
 * (PendingDevices), without their values.
 */
function EnrollDialog({ onClose }: { onClose: () => void }) {
  const { notify } = useApp();
  const [issued, setIssued] = useState<Row | null>(null);
  const [kind, setKind] = useState('single');
  if (issued) {
    return (
      <Modal title={tr("Токен регистрации")} onClose={onClose} actions={<CopyButton value={issued.token} label={tr("Копировать токен")} />}>
        <Stack>
          <Note intent="warning">
            {issued.single_use
              ? tr("Одноразовый токен действует 1 час и больше не будет показан.")
              : tr("Токен регистрирует до {0} компьютеров, действует до {1} и больше не будет показан.", issued.max_uses, formatDateTime(Date.now() + issued.expires_in * 1000))}
          </Note>
          <Secret>{issued.token}</Secret>
          <Muted>
            {issued.single_use
              ? tr("Вставьте его при установке агента на компьютере. Пока агент не установлен, компьютер виден в списке «Ждут установки агента»; после регистрации он появится в списке компьютеров сам.")
              : tr("Укажите его при установке агента или в пакете, который раскатывается групповой политикой. Компьютеры появятся в списке сами. Токен виден в списке «Ждут установки агента», там же его можно отозвать.")}
          </Muted>
        </Stack>
      </Modal>
    );
  }
  return (
    <Modal
      title={tr("Подключить устройство")}
      onClose={onClose}
      onSubmit={async (target) => {
        const values = formValues(target);
        const body: Row = { department: values.department, group: values.group };
        if (kind === 'deployment') Object.assign(body, { max_uses: Number(values.max_uses), valid_hours: Number(values.valid_hours) });
        try {
          setIssued(await api<Row>('/enrollment-tokens', 'POST', body));
        } catch (problem) {
          notify((problem as Error).message, 'error');
        }
      }}
      actions={
        <Button appearance="primary" type="submit">
          
          {tr("Создать токен регистрации")}
        </Button>
      }
    >
      <Stack>
        <Field label={tr("Подразделение")} required>
          <Input name="department" required placeholder={tr("Например, Бухгалтерия")} />
        </Field>
        <Field label={tr("Группа устройств")} required>
          <Input name="group" defaultValue={tr("Общая")} required />
        </Field>
        <Field label={tr("Вид токена")}>
          <Select value={kind} onChange={(_, data) => setKind(data.value)}>
            <option value="single">{tr("Одноразовый: один компьютер, действует 1 час")}</option>
            <option value="deployment">{tr("Для раскатки через групповую политику")}</option>
          </Select>
        </Field>
        {kind === 'deployment' && (
          <FormGrid>
            <Field label={tr("Сколько компьютеров")} required hint={tr("От 2 до 1000: столько регистраций примет токен.")}>
              <Input name="max_uses" type="number" min={2} max={1000} defaultValue={50} required />
            </Field>
            <Field label={tr("Срок действия, часов")} required hint={tr("До 720 часов (30 дней).")}>
              <Input name="valid_hours" type="number" min={1} max={720} defaultValue={72} required />
            </Field>
          </FormGrid>
        )}
      </Stack>
    </Modal>
  );
}

/**
 * Computers that were added and have no agent yet: a token was issued for them and nobody has registered with it. A
 * computer has no name before its agent registers, so the row says where it will belong and until when the token
 * holds. A deployment token stays here while it still has registrations left.
 */
function PendingDevices({ tokens, onChanged }: { tokens: Row[]; onChanged: () => Promise<unknown> }) {
  const { notify } = useApp();
  const revoke = async (id: string) => {
    try {
      await api('/enrollment-tokens/' + id + '/revoke', 'POST');
      await onChanged();
      notify(tr("Токен отозван: новых компьютеров он не зарегистрирует"), 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };
  const pending: Column<Row>[] = [
    { key: 'place', title: tr("Подразделение"), render: (token) => <Cell primary={token.department} secondary={token.group} /> },
    {
      key: 'state',
      title: tr("Статус"),
      render: (token) => (
        <Cell
          primary={tr("Ждёт установки агента")}
          secondary={token.single_use ? tr("одноразовый токен: один компьютер") : tr("для раскатки: осталось {0} из {1}", token.uses_left, token.max_uses)}
        />
      ),
    },
    { key: 'until', title: tr("Токен действует до"), render: (token) => formatDateTime(token.expires_at, true), width: '190px' },
    { key: 'by', title: tr("Добавил"), render: (token) => <Cell primary={token.created_by} secondary={formatDateTime(token.created_at, true)} />, width: '190px' },
    {
      key: 'revoke',
      title: '',
      render: (token) => (
        <Button size="small" onClick={() => void revoke(token.id)}>
          {tr("Отозвать")}
        </Button>
      ),
      width: '120px',
    },
  ];
  return (
    <Panel
      flush
      title={tr("Ждут установки агента")}
      count={tokens.length}
      description={tr("Добавлены, но агент на компьютере ещё не установлен. После установки компьютер сам перейдёт в список ниже; если токен истёк, добавьте устройство заново.")}
    >
      <DataTable label={tr("Ждут установки агента")} columns={pending} rows={tokens} rowKey={(token) => token.id} />
    </Panel>
  );
}

const columns: Column<Row>[] = [
  { key: 'host', title: tr("Устройство"), render: (e) => <Cell primary={e.hostname} secondary={e.username || tr("пользователь не определён")} />, sort: (e) => e.hostname },
  { key: 'department', title: tr("Подразделение"), render: (e) => <Cell primary={e.department} secondary={(e.groups ?? [e.group]).join(', ')} />, sort: (e) => e.department },
  {
    key: 'status',
    title: tr("Статус"),
    render: (e) => <StatusBadge value={e.status} labels={endpointStatusLabel} tones={endpointStatusTone} />,
    sort: (e) => e.status,
    width: '250px',
  },
  { key: 'agent', title: tr("Агент"), render: (e) => <Mono>v{e.agent_version}</Mono>, sort: (e) => e.agent_version, width: '100px' },
  { key: 'seen', title: tr("Последняя связь"), render: (e) => relativeTime(e.last_seen), sort: (e) => e.last_seen, width: '160px' },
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
  // Tabs of the agent: its versions and updates (AG-07), the protocols of USB enforcement tests (PL-03, US-04), the
  // uninstall password and client certificates (AG-08, AG-03).
  const tabs = ['devices', 'updates', 'tests', ...(can('settings') ? ['agent', 'look'] : []), 'license'];
  const [tab, setTab] = useState(tabs.includes(params.get('tab') ?? '') ? String(params.get('tab')) : 'devices');
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  // The status is applied here rather than on the server, so that every quick filter can show its count.
  const list = useLoader<Row[]>(() => api('/endpoints' + query({ q, department, group })), [q, department, group], 60);
  // Added and not installed yet: the tokens in force nobody has registered with.
  const waiting = useLoader<Row[]>(() => (can('devices') ? api('/enrollment-tokens') : Promise.resolve([])), [], 60);
  const reload = () => Promise.all([list.reload(), waiting.reload()]);
  const all = list.data ?? [];
  const rows = useMemo(() => (list.data ?? []).filter((endpoint) => !status || endpoint.status === status), [list.data, status]);
  const statusFilters = Object.entries(endpointStatusLabel)
    .map(([value, label]) => ({ value, label, count: all.filter((endpoint) => endpoint.status === value).length }))
    .filter((option) => option.count > 0 || option.value === status);
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  return (
    <Page
      title={tr("Устройства")}
      description={tr("Защищаемые компьютеры и состояние агентов.")}
      actions={
        tab === 'devices' && (
        <>
          {can('export') && (
            <Button as="a" href={fileUrl('/reports/endpoints.csv')} icon={<Icon name="download" />}>
              
              {tr("Экспорт CSV")}
            </Button>
          )}
          <RefreshButton onClick={reload} />
          {can('devices') && (
            <Button appearance="primary" icon={<Icon name="add" />} onClick={() => setEnroll(true)}>
              
              {tr("Подключить устройство")}
            </Button>
          )}
        </>
        )
      }
    >
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="devices">{tr("Компьютеры")}</Tab>
        <Tab value="updates">{tr("Обновления агента")}</Tab>
        <Tab value="tests">{tr("Испытания запрета USB")}</Tab>
        {can('settings') && <Tab value="agent">{tr("Настройки агента")}</Tab>}
        {can('settings') && <Tab value="look">{tr("Уведомления и водяной знак")}</Tab>}
        <Tab value="license">{tr("Лицензия")}</Tab>
      </TabList>
      {tab === 'updates' && <AgentUpdates />}
      {tab === 'tests' && <EnforcementTests />}
      {tab === 'agent' && <AgentSettings />}
      {tab === 'look' && <LookSettings />}
      {tab === 'license' && <LicenseTab />}
      {tab === 'devices' && <ErrorBar message={list.error} onRetry={list.reload} />}
      {/* Above the list: what was just added is seen at once, however long the list of computers is. */}
      {tab === 'devices' && (waiting.data ?? []).length > 0 && <PendingDevices tokens={waiting.data ?? []} onChanged={waiting.reload} />}
      {tab === 'devices' && (
      <Panel
        flush
        lead={<QuickFilters label={tr("Статус устройства")} value={status} onChange={setStatus} options={[{ value: '', label: tr("Все"), count: all.length }, ...statusFilters]} />}
        actions={
          <Filters>
            <Search placeholder={tr("Имя компьютера")} value={search} onChange={setSearch} />
            <FilterSelect aria-label={tr("Подразделение")} value={department} onChange={(_, data) => setDepartment(data.value)}>
              <option value="">{tr("Все подразделения")}</option>
              {(departments.data ?? []).map((item) => (
                <option key={item.id} value={item.name}>
                  {item.name}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect aria-label={tr("Группа устройств")} value={group} onChange={(_, data) => setGroup(data.value)}>
              <option value="">{tr("Все группы")}</option>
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
          label={tr("Устройства")}
          columns={columns}
          rows={rows}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          empty={<EmptyState title={tr("Устройств не найдено")} hint={tr("Подключите компьютер или измените фильтры.")} />}
        />
      </Panel>
      )}
      {open && (
        <EndpointSheet
          endpointId={open}
          onClose={() => setOpen('')}
          onChanged={list.reload}
          step={() => rowStep(order.current, (row) => row.id === open, (row) => setOpen(row.id))}
        />
      )}
      {enroll && (
        <EnrollDialog
          onClose={() => {
            setEnroll(false);
            void waiting.reload();
          }}
        />
      )}
    </Page>
  );
}
