import { useEffect, useMemo, useRef, useState } from 'react';
import { EyeOutlined, PlusOutlined } from '@ant-design/icons';
import { ApiError, api, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, type Loader } from '../services/hooks';
import {
  formatBytes,
  formatDateTime,
  formatNumber,
  incidentStatusLabel,
  relativeTime,
  sessionEndLabel,
  sessionProtocolLabel,
  sessionStatusLabel,
  sessionStatusTone,
} from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Busy,
  Button,
  Caption1,
  Cell,
  Checkbox,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  Filters,
  FormGrid,
  Input,
  KeyValues,
  Link,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  QuickFilters,
  RefreshButton,
  Search,
  Select,
  SideSheet,
  Stack,
  StatusBadge,
  Tab,
  TabList,
  Textarea,
  ToneBadge,
  rowStep,
  useFormStyles,
  type Column,
  type SheetStepper,
} from '../components/ui';
import { Viewer } from './watch';
import { TerminalPlayer, type TerminalEvent } from './terminal-player';

const duration = (seconds: number) => {
  const minutes = Math.round(seconds / 60);
  if (minutes < 1) return 'меньше минуты';
  if (minutes < 60) return `${minutes} мин`;
  return `${Math.floor(minutes / 60)} ч ${minutes % 60} мин`;
};

const fromWhere = (session: Row) => [session.client_name, session.client_address].filter(Boolean).join(' · ') || 'локально';

/* ------------------------------------------------------------------ a recording */

function TerminalRecording({ session, access, onExpired }: { session: Row; access: string; onExpired: () => void }) {
  const expired = useRef(onExpired);
  expired.current = onExpired;
  const replay = useLoader<Row>(async () => {
    try {
      return await api<Row>(`/server-sessions/${session.id}/terminal` + query({ access }));
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 403) expired.current();
      throw problem;
    }
  }, [session.id, access]);
  if (replay.error) return <ErrorBar message={replay.error} onRetry={replay.reload} />;
  if (!replay.data) return <Busy />;
  const data = replay.data;
  return (
    <Stack>
      {data.truncated && <Note intent="warning">Запись очень длинная: показано начало, примерно 32 МиБ вывода.</Note>}
      {data.missing > 0 && <Note intent="warning">Часть записи недоступна: файлов не хватает — {data.missing}.</Note>}
      {(data.events as TerminalEvent[]).length ? (
        <TerminalPlayer events={data.events as TerminalEvent[]} width={Number(data.width) || 80} height={Number(data.height) || 24} startedAt={String(data.started_at)} />
      ) : (
        <EmptyState title="Вывода терминала нет" hint="Сеанс без терминала (передача файлов, команда без интерактивного входа) или запись ещё не дошла с сервера." />
      )}
    </Stack>
  );
}

/** The recording of a session: nothing is shown until the officer states why it is opened. */
function Recording({ session }: { session: Row }) {
  const form = useFormStyles();
  const { notify } = useApp();
  const [access, setAccess] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => setAccess(''), [session.id]);
  if (session.purged_at) return <EmptyState title="Запись удалена" hint={`Срок хранения истёк: запись удалена ${formatDateTime(session.purged_at)}. Сведения о входе сохраняются.`} />;
  const recorded = session.kind === 'terminal' ? session.terminal_parts > 0 : session.frames > 0;
  if (!recorded) {
    return (
      <EmptyState
        title="Записи пока нет"
        hint={
          session.unrecorded
            ? 'Регистратор сеансов для этого входа не запускался: о входе известно от модуля PAM, вывод не записывался.'
            : session.status === 'open'
            ? 'Вход зафиксирован; снимки или вывод терминала приходят с сервера в течение нескольких секунд.'
            : 'По этому сеансу на сервер ничего не поступило: вход без экрана или терминала, либо запись не велась.'
        }
      />
    );
  }
  const expired = () => {
    setAccess('');
    notify('Время просмотра истекло. Укажите основание ещё раз.', 'warning');
  };
  if (access) {
    return session.kind === 'terminal' ? (
      <TerminalRecording session={session} access={access} onExpired={expired} />
    ) : (
      <Viewer
        source={{
          id: session.id,
          timeline: `/server-sessions/${session.id}/timeline`,
          picture: (frame) => '/server-session-frames/' + frame,
          totalLabel: 'Всего снимков сеанса',
          total: session.frames,
        }}
        access={access}
        onExpired={expired}
      />
    );
  }
  return (
    <form
      className={form}
      onSubmit={async (event) => {
        event.preventDefault();
        setBusy(true);
        try {
          const opened = await api<Row>(`/server-sessions/${session.id}/access`, 'POST', { reason: formValues(event.currentTarget).reason });
          setAccess(String(opened.access_id));
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
    >
      <Note intent="warning" title="Просмотр записи фиксируется">
        Укажите, зачем вы открываете запись сеанса. Ваше имя и основание попадут в журнал просмотров и в журнал аудита. Доступ действует 30 минут.
      </Note>
      <Field label="Основание просмотра" required>
        <Textarea name="reason" required minLength={10} maxLength={1000} placeholder="Например: проверка изменений в Active Directory по заявке руководителя" />
      </Field>
      <div>
        <Button appearance="primary" type="submit" icon={<EyeOutlined />} disabled={busy}>
          Открыть запись
        </Button>
      </div>
    </form>
  );
}

function AccessLog({ sessionId }: { sessionId: string }) {
  const log = useLoader<Row[]>(() => api(`/server-sessions/${sessionId}/access-log`), [sessionId]);
  const columns: Column<Row>[] = [
    { key: 'viewer', title: 'Кто открывал', render: (entry) => <Cell primary={entry.viewer} secondary={formatDateTime(entry.opened_at)} />, width: '200px' },
    { key: 'reason', title: 'Основание', render: (entry) => entry.reason },
    { key: 'items', title: 'Просмотрено', render: (entry) => formatNumber(entry.frames_viewed), width: '130px' },
  ];
  return (
    <Stack>
      <ErrorBar message={log.error} onRetry={log.reload} />
      <DataTable label="Журнал просмотров записи" columns={columns} rows={log.data ?? []} rowKey={(row) => row.id} loading={log.loading} empty={<EmptyState title="Запись никто не открывал" />} />
    </Stack>
  );
}

function SessionSheet({ sessionId, onClose, onChanged, step }: { sessionId: string; onClose: () => void; onChanged: () => void; step?: SheetStepper }) {
  const { can, notify } = useApp();
  const session = useLoader<Row>(() => api('/server-sessions/' + sessionId), [sessionId]);
  const incidents = useLoader<Row[]>(() => (can('watch') && can('read') ? api('/incidents') : Promise.resolve([])), []);
  const [tab, setTab] = useState('session');
  const [attach, setAttach] = useState(false);
  const [busy, setBusy] = useState(false);
  const data = session.data?.id === sessionId ? session.data : undefined;
  useEffect(() => setTab('session'), [sessionId]);

  return (
    <SideSheet title={data ? `${data.hostname} · ${data.account}` : 'Сеанс'} size="large" onClose={onClose} step={step}>
      <ErrorBar message={session.error} onRetry={session.reload} />
      {!data && !session.error && <Busy />}
      {data && (
        <Stack>
          <div className="dlp-sheet-head">
            <Actions>
              <StatusBadge value={data.status} labels={sessionStatusLabel} tones={sessionStatusTone} />
              <ToneBadge tone="informative">{sessionProtocolLabel[data.protocol] ?? data.protocol}</ToneBadge>
              {data.privileged && <ToneBadge tone="warning">Привилегированная учётная запись</ToneBadge>}
            </Actions>
            {can('watch') && <Button onClick={() => setAttach(true)}>{data.incident_id ? 'Сменить инцидент…' : 'Привязать инцидент…'}</Button>}
          </div>
          <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(chosen.value)}>
            <Tab value="session">Сеанс</Tab>
            {can('recordings') && <Tab value="recording">{data.kind === 'terminal' ? 'Запись терминала' : 'Запись экрана'}</Tab>}
            <Tab value="log">Журнал просмотров</Tab>
          </TabList>
          {tab === 'session' && (
            <Stack>
              {data.unrecorded === 'no_recorder' && (
                <Note intent="error" title="Вход мимо записи">
                  Модуль PAM сервера сообщил об этом входе по SSH, но регистратор сеанса не запустился, и вывод терминала не записан. Так бывает, если
                  у учётной записи не назначена оболочка входа dlp-shell и пользователь изменил файл запуска своей оболочки (~/.bashrc, ~/.zshenv),
                  или если служба регистратора была остановлена. Проверьте, кто и зачем это сделал.
                </Note>
              )}
              {data.unrecorded === 'own_command' && (
                <Note intent="info" title="Своя команда sshd">
                  Для этой учётной записи sshd выполняет свою команду ({data.detail}), регистратор сеанса не запускается. Так задано в настройке sshd
                  сервера (например, вход только для передачи файлов).
                </Note>
              )}
              {data.unrecorded === 'no_shell' && (
                <Note intent="info" title="Учётная запись без оболочки">
                  Вход прошёл проверку, но у учётной записи нет оболочки ({data.detail}): работать на сервере она не может.
                </Note>
              )}
              {data.status === 'lost' && (
                <Note intent="error" title="Запись прервана">
                  Сервер перестал сообщать о сеансе: агент или регистратор остановлен, сервер выключен или недоступен по сети. Проверьте, кто и зачем это сделал.
                </Note>
              )}
              <KeyValues
                items={[
                  ['Сеанс', data.number],
                  ['Сервер', `${data.hostname}${data.os ? ' · ' + data.os : ''}`],
                  ['Учётная запись', data.username],
                  ['Способ входа', sessionProtocolLabel[data.protocol] ?? data.protocol],
                  ...(data.protocol === 'ssh'
                    ? ([
                        ['Команда', data.command || 'вход в оболочку'],
                        ['Терминал', data.terminal ? 'есть' : 'нет: записан вывод команды как текст'],
                      ] as [string, string][])
                    : []),
                  ['Откуда', fromWhere(data)],
                  ['Начало', formatDateTime(data.started_at)],
                  ['Окончание', data.ended_at ? `${formatDateTime(data.ended_at)} · ${sessionEndLabel[data.end_reason] ?? data.end_reason}` : 'сеанс идёт'],
                  ['Длительность', duration(data.duration_seconds)],
                  ['Последняя связь', relativeTime(data.last_seen)],
                  ['Записано', data.unrecorded ? 'запись не велась' : data.kind === 'terminal' ? `${formatNumber(data.terminal_parts)} частей вывода · ${formatBytes(data.bytes)}` : `${formatNumber(data.frames)} снимков · ${formatBytes(data.bytes)}`],
                  [
                    'Инцидент',
                    data.incident_id ? (
                      <Link key="incident" href={'#/incidents?open=' + data.incident_id}>
                        {data.incident_number} · {incidentStatusLabel[data.incident_status] ?? data.incident_status}
                      </Link>
                    ) : (
                      ''
                    ),
                  ],
                  ['Запись удалена', data.purged_at ? formatDateTime(data.purged_at) : ''],
                ]}
              />
              <Caption1>Запись сеанса, привязанного к подтверждённому инциденту, не удаляется по сроку хранения.</Caption1>
            </Stack>
          )}
          {tab === 'recording' && <Recording session={data} />}
          {tab === 'log' && <AccessLog sessionId={data.id} />}
        </Stack>
      )}
      {data && attach && (
        <Modal
          title="Инцидент сеанса"
          onClose={() => setAttach(false)}
          onSubmit={async (target) => {
            setBusy(true);
            try {
              await api(`/server-sessions/${sessionId}/incident`, 'POST', { incident_id: formValues(target).incident_id });
              setAttach(false);
              await session.reload();
              onChanged();
              notify('Инцидент привязан к сеансу', 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Привязать
            </Button>
          }
        >
          <Field label="Инцидент" required>
            <Select name="incident_id" required defaultValue={data.incident_id ?? ''} key={incidents.data?.length ?? 0}>
              <option value="">Выберите инцидент</option>
              {(incidents.data ?? []).map((incident) => (
                <option key={incident.id} value={incident.id}>
                  {incident.number} · {incident.title} · {incident.hostname}
                </option>
              ))}
            </Select>
          </Field>
        </Modal>
      )}
    </SideSheet>
  );
}

/* ------------------------------------------------------------------ the list of sessions */

const sessionColumns: Column<Row>[] = [
  { key: 'server', title: 'Сервер', render: (s) => <Cell primary={s.hostname} secondary={s.os || s.number} />, sort: (s) => s.hostname },
  {
    key: 'who',
    title: 'Кто вошёл',
    render: (s) => <Cell primary={s.account} secondary={s.privileged ? 'привилегированная учётная запись' : s.username} />,
    sort: (s) => s.account,
  },
  { key: 'how', title: 'Как и откуда', render: (s) => <Cell primary={sessionProtocolLabel[s.protocol] ?? s.protocol} secondary={fromWhere(s)} />, width: '190px' },
  {
    key: 'when',
    title: 'Начало',
    render: (s) => <Cell primary={formatDateTime(s.started_at, true)} secondary={duration(s.duration_seconds)} />,
    sort: (s) => s.started_at,
    width: '150px',
  },
  {
    key: 'status',
    title: 'Состояние',
    render: (s) => (
      <Actions>
        <StatusBadge value={s.status} labels={sessionStatusLabel} tones={sessionStatusTone} />
        {s.unrecorded === 'no_recorder' && <ToneBadge tone="danger">Мимо записи</ToneBadge>}
        {s.unrecorded === 'own_command' && <ToneBadge tone="informative">Своя команда sshd</ToneBadge>}
        {s.unrecorded === 'no_shell' && <ToneBadge tone="subtle">Без оболочки</ToneBadge>}
      </Actions>
    ),
    sort: (s) => s.status,
    width: '210px',
  },
  {
    key: 'recorded',
    title: 'Запись',
    render: (s) =>
      s.purged_at ? (
        <Muted>удалена</Muted>
      ) : s.unrecorded ? (
        <Muted>не велась</Muted>
      ) : s.kind === 'terminal' ? (
        s.terminal_parts ? `терминал · ${formatBytes(s.bytes)}` : '—'
      ) : s.frames ? (
        `${formatNumber(s.frames)} снимков`
      ) : (
        '—'
      ),
    sort: (s) => s.bytes,
    width: '150px',
  },
];

function Sessions({ settings, onRules }: { settings: Row | undefined; onRules: () => void }) {
  const { can, refreshCounters } = useApp();
  const [params] = useState(routeParams);
  const [search, setSearch] = useState('');
  const [view, setView] = useState('all');
  const [open, setOpen] = useState(params.get('open') ?? '');
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/server-sessions' + query({ q })), [q], 30);
  const views = useMemo(() => {
    const all = list.data ?? [];
    return {
      open: all.filter((s) => s.status === 'open'),
      lost: all.filter((s) => s.status === 'lost'),
      unrecorded: all.filter((s) => s.unrecorded === 'no_recorder'),
      all,
    } as Record<string, Row[]>;
  }, [list.data]);
  const reload = async () => {
    await list.reload();
    refreshCounters();
  };
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      {settings && !settings.active && (
        <Note
          intent="warning"
          title="Запись сеансов выключена"
          actions={
            can('watch_approve') && (
              <Button size="small" onClick={onRules}>
                Открыть правила
              </Button>
            )
          }
        >
          Запись включается после того, как внесены реквизиты документа университета, по которому сеансы администрирования записываются, и с которым администраторы ознакомлены под подпись.
        </Note>
      )}
      <Panel
        flush
        lead={
          <QuickFilters
            label="Вид списка сеансов"
            value={view}
            onChange={setView}
            options={[
              { value: 'open', label: 'Сейчас на серверах', count: views.open.length },
              { value: 'lost', label: 'Запись прервана', count: views.lost.length },
              { value: 'unrecorded', label: 'Мимо записи', count: views.unrecorded.length },
              { value: 'all', label: 'Все входы', count: views.all.length },
            ]}
          />
        }
        actions={
          <Filters>
            <Search placeholder="Сервер, учётная запись, адрес" value={search} onChange={setSearch} />
            <RefreshButton onClick={reload} />
          </Filters>
        }
      >
        <DataTable
          label="Сеансы на серверах"
          columns={sessionColumns}
          rows={views[view] ?? views.all}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          empty={
            <EmptyState
              title={list.data?.length ? 'В этом виде сеансов нет' : 'Входов на защищаемые серверы пока не было'}
              hint={list.data?.length ? 'Выберите другой вид.' : 'Отметьте серверы на вкладке «Серверы»: каждый вход на них появится здесь сразу.'}
            />
          }
        />
      </Panel>
      {open && <SessionSheet sessionId={open} onClose={() => setOpen('')} onChanged={() => void reload()} step={() => rowStep(order.current, (row) => row.id === open, (row) => setOpen(row.id))} />}
    </Stack>
  );
}

/* ------------------------------------------------------------------ servers */

function Servers() {
  const { can, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/server-sessions/servers'), [], 60);
  const endpoints = useLoader<Row[]>(() => (can('watch_approve') && can('read') ? api('/endpoints') : Promise.resolve([])), []);
  const [add, setAdd] = useState(false);
  const [remove, setRemove] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const listed = new Set((list.data ?? []).map((server) => server.endpoint_id));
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
    { key: 'host', title: 'Сервер', render: (s) => <Cell primary={s.hostname} secondary={s.os} />, sort: (s) => s.hostname },
    {
      key: 'recorder',
      title: 'Запись',
      render: (s) =>
        s.recorder === 'session.screen' ? (
          <ToneBadge tone="success">Экран (агент Windows)</ToneBadge>
        ) : s.recorder === 'session.terminal' ? (
          <ToneBadge tone="success">Терминал SSH</ToneBadge>
        ) : (
          <ToneBadge tone="warning">Не умеет записывать</ToneBadge>
        ),
      width: '200px',
    },
    { key: 'seen', title: 'Связь', render: (s) => relativeTime(s.last_seen), sort: (s) => s.last_seen, width: '130px' },
    { key: 'sessions', title: 'Сеансов', render: (s) => <Cell primary={formatNumber(s.sessions)} secondary={s.open_sessions ? `сейчас ${s.open_sessions}` : ''} />, sort: (s) => s.sessions, width: '110px' },
    { key: 'comment', title: 'Зачем записывается', render: (s) => <Cell primary={s.comment} secondary={`${s.added_by} · ${formatDateTime(s.added_at, true)}`} /> },
    {
      key: 'actions',
      title: '',
      width: '130px',
      render: (s) =>
        can('watch_approve') && (
          <Button size="small" onClick={() => setRemove(s)}>
            Снять с записи
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>
        На сервере Windows записывает агент (служба), на сервере Linux — регистратор сеансов SSH. Если в столбце «Запись» стоит «Не умеет записывать», установите на сервер агент 0.5.0 или регистратор
        и дождитесь его связи с сервером DLP.
      </Note>
      <Panel
        flush
        title="Защищаемые серверы"
        count={list.data?.length}
        actions={
          can('watch_approve') && (
            <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setAdd(true)}>
              Добавить сервер
            </Button>
          )
        }
      >
        <DataTable
          label="Защищаемые серверы"
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.endpoint_id}
          loading={list.loading}
          empty={<EmptyState title="Серверы не отмечены" hint="Выберите серверы из реестра устройств: входы на них будут записываться." />}
        />
      </Panel>
      {add && (
        <Modal
          title="Записывать входы на сервер"
          onClose={() => setAdd(false)}
          onSubmit={(target) => {
            const values = formValues(target);
            void act(() => api('/server-sessions/servers', 'POST', values), 'Сервер взят под запись', () => setAdd(false));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Добавить
            </Button>
          }
        >
          <Stack>
            <Field label="Сервер из реестра устройств" required>
              <Select name="endpoint_id" required key={endpoints.data?.length ?? 0}>
                <option value="">Выберите сервер</option>
                {(endpoints.data ?? [])
                  .filter((endpoint) => endpoint.registered !== false && !listed.has(endpoint.id))
                  .map((endpoint) => (
                    <option key={endpoint.id} value={endpoint.id}>
                      {endpoint.hostname}
                      {endpoint.os ? ` · ${endpoint.os}` : ''}
                    </option>
                  ))}
              </Select>
            </Field>
            <Field label="Зачем записывается" required hint="Например: «Контроллер домена» или «Сервер базы данных приёмной комиссии».">
              <Input name="comment" required minLength={5} maxLength={500} />
            </Field>
          </Stack>
        </Modal>
      )}
      {remove && (
        <Modal
          title={`Снять с записи ${remove.hostname}`}
          onClose={() => setRemove(null)}
          onSubmit={(target) =>
            void act(() => api(`/server-sessions/servers/${remove.endpoint_id}/remove`, 'POST', { reason: formValues(target).reason }), 'Сервер снят с записи', () => setRemove(null))
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Снять с записи
            </Button>
          }
        >
          <Stack>
            <Note>Идущие сеансы на этом сервере будут завершены в журнале, новые входы записываться не будут. Уже сделанные записи хранятся до конца срока.</Note>
            <Field label="Основание" required>
              <Textarea name="reason" required minLength={5} maxLength={1000} />
            </Field>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

/* ------------------------------------------------------------------ privileged accounts */

function Accounts({ settings }: { settings: Row | undefined }) {
  const { can, me, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/server-sessions/accounts'), []);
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
    { key: 'account', title: 'Учётная запись', render: (a) => <Cell primary={a.account} secondary={a.name} />, sort: (a) => a.account },
    { key: 'comment', title: 'Комментарий', render: (a) => a.comment || '—' },
    { key: 'added', title: 'Внёс', render: (a) => <Cell primary={a.added_by} secondary={formatDateTime(a.added_at, true)} />, width: '170px' },
    {
      key: 'actions',
      title: '',
      width: '120px',
      render: (a) =>
        can('watch_approve') &&
        (a.account === own ? (
          <Muted>своя учётная запись</Muted>
        ) : (
          <Button size="small" onClick={() => setRemove(a)}>
            Исключить
          </Button>
        )),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>
        {settings?.scope === 'privileged'
          ? 'Сейчас записываются только входы этих учётных записей.'
          : 'Сейчас записываются входы всех учётных записей на защищаемые серверы; перечень отмечает привилегированные входы в списке сеансов.'}{' '}
        Имя указывается без домена: «KAZUTB\\a.ivanov» и «a.ivanov@kaztbu.edu.kz» — одна учётная запись. Собственную учётную запись из перечня исключает другой сотрудник.
      </Note>
      <Panel
        flush
        title="Привилегированные учётные записи"
        count={list.data?.length}
        actions={
          can('watch_approve') && (
            <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setAdd(true)}>
              Добавить учётную запись
            </Button>
          )
        }
      >
        <DataTable label="Привилегированные учётные записи" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title="Перечень пуст" />} />
      </Panel>
      {add && (
        <Modal
          title="Привилегированная учётная запись"
          onClose={() => setAdd(false)}
          onSubmit={(target) => void act(() => api('/server-sessions/accounts', 'POST', formValues(target)), 'Учётная запись внесена в перечень', () => setAdd(false))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Добавить
            </Button>
          }
        >
          <FormGrid>
            <Field label="Учётная запись" required hint="Windows или Linux, например a.ivanov, administrator, root.">
              <Input name="account" required maxLength={200} />
            </Field>
            <Field label="Кто это">
              <Input name="name" maxLength={200} placeholder="Фамилия И. О., должность" />
            </Field>
            <Field label="Комментарий">
              <Input name="comment" maxLength={500} placeholder="Например: группа Domain Admins" />
            </Field>
          </FormGrid>
        </Modal>
      )}
      {remove && (
        <Modal
          title={`Исключить ${remove.account}`}
          onClose={() => setRemove(null)}
          onSubmit={(target) =>
            void act(() => api(`/server-sessions/accounts/${remove.id}/remove`, 'POST', { reason: formValues(target).reason }), 'Учётная запись исключена из перечня', () => setRemove(null))
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Исключить
            </Button>
          }
        >
          <Field label="Основание" required>
            <Textarea name="reason" required minLength={5} maxLength={1000} />
          </Field>
        </Modal>
      )}
    </Stack>
  );
}

/* ------------------------------------------------------------------ rules */

function Rules({ settings }: { settings: Loader<Row> }) {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const [busy, setBusy] = useState(false);
  const data = settings.data;
  const editable = can('watch_approve');
  if (!data) {
    return (
      <>
        <ErrorBar message={settings.error} onRetry={settings.reload} />
        {!settings.error && <Busy />}
      </>
    );
  }
  return (
    <Stack>
      <Note intent={data.active ? 'info' : 'warning'} title={data.active ? 'Запись сеансов включена' : 'Запись сеансов выключена'}>
        Запись сеансов администрирования допустима, если она прямо предусмотрена документом университета и администраторы ознакомлены с ним под подпись. Клавиатура не записывается: для SSH сохраняется только
        то, что показал терминал.
      </Note>
      <Panel title="Правила записи сеансов на серверах" description={data.recorded_by ? `Изменил ${data.recorded_by} · ${formatDateTime(data.recorded_at)}` : 'Ещё не заполнялись'}>
        <form
          className={form}
          key={data.recorded_at}
          onSubmit={async (event) => {
            event.preventDefault();
            const values = formValues(event.currentTarget);
            setBusy(true);
            try {
              await api('/server-sessions/settings', 'PUT', {
                enabled: 'enabled' in values,
                document: values.document,
                approved_on: values.approved_on,
                scope: values.scope,
                interval_seconds: Number(values.interval_seconds),
                retention_days: Number(values.retention_days),
                show_indicator: 'show_indicator' in values,
                notify_email: 'notify_email' in values,
              });
              await settings.reload();
              notify('Правила записи сеансов сохранены', 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          <Checkbox name="enabled" label="Записывать входы на защищаемые серверы" defaultChecked={data.enabled} disabled={!editable} />
          <FormGrid>
            <Field label="Документ, которым предусмотрена запись" hint="Вид, номер и название. Без него запись не включается.">
              <Input name="document" defaultValue={data.document} maxLength={300} disabled={!editable} />
            </Field>
            <Field label="Дата утверждения">
              <Input name="approved_on" type="date" defaultValue={data.approved_on} disabled={!editable} />
            </Field>
            <Field label="Кого записывать">
              <Select name="scope" defaultValue={data.scope} disabled={!editable}>
                <option value="all">Всех, кто входит на защищаемые серверы</option>
                <option value="privileged">Только привилегированные учётные записи</option>
              </Select>
            </Field>
            <Field label="Интервал снимков экрана, секунд" hint="От 2 до 300; для RDP и консоли Windows.">
              <Input name="interval_seconds" type="number" min={2} max={300} defaultValue={data.interval_seconds} required disabled={!editable} />
            </Field>
            <Field label="Хранить записи, дней" hint="От 7 до 365. Запись сеанса с подтверждённым инцидентом не удаляется.">
              <Input name="retention_days" type="number" min={7} max={365} defaultValue={data.retention_days} required disabled={!editable} />
            </Field>
          </FormGrid>
          <Checkbox name="show_indicator" label="Показывать администратору на сервере Windows признак записи экрана" defaultChecked={data.show_indicator} disabled={!editable} />
          <Checkbox name="notify_email" label="Сообщать письмом сотрудникам ИБ о каждом входе и о прерванной записи" defaultChecked={data.notify_email} disabled={!editable} />
          {editable ? (
            <div>
              <Button appearance="primary" type="submit" disabled={busy}>
                Сохранить правила
              </Button>
            </div>
          ) : (
            <Muted>Правила меняет сотрудник с правом утверждения постановок особого контроля.</Muted>
          )}
        </form>
      </Panel>
    </Stack>
  );
}

export function SessionsPage() {
  const [params] = useState(routeParams);
  const [tab, setTab] = useState(['servers', 'accounts', 'rules'].includes(params.get('tab') ?? '') ? String(params.get('tab')) : 'sessions');
  const settings = useLoader<Row>(() => api('/server-sessions/settings'), []);
  return (
    <Page title="Сеансы на серверах" description="Каждый вход администратора на защищаемый сервер — по RDP, с консоли или по SSH — фиксируется сразу и записывается.">
      <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(chosen.value)}>
        <Tab value="sessions">Сеансы</Tab>
        <Tab value="servers">Серверы</Tab>
        <Tab value="accounts">Учётные записи</Tab>
        <Tab value="rules">Правила</Tab>
      </TabList>
      {tab === 'sessions' && <Sessions settings={settings.data} onRules={() => setTab('rules')} />}
      {tab === 'servers' && <Servers />}
      {tab === 'accounts' && <Accounts settings={settings.data} />}
      {tab === 'rules' && <Rules settings={settings} />}
    </Page>
  );
}
