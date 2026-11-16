import { useEffect, useMemo, useRef, useState } from 'react';
import { Switch } from 'antd';
import { DesktopOutlined, ExpandOutlined, EyeOutlined, StopOutlined } from '@ant-design/icons';
import { ApiError, api, formValues, query, type Row } from '../services/api';
import { onSignOut, useDebounced, useLoader } from '../services/hooks';
import { endpointStatusLabel, endpointStatusTone, formatDateTime, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Busy,
  Button,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  RefreshButton,
  Search,
  Stack,
  Textarea,
  ToneBadge,
  type Column,
} from '../components/ui';

/** What the stream of a computer is doing right now, as the server and the agent report it. */
const liveStateLabel: Record<string, string> = {
  streaming: 'Идёт трансляция',
  connecting: 'Подключение к компьютеру…',
  starting: 'Агент запускает показ экрана…',
  agent_offline: 'Агент не на связи',
  agent_outdated: 'Агент этой версии не умеет показывать экран',
  no_live: 'Агент не сообщил, что может показывать экран',
  channel_pending: 'Агент на связи, канал показа экрана подключается…',
  locked: 'Экран заблокирован',
  paused: 'Показ приостановлен: открыто окно, исключённое настройками',
  no_session: 'Никто не вошёл в Windows на этом компьютере',
  failed: 'Агент не смог снять экран',
};
const liveStateTone: Record<string, Tone> = {
  streaming: 'success',
  connecting: 'informative',
  starting: 'informative',
  agent_offline: 'danger',
  agent_outdated: 'warning',
  no_live: 'warning',
  channel_pending: 'informative',
  locked: 'warning',
  paused: 'warning',
  no_session: 'subtle',
  failed: 'danger',
};

/** States in which no picture comes for a while: said as what is going on, not as a spinner. */
const liveStateExplained: Record<string, string> = {
  agent_offline: 'Компьютер выключен или агент не запущен. Трансляция начнётся сама, как только агент выйдет на связь.',
  agent_outdated: 'Запустите на компьютере агент 0.7.0 или новее — трансляция начнётся сама, как только он выйдет на связь.',
  no_live: 'Агент, установленный службой, должен работать от имени системы (LocalSystem). Если агент только что обновлён, подождите минуту.',
  locked: 'Пользователь заблокировал компьютер, или на экране запрос Windows. Картинка появится, когда экран разблокируют.',
  paused: 'На экране окно, которое по настройкам особого контроля не показывается.',
  no_session: 'Картинка появится, когда пользователь войдёт в Windows.',
  failed: 'На компьютере не удалось снять экран. Подробности — в «Событиях» этого компьютера.',
};

const clock = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });

/** The first agent version that can show its screen. */
const liveSince = [0, 7, 0];

function olderThanLive(version: unknown): boolean {
  const parts = String(version ?? '')
    .split(/[.+-]/)
    .slice(0, 3)
    .map((part) => Number.parseInt(part, 10));
  if (parts.length < 3 || parts.some(Number.isNaN)) return false;
  for (let i = 0; i < 3; i++) if (parts[i] !== liveSince[i]) return parts[i] < liveSince[i];
  return false;
}

/**
 * Whether the screen of a computer can be shown now, said as what to do about it. `stale`: another row with the
 * same name is newer — the agent of that computer enrolled again, and this row will never come on line.
 */
function readiness(row: Row, stale = false): string {
  if (stale) return 'есть более новая регистрация с тем же именем: если это тот же компьютер, отзовите эту в «Устройствах»';
  if (row.status === 'disabled') return 'отключён администратором — включите его в «Устройствах»';
  const offline = row.status === 'offline';
  const since = row.last_seen ? 'не на связи с ' + formatDateTime(row.last_seen, true) : 'агент ни разу не выходил на связь';
  if (!row.capable) {
    const why = olderThanLive(row.agent_version)
      ? `агент ${row.agent_version} не умеет показывать экран — нужен 0.7.0 или новее`
      : 'агент не сообщил, что может показывать экран (агент-служба должна работать от имени системы)';
    return offline ? `${since}; ${why}` : why;
  }
  if (offline) return since + ' — запустите агент на компьютере';
  return row.agent_ready ? 'готов к показу экрана' : 'агент на связи, канал показа экрана подключается';
}

interface Watching {
  view_id: string;
  endpoint_id: string;
  hostname: string;
  username: string;
}

/** Ends a viewing on the server; also when the tab is being closed. */
function endViewing(id: string) {
  void fetch(`/api/v1/control/views/${id}/end`, { method: 'POST', credentials: 'same-origin', keepalive: true }).catch(() => undefined);
}

/**
 * The live picture of one computer. Pictures are asked for one after another: the server answers as soon as the
 * next one arrives, so the picture follows the screen with a delay of about a second.
 */
function LiveScreen({ watching, onStop, onEnded }: { watching: Watching; onStop: () => void; onEnded: () => void }) {
  const [image, setImage] = useState('');
  const [frame, setFrame] = useState<Row | null>(null);
  const [problem, setProblem] = useState('');
  const stage = useRef<HTMLDivElement>(null);
  const ended = useRef(onEnded);
  ended.current = onEnded;

  useEffect(() => {
    let stopped = false;
    let seq = 0;
    void (async () => {
      while (!stopped) {
        try {
          const next = await api<Row>(`/control/views/${watching.view_id}/frame?after=${seq}`);
          if (stopped) break;
          seq = Number(next.seq ?? seq);
          setFrame(next);
          if (next.image) setImage('data:image/jpeg;base64,' + next.image);
          // A pause in the stream keeps the last picture; a locked screen or an excluded window hides it.
          else if (!['connecting', 'agent_offline', 'channel_pending', 'agent_outdated', 'no_live'].includes(String(next.state))) setImage('');
          setProblem('');
        } catch (error) {
          if (stopped) break;
          if ((error as ApiError).status === 404) {
            ended.current();
            break;
          }
          setProblem((error as Error).message);
          await new Promise((resolve) => window.setTimeout(resolve, 2000));
        }
      }
    })();
    const onHide = () => endViewing(watching.view_id);
    window.addEventListener('pagehide', onHide);
    return () => {
      stopped = true;
      window.removeEventListener('pagehide', onHide);
    };
  }, [watching.view_id]);

  const state = String(frame?.state ?? 'connecting');
  return (
    <Panel
      title={`${watching.hostname}${watching.username ? ' · ' + watching.username : ''}`}
      description="Трансляция в реальном времени. Кадры не сохраняются ни на сервере, ни в браузере."
      actions={
        <>
          <Button
            icon={<ExpandOutlined />}
            onClick={() => {
              if (document.fullscreenElement) void document.exitFullscreen();
              else void stage.current?.requestFullscreen?.();
            }}
          >
            На весь экран
          </Button>
          <Button appearance="danger" icon={<StopOutlined />} onClick={onStop}>
            Остановить
          </Button>
        </>
      }
    >
      <div className="dlp-viewer" ref={stage}>
        <ErrorBar message={problem} />
        <div className="dlp-viewer-stage dlp-live-stage">
          {image ? (
            <img src={image} alt={`Экран компьютера ${watching.hostname}`} />
          ) : liveStateExplained[state] ? (
            <EmptyState
              icon={<DesktopOutlined />}
              title={state === 'agent_outdated' && frame?.agent_version ? `Агент ${frame.agent_version} не умеет показывать экран` : (liveStateLabel[state] ?? state)}
              hint={liveStateExplained[state]}
            />
          ) : (
            <Busy label={liveStateLabel[state] ?? 'Ожидание кадра…'} />
          )}
        </div>
        <div className="dlp-viewer-caption">
          <ToneBadge tone={liveStateTone[state] ?? 'subtle'}>{liveStateLabel[state] ?? state}</ToneBadge>
          {state === 'streaming' && frame?.captured_at && <b>{clock.format(new Date(frame.captured_at))}</b>}
          {state === 'streaming' && (
            <span>
              {frame?.process || 'программа не определена'}
              {frame?.title ? ' — ' + frame.title : ''}
            </span>
          )}
          {state === 'streaming' && Number(frame?.monitors ?? 0) > 1 && (
            <Muted>
              монитор {Number(frame?.monitor ?? 0) + 1} из {frame?.monitors} — показан тот, где активное окно
            </Muted>
          )}
        </div>
      </div>
    </Panel>
  );
}

/** Asks for the reason: to put a computer under control and watch it at once, or to watch one already under control. */
function ReasonDialog({
  endpoint,
  putUnder,
  onClose,
  onStarted,
  onChanged,
}: {
  endpoint: Row;
  putUnder: boolean;
  onClose: () => void;
  onStarted: (watching: Watching) => void;
  onChanged: () => void;
}) {
  const { notify } = useApp();
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={putUnder ? `Контроль компьютера ${endpoint.hostname}` : `Смотреть экран ${endpoint.hostname}`}
      onClose={onClose}
      onSubmit={async (form) => {
        const reason = formValues(form).reason.trim();
        setBusy(true);
        try {
          if (putUnder) {
            await api(`/control/endpoints/${endpoint.id}`, 'PUT', { reason });
            // Under control even if the viewing cannot start now (the agent is old, for one): the list shows it at once.
            onChanged();
          }
          const started = await api<Watching>(`/control/endpoints/${endpoint.id}/view`, 'POST', { reason });
          onStarted(started);
          onClose();
        } catch (error) {
          notify((error as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" icon={<EyeOutlined />} disabled={busy}>
          {putUnder ? 'Включить и смотреть' : 'Смотреть'}
        </Button>
      }
    >
      <Stack>
        <Field label="Основание" required hint="Сохраняется в журнале аудита.">
          <Textarea name="reason" required minLength={10} maxLength={500} rows={3} defaultValue={putUnder ? '' : String(endpoint.comment ?? '')} />
        </Field>
      </Stack>
    </Modal>
  );
}

export function ControlPage() {
  const { notify } = useApp();
  const [search, setSearch] = useState('');
  // The server searches all registered computers; the list in the page narrows at once while the answer comes.
  const searched = useDebounced(search.trim(), 300);
  const data = useLoader<Row>(
    () =>
      api<Row>('/control' + query({ q: searched })).catch((error: unknown) => {
        // A server process older than the console: the section is not there yet.
        if (error instanceof ApiError && error.status === 404) throw new Error('Сервер ещё не знает раздел «Контроль»: перезапустите его (start.cmd) и обновите страницу');
        throw error;
      }),
    [searched],
    10,
  );
  const [dialog, setDialog] = useState<{ endpoint: Row; putUnder: boolean } | null>(null);
  const [watching, setWatching] = useState<Watching | null>(null);
  const current = useRef<Watching | null>(null);
  current.current = watching;

  // Leaving the page ends the viewing (a page closed without it is ended by the server half a minute later), and so
  // does signing out: there the viewing is ended before the session is.
  useEffect(() => {
    const cancel = onSignOut(async () => {
      const open = current.current;
      if (open) await api(`/control/views/${open.view_id}/end`, 'POST').catch(() => undefined);
      current.current = null;
    });
    return () => {
      cancel();
      if (current.current) endViewing(current.current.view_id);
    };
  }, []);

  const stop = () => {
    if (watching) endViewing(watching.view_id);
    setWatching(null);
    window.setTimeout(() => void data.reload(), 300);
  };

  const start = (next: Watching) => {
    if (watching && watching.view_id !== next.view_id) endViewing(watching.view_id);
    setWatching(next);
    void data.reload();
  };

  const takeOff = async (endpoint: Row) => {
    try {
      await api(`/control/endpoints/${endpoint.id}`, 'DELETE');
      if (watching?.endpoint_id === endpoint.id) setWatching(null);
      notify(`${endpoint.hostname} снят с контроля`, 'success');
      void data.reload();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const endpoints = useMemo(() => (data.data?.endpoints ?? []) as Row[], [data.data]);
  // A computer whose agent enrolled again has two rows with one name; only the newest can come on line.
  const stale = useMemo(() => {
    const newest = new Map<string, Row>();
    for (const endpoint of endpoints) {
      const name = String(endpoint.hostname ?? '').toLowerCase();
      const known = newest.get(name);
      if (!known || String(endpoint.last_seen ?? '') > String(known.last_seen ?? '')) newest.set(name, endpoint);
    }
    return new Set(endpoints.filter((endpoint) => newest.get(String(endpoint.hostname ?? '').toLowerCase()) !== endpoint).map((endpoint) => String(endpoint.id)));
  }, [endpoints]);
  const shown = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const list = needle
      ? endpoints.filter((endpoint) => [endpoint.hostname, endpoint.username, endpoint.department, endpoint.ip].some((value) => String(value ?? '').toLowerCase().includes(needle)))
      : endpoints;
    // Computers under control first, then the ones on line.
    return [...list].sort((a, b) => Number(b.controlled) - Number(a.controlled) || Number(b.status === 'active') - Number(a.status === 'active') || String(a.hostname).localeCompare(String(b.hostname)));
  }, [endpoints, search]);

  const columns: Column<Row>[] = [
    { key: 'hostname', title: 'Компьютер', sort: (row) => String(row.hostname), render: (row) => <Cell primary={row.hostname} secondary={[row.department, row.ip].filter(Boolean).join(' · ') || undefined} /> },
    { key: 'username', title: 'Пользователь', sort: (row) => String(row.username ?? ''), render: (row) => row.username || <Muted>никто не вошёл</Muted> },
    {
      key: 'status',
      title: 'Связь',
      render: (row) => (
        <Cell
          primary={<ToneBadge tone={endpointStatusTone[row.status] ?? 'subtle'}>{endpointStatusLabel[row.status] ?? row.status}</ToneBadge>}
          secondary={readiness(row, stale.has(String(row.id)))}
        />
      ),
    },
    {
      key: 'controlled',
      title: 'Контроль',
      width: '120px',
      sort: (row) => Number(row.controlled),
      render: (row) => (
        <Switch
          checked={Boolean(row.controlled)}
          disabled={!row.controlled && row.status === 'disabled'}
          aria-label={`Контроль ${row.hostname}`}
          onChange={(on) => (on ? setDialog({ endpoint: row, putUnder: true }) : void takeOff(row))}
        />
      ),
    },
    {
      key: 'watch',
      title: '',
      width: '150px',
      render: (row) =>
        row.controlled ? (
          <Button
            size="small"
            appearance={watching?.endpoint_id === row.id ? 'primary' : 'secondary'}
            icon={<EyeOutlined />}
            disabled={row.status === 'disabled' || stale.has(String(row.id))}
            onClick={() => setDialog({ endpoint: row, putUnder: false })}
          >
            {watching?.endpoint_id === row.id ? 'Смотрите' : 'Смотреть'}
          </Button>
        ) : null,
    },
  ];

  return (
    <Page
      title="Контроль"
      description="Экран компьютера в реальном времени: включите контроль у компьютера — откроется трансляция."
      actions={<RefreshButton onClick={data.reload} />}
    >
      <Stack>
        <ErrorBar message={data.error} onRetry={data.reload} />
        {watching && (
          <LiveScreen
            key={watching.view_id}
            watching={watching}
            onStop={stop}
            onEnded={() => {
              setWatching(null);
              notify('Просмотр завершён на сервере: компьютер сняли с контроля, сервер перезапустили или страница долго не отвечала', 'warning');
              void data.reload();
            }}
          />
        )}
        {(data.data || !data.error) && (
          <Panel flush lead={<Search value={search} onChange={setSearch} placeholder="Компьютер, пользователь, подразделение или адрес" />}>
            {!data.data ? (
              <Busy />
            ) : (
              <DataTable
                label="Компьютеры"
                columns={columns}
                rows={shown}
                rowKey={(row) => String(row.id)}
                activeKey={watching?.endpoint_id}
                empty={
                  search.trim() ? (
                    <EmptyState
                      icon={<DesktopOutlined />}
                      title={`Ничего не найдено по «${search.trim()}»`}
                      hint="Поиск идёт по имени компьютера, пользователю, подразделению и адресу."
                      action={
                        <Button size="small" onClick={() => setSearch('')}>
                          Сбросить поиск
                        </Button>
                      }
                    />
                  ) : (
                    <EmptyState icon={<DesktopOutlined />} title="Компьютеров нет" hint="Здесь появятся компьютеры, на которых агент зарегистрирован токеном из «Устройств»." />
                  )
                }
              />
            )}
          </Panel>
        )}
        {data.data?.limited && <Muted>Показаны первые 2000 компьютеров по имени: найдите нужный поиском.</Muted>}
        {Number(data.data?.unregistered ?? 0) > 0 && <Muted>Компьютеров с отозванной регистрацией: {data.data?.unregistered}. Они не показаны здесь — см. «Устройства».</Muted>}
      </Stack>
      {dialog && <ReasonDialog endpoint={dialog.endpoint} putUnder={dialog.putUnder} onClose={() => setDialog(null)} onStarted={start} onChanged={() => void data.reload()} />}
    </Page>
  );
}
