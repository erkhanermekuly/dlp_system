import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Switch } from 'antd';
import {
  CaretRightOutlined,
  DesktopOutlined,
  ExpandOutlined,
  EyeOutlined,
  PauseOutlined,
  PlayCircleOutlined,
  StepBackwardOutlined,
  StepForwardOutlined,
  StopOutlined,
  VerticalRightOutlined,
  VideoCameraOutlined,
} from '@ant-design/icons';
import { ApiError, api, fileUrl, formValues, query, type Row } from '../services/api';
import { onSignOut, useDebounced, useLoader } from '../services/hooks';
import { endpointStatusLabel, endpointStatusTone, formatBytes, formatDateTime, formatNumber, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Busy,
  Button,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  KeyValues,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  RefreshButton,
  Scrubber,
  Search,
  SideSheet,
  Stack,
  Tab,
  TabList,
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
const moment = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const calendarDay = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric' });

/** A moment as the given format shows it; a missing or broken one as a dash. */
function said(format: Intl.DateTimeFormat, value: unknown): string {
  const time = Date.parse(String(value ?? ''));
  return Number.isNaN(time) ? '—' : format.format(time);
}

/** A length of time: 0:05, 12:40, 1:02:05. */
function span(ms: number): string {
  const whole = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(whole / 3600);
  const minutes = Math.floor((whole % 3600) / 60);
  const seconds = whole % 60;
  return (hours ? `${hours}:${String(minutes).padStart(2, '0')}` : String(minutes)) + ':' + String(seconds).padStart(2, '0');
}

/** How long a recorded viewing is kept, if the server does not say it. */
const keepDays = 180;

/** What a recorded moment without a picture was. */
const recordedStateLabel: Record<string, string> = {
  locked: 'Экран был заблокирован',
  paused: 'На экране было окно, исключённое настройками: оно не показывается и не записывается',
  no_session: 'Никто не был в сеансе Windows',
  failed: 'Агент не смог снять экран',
};

/** Why a recording ended. */
const recordingEndLabel: Record<string, string> = {
  stopped: 'запись остановлена',
  abandoned: 'страница просмотра закрылась',
  control_off: 'компьютер сняли с контроля',
  disabled: 'компьютер отключили в «Устройствах»',
  unregistered: 'регистрацию компьютера отозвали',
  server_restart: 'сервер перезапустили во время записи',
  not_started: 'просмотр закончился до начала записи',
};

/** A picture of a recording; `access` is the opening the server gave it to (the audit log has it). */
const pictureUrl = (recordingId: unknown, seq: unknown, access: unknown) => fileUrl(`/control/recordings/${recordingId}/frames/${seq}`) + query({ access: String(access ?? '') });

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

/** A recording of the viewing on screen; `since` is when it started by the clock of this browser. */
interface Recording {
  id: string;
  since: number;
}

/**
 * The live picture of one computer. Pictures are asked for one after another: the server answers as soon as the
 * next one arrives, so the picture follows the screen with a delay of about a second. «Записать видео» keeps what
 * is shown on the server while the viewing goes on; the end of the viewing, whatever ends it, ends the recording.
 */
function LiveScreen({
  watching,
  onStop,
  onEnded,
  onRecorded,
}: {
  watching: Watching;
  onStop: (recorded: boolean) => void;
  onEnded: (recorded: boolean) => void;
  onRecorded: () => void;
}) {
  const { notify } = useApp();
  const [image, setImage] = useState('');
  const [frame, setFrame] = useState<Row | null>(null);
  const [problem, setProblem] = useState('');
  const [recording, setRecording] = useState<Recording | null>(null);
  const [switching, setSwitching] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const stage = useRef<HTMLDivElement>(null);
  const ended = useRef(onEnded);
  ended.current = onEnded;
  const recorded = useRef(recording);
  recorded.current = recording;
  // When the recording was last started or stopped here: the answer to a question asked before tells the old state.
  const changed = useRef(0);

  useEffect(() => {
    let stopped = false;
    let seq = 0;
    void (async () => {
      while (!stopped) {
        try {
          const asked = performance.now();
          const next = await api<Row>(`/control/views/${watching.view_id}/frame?after=${seq}`);
          if (stopped) break;
          seq = Number(next.seq ?? seq);
          setFrame(next);
          if (asked > changed.current) {
            const kept = next.recording as Row | null | undefined;
            setRecording((known) => (!kept ? null : known?.id === kept.id ? known : { id: String(kept.id), since: Date.parse(String(kept.started_at)) || Date.now() }));
          }
          if (next.image) setImage('data:image/jpeg;base64,' + next.image);
          // A pause in the stream keeps the last picture; a locked screen or an excluded window hides it.
          else if (!['connecting', 'agent_offline', 'channel_pending', 'agent_outdated', 'no_live'].includes(String(next.state))) setImage('');
          setProblem('');
        } catch (error) {
          if (stopped) break;
          if ((error as ApiError).status === 404) {
            ended.current(recorded.current !== null);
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

  // The length of the recording goes on by the second.
  useEffect(() => {
    if (!recording) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [recording]);

  const record = async (on: boolean) => {
    setSwitching(true);
    try {
      if (on) {
        const started = await api<Row>(`/control/views/${watching.view_id}/recording`, 'POST');
        changed.current = performance.now();
        setRecording({ id: String(started.recording_id), since: Date.now() });
      } else {
        await api(`/control/views/${watching.view_id}/recording`, 'DELETE');
        changed.current = performance.now();
        setRecording(null);
        notify(`Запись сохранена: она во вкладке «Записи» и хранится ${keepDays} дней`, 'success');
      }
      onRecorded();
    } catch (error) {
      if (!on && error instanceof ApiError && error.status === 409) {
        // The recording had ended already.
        changed.current = performance.now();
        setRecording(null);
        onRecorded();
      } else notify((error as Error).message, 'error');
    } finally {
      setSwitching(false);
    }
  };

  const state = String(frame?.state ?? 'connecting');
  return (
    <Panel
      title={`${watching.hostname}${watching.username ? ' · ' + watching.username : ''}`}
      description={
        recording
          ? `Трансляция в реальном времени идёт с записью: показанное сохраняется на сервере и хранится ${keepDays} дней.`
          : 'Трансляция в реальном времени. Пока запись не включена, кадры не сохраняются ни на сервере, ни в браузере.'
      }
      actions={
        <>
          {recording ? (
            <Button icon={<StopOutlined />} disabled={switching} onClick={() => void record(false)}>
              Остановить запись
            </Button>
          ) : (
            <Button icon={<VideoCameraOutlined />} disabled={switching} onClick={() => void record(true)}>
              Записать видео
            </Button>
          )}
          <Button
            icon={<ExpandOutlined />}
            onClick={() => {
              if (document.fullscreenElement) void document.exitFullscreen();
              else void stage.current?.requestFullscreen?.();
            }}
          >
            На весь экран
          </Button>
          <Button appearance="danger" icon={<StopOutlined />} onClick={() => onStop(recorded.current !== null)}>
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
          {recording && (
            <span className="dlp-recording">
              <ToneBadge tone="danger">Запись {span(now - recording.since)}</ToneBadge>
            </span>
          )}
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

/**
 * A recorded viewing replayed on the clock it was recorded on: each picture stays on screen until the next one
 * came, as it did on the officer's screen. Playback waits for the picture being shown, so a slow link slows the
 * film down instead of skipping it.
 */
function RecordingPlayer({ recording, onClose }: { recording: Row; onClose: () => void }) {
  // Every opening of a recording is kept in the audit log by the server, and its pictures are given to it only.
  const data = useLoader<Row>(() => api<Row>(`/control/recordings/${recording.id}`), [recording.id]);
  const frames = useMemo(() => (data.data?.frames ?? []) as Row[], [data.data]);
  const length = Number(data.data?.length_ms ?? 0);
  const info = (data.data?.recording ?? recording) as Row;
  const access = data.data?.access;
  const [position, setPosition] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [loaded, setLoaded] = useState(-1);
  const [missing, setMissing] = useState(-1);
  const stage = useRef<HTMLDivElement>(null);
  const asked = useRef(new Set<string>());

  // The picture of a moment: the last one that came before it.
  const index = useMemo(() => {
    let low = 0;
    let high = frames.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (Number(frames[middle].at_ms) <= position) low = middle + 1;
      else high = middle;
    }
    return Math.max(0, low - 1);
  }, [frames, position]);
  const frame = frames[index] as Row | undefined;
  const seq = Number(frame?.seq ?? -1);
  const ready = !frame || !frame.image || loaded === seq || missing === seq;
  const waiting = useRef(!ready);
  waiting.current = !ready;

  useEffect(() => {
    if (!playing) return;
    let last = performance.now();
    const timer = window.setInterval(() => {
      const now = performance.now();
      const passed = (now - last) * speed;
      last = now;
      if (!waiting.current) setPosition((at) => Math.min(length, at + passed));
    }, 100);
    return () => window.clearInterval(timer);
  }, [playing, speed, length]);

  useEffect(() => {
    if (playing && position >= length) setPlaying(false);
  }, [playing, position, length]);

  // The next pictures are asked for ahead; the browser keeps them, so playback does not wait for each one.
  useEffect(() => {
    for (const next of frames.slice(index, index + 10)) {
      const url = pictureUrl(recording.id, next.seq, access);
      if (!next.image || asked.current.has(url)) continue;
      asked.current.add(url);
      const picture = new Image();
      picture.src = url;
    }
  }, [frames, index, recording.id, access]);

  // An opening gives the pictures for two hours: a player left open longer opens the recording again (the audit log
  // gets that opening too); a picture that is still missing then is gone from the disk.
  const failed = () => {
    const given = Number(data.data?.access_expires_in ?? 7200) * 1000;
    if (data.loadedAt && Date.now() - data.loadedAt.getTime() > given - 60_000) void data.reload();
    else setMissing(seq);
  };

  const step = (by: number) => {
    const target = frames[index + by];
    setPlaying(false);
    if (target) setPosition(Number(target.at_ms));
  };
  const toggle = () => {
    if (!playing && position >= length) setPosition(0);
    setPlaying(!playing);
  };
  const onKey = (event: KeyboardEvent<HTMLDivElement>) => {
    const target = event.target as HTMLElement;
    if (['INPUT', 'TEXTAREA', 'BUTTON'].includes(target.tagName)) return;
    if (event.key === 'ArrowRight') step(1);
    else if (event.key === 'ArrowLeft') step(-1);
    else if (event.key === ' ') toggle();
    else return;
    event.preventDefault();
  };

  return (
    <SideSheet title={`Запись экрана ${recording.hostname}`} size="large" onClose={onClose}>
      <Stack>
        <KeyValues
          items={[
            ['Компьютер', `${info.hostname}${info.username ? ' · ' + info.username : ''}`],
            ['Записал', `${info.started_by} · ${formatDateTime(info.started_at)}`],
            ['Основание', info.reason],
            ['Длительность', `${span(Number(info.seconds ?? 0) * 1000)}${info.recording ? ' (запись идёт)' : info.ended_how ? ' · ' + (recordingEndLabel[info.ended_how] ?? info.ended_how) : ''}`],
            ['Хранится до', said(calendarDay, info.expires_at)],
          ]}
        />
        {info.recording && (
          <Note
            actions={
              <Button size="small" onClick={() => void data.reload()}>
                Обновить
              </Button>
            }
          >
            Запись ещё идёт: показано записанное к моменту открытия.
          </Note>
        )}
        <ErrorBar message={data.error} onRetry={data.reload} />
        {!data.data && !data.error && <Busy />}
        {data.data && !frame && (
          <EmptyState
            icon={<VideoCameraOutlined />}
            title="В записи нет кадров"
            hint="Пока шла запись, компьютер не прислал ни одного кадра: агент был не на связи или канал показа экрана не подключился."
          />
        )}
        {frame && (
          <div className="dlp-viewer" ref={stage} tabIndex={0} onKeyDown={onKey} role="group" aria-label="Просмотр записи экрана">
            <div className="dlp-viewer-stage dlp-record-stage">
              {frame.image ? (
                <img
                  src={pictureUrl(recording.id, seq, access)}
                  alt={`Экран ${info.hostname}, ${said(moment, frame.captured_at)}`}
                  onLoad={() => setLoaded(seq)}
                  onError={failed}
                />
              ) : (
                <EmptyState icon={<DesktopOutlined />} title={recordedStateLabel[frame.state] ?? liveStateLabel[frame.state] ?? frame.state} />
              )}
            </div>
            {missing === seq && <Note intent="warning">Кадр недоступен: файл записи отсутствует или повреждён.</Note>}
            <div className="dlp-viewer-caption">
              <b>{said(moment, frame.captured_at)}</b>
              {frame.state === 'streaming' && (
                <span>
                  {frame.process || 'программа не определена'}
                  {frame.title ? ' — ' + frame.title : ''}
                </span>
              )}
              {frame.state === 'streaming' && Number(frame.monitors ?? 0) > 1 && (
                <Muted>
                  монитор {Number(frame.monitor ?? 0) + 1} из {frame.monitors}
                </Muted>
              )}
            </div>
            <div className="dlp-viewer-scale">
              <Scrubber
                label="Положение в записи"
                value={Math.round(position / 100)}
                max={Math.ceil(length / 100)}
                text={`${span(position)} из ${span(length)}`}
                onChange={(value) => setPosition(Math.min(length, value * 100))}
              />
              <div className="dlp-viewer-ends">
                <span>{span(position)}</span>
                <span>
                  Кадр {index + 1} из {frames.length}
                </span>
                <span>{span(length)}</span>
              </div>
            </div>
            <div className="dlp-viewer-controls">
              <Button aria-label="В начало" icon={<VerticalRightOutlined />} onClick={() => setPosition(0)} />
              <Button aria-label="Предыдущий кадр" icon={<StepBackwardOutlined />} disabled={index === 0} onClick={() => step(-1)} />
              <Button appearance="primary" icon={playing ? <PauseOutlined /> : <CaretRightOutlined />} onClick={toggle}>
                {playing ? 'Пауза' : 'Воспроизвести'}
              </Button>
              <Button aria-label="Следующий кадр" icon={<StepForwardOutlined />} disabled={index >= frames.length - 1} onClick={() => step(1)} />
              <Button title="Сменить скорость воспроизведения" onClick={() => setSpeed(speed >= 16 ? 1 : speed * 2)}>
                Скорость: ×{speed}
              </Button>
              <Button
                icon={<ExpandOutlined />}
                onClick={() => {
                  if (document.fullscreenElement) void document.exitFullscreen();
                  else void stage.current?.requestFullscreen?.();
                }}
              >
                На весь экран
              </Button>
              <Muted>← → кадр, пробел — пуск и пауза</Muted>
            </div>
          </div>
        )}
      </Stack>
    </SideSheet>
  );
}

/** The recorded viewings, newest first. */
function Recordings({ version, opened, onOpen }: { version: number; opened?: string; onOpen: (recording: Row) => void }) {
  const [search, setSearch] = useState('');
  const searched = useDebounced(search.trim(), 300);
  const data = useLoader<Row>(
    () =>
      api<Row>('/control/recordings' + query({ q: searched })).catch((error: unknown) => {
        // A server process older than the console: recordings are not there yet.
        if (error instanceof ApiError && error.status === 404) throw new Error('Сервер ещё не умеет записывать трансляции: перезапустите его (start.cmd) и обновите страницу');
        throw error;
      }),
    [searched, version],
    15,
  );
  const items = useMemo(() => (data.data?.items ?? []) as Row[], [data.data]);
  const days = Number(data.data?.keep_days ?? keepDays);

  const columns: Column<Row>[] = [
    {
      key: 'started_at',
      title: 'Начало',
      width: '190px',
      sort: (row) => String(row.started_at),
      render: (row) => (
        <Cell
          primary={formatDateTime(row.started_at)}
          secondary={row.recording ? <ToneBadge tone="danger">идёт запись</ToneBadge> : (recordingEndLabel[row.ended_how] ?? row.ended_how)}
        />
      ),
    },
    { key: 'hostname', title: 'Компьютер', sort: (row) => String(row.hostname), render: (row) => <Cell primary={row.hostname} secondary={row.username || 'никто не вошёл'} /> },
    { key: 'started_by', title: 'Кто записал и почему', render: (row) => <Cell primary={row.started_by} secondary={row.reason} truncate /> },
    {
      key: 'seconds',
      title: 'Длительность',
      width: '160px',
      sort: (row) => Number(row.seconds),
      render: (row) => <Cell primary={span(Number(row.seconds) * 1000)} secondary={`кадров ${formatNumber(Number(row.frames))} · ${formatBytes(Number(row.bytes))}`} />,
    },
    {
      key: 'expires_at',
      title: 'Хранится до',
      width: '140px',
      sort: (row) => String(row.expires_at),
      render: (row) => {
        const left = Math.ceil((Date.parse(String(row.expires_at)) - Date.now()) / 86_400_000);
        return <Cell primary={said(calendarDay, row.expires_at)} secondary={Number.isNaN(left) ? undefined : `ещё ${Math.max(left, 0)} дн.`} />;
      },
    },
    {
      key: 'open',
      title: '',
      width: '130px',
      render: (row) => (
        <Button size="small" icon={<PlayCircleOutlined />} onClick={() => onOpen(row)}>
          Смотреть
        </Button>
      ),
    },
  ];

  return (
    <>
      <ErrorBar message={data.error} onRetry={data.reload} />
      {(data.data || !data.error) && (
        <Panel flush lead={<Search value={search} onChange={setSearch} placeholder="Компьютер, пользователь, кто записал или основание" />}>
          {!data.data ? (
            <Busy />
          ) : (
            <DataTable
              label="Записи трансляций"
              columns={columns}
              rows={items}
              rowKey={(row) => String(row.id)}
              activeKey={opened}
              onOpen={onOpen}
              empty={
                search.trim() ? (
                  <EmptyState
                    icon={<VideoCameraOutlined />}
                    title={`Ничего не найдено по «${search.trim()}»`}
                    hint="Поиск идёт по имени компьютера, пользователю, тому, кто записал, и основанию."
                    action={
                      <Button size="small" onClick={() => setSearch('')}>
                        Сбросить поиск
                      </Button>
                    }
                  />
                ) : (
                  <EmptyState icon={<VideoCameraOutlined />} title="Записей пока нет" hint="Запись включается кнопкой «Записать видео» во время трансляции экрана." />
                )
              }
            />
          )}
        </Panel>
      )}
      {data.data?.limited && <Muted>Показаны последние 200 записей: найдите нужную поиском.</Muted>}
      <Muted>Записи хранятся {days} дней от начала записи, затем удаляются автоматически. Каждое открытие записи сохраняется в журнале аудита.</Muted>
    </>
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
  const [tab, setTab] = useState('computers');
  const [opened, setOpened] = useState<Row | null>(null);
  // Grows when a recording starts or ends: the list of recordings is asked for again.
  const [version, setVersion] = useState(0);
  // The server closes the recording with the viewing, a moment after the page has ended it.
  const recordingsChanged = (later = 0) => window.setTimeout(() => setVersion((now) => now + 1), later);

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

  const stop = (recorded: boolean) => {
    if (watching) endViewing(watching.view_id);
    setWatching(null);
    if (recorded) {
      notify(`Просмотр остановлен, запись сохранена: она во вкладке «Записи» и хранится ${keepDays} дней`, 'success');
      recordingsChanged(600);
    }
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
      recordingsChanged();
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
      description="Экран компьютера в реальном времени: включите контроль у компьютера — откроется трансляция. Трансляцию можно записать."
      actions={
        <RefreshButton
          onClick={() => {
            recordingsChanged();
            return data.reload();
          }}
        />
      }
    >
      <Stack>
        {watching && (
          <LiveScreen
            key={watching.view_id}
            watching={watching}
            onStop={stop}
            onRecorded={() => recordingsChanged()}
            onEnded={(recorded) => {
              setWatching(null);
              notify(
                'Просмотр завершён на сервере: компьютер сняли с контроля, сервер перезапустили или страница долго не отвечала' +
                  (recorded ? '. Записанное до этого сохранено во вкладке «Записи»' : ''),
                'warning',
              );
              recordingsChanged();
              void data.reload();
            }}
          />
        )}
        <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(String(chosen.value))}>
          <Tab value="computers">Компьютеры</Tab>
          <Tab value="recordings">Записи</Tab>
        </TabList>
        {tab === 'recordings' && <Recordings version={version} opened={opened ? String(opened.id) : undefined} onOpen={setOpened} />}
        {tab === 'computers' && <ErrorBar message={data.error} onRetry={data.reload} />}
        {tab === 'computers' && (data.data || !data.error) && (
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
        {tab === 'computers' && data.data?.limited && <Muted>Показаны первые 2000 компьютеров по имени: найдите нужный поиском.</Muted>}
        {tab === 'computers' && Number(data.data?.unregistered ?? 0) > 0 && (
          <Muted>Компьютеров с отозванной регистрацией: {data.data?.unregistered}. Они не показаны здесь — см. «Устройства».</Muted>
        )}
      </Stack>
      {dialog && <ReasonDialog endpoint={dialog.endpoint} putUnder={dialog.putUnder} onClose={() => setDialog(null)} onStarted={start} onChanged={() => void data.reload()} />}
      {opened && <RecordingPlayer key={String(opened.id)} recording={opened} onClose={() => setOpened(null)} />}
    </Page>
  );
}
