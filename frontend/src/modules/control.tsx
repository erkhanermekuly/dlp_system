import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Switch } from 'antd';
import { Icon } from '../components/icons';
import { ApiError, api, fileUrl, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader } from '../services/hooks';
import { endpointStatusLabel, endpointStatusTone, formatBytes, formatDateTime, formatNumber, screenRecordingLabel, type Tone } from '../services/labels';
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
import { locale, tr } from '../services/i18n';

/** What the stream of a computer is doing right now, as the server and the agent report it. */
const liveStateLabel: Record<string, string> = {
  streaming: tr("Идёт трансляция"),
  connecting: tr("Подключение к компьютеру…"),
  starting: tr("Агент запускает показ экрана…"),
  agent_offline: tr("Агент не на связи"),
  agent_outdated: tr("Агент этой версии не умеет показывать экран"),
  no_live: tr("Агент не сообщил, что может показывать экран"),
  channel_pending: tr("Агент на связи, канал показа экрана подключается…"),
  locked: tr("Экран заблокирован"),
  paused: tr("Показ приостановлен: открыто окно, исключённое настройками"),
  no_session: tr("Никто не вошёл в Windows на этом компьютере"),
  failed: tr("Агент не смог снять экран"),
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

const activeRecordingLabel: Record<string, string> = {
  ...liveStateLabel,
  streaming: screenRecordingLabel.recording,
  connecting: screenRecordingLabel.waiting,
  starting: screenRecordingLabel.waiting,
  paused: screenRecordingLabel.paused,
  failed: screenRecordingLabel.failed,
};

/** States in which no picture comes for a while: said as what is going on, not as a spinner. */
const liveStateExplained: Record<string, string> = {
  agent_offline: tr("Компьютер выключен или агент не запущен. Трансляция начнётся сама, как только агент выйдет на связь."),
  agent_outdated: tr("Запустите на компьютере агент 0.7.0 или новее — трансляция начнётся сама, как только он выйдет на связь."),
  no_live: tr("Агент, установленный службой, должен работать от имени системы (LocalSystem). Если агент только что обновлён, подождите минуту."),
  locked: tr("Пользователь заблокировал компьютер, или на экране запрос Windows. Картинка появится, когда экран разблокируют."),
  paused: tr("На экране окно, которое по настройкам особого контроля не показывается."),
  no_session: tr("Картинка появится, когда пользователь войдёт в Windows."),
  failed: tr("На компьютере не удалось снять экран. Подробности — в «Событиях» этого компьютера."),
};

const clock = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const moment = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const calendarDay = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit', year: 'numeric' });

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

/** How long a recorded viewing is kept, if the server does not say it (the period is set on «Хранение данных»). */
const keepDays = 180;

/** What a recorded moment without a picture was. */
const recordedStateLabel: Record<string, string> = {
  locked: tr("Экран был заблокирован"),
  paused: tr("На экране было окно, исключённое настройками: оно не показывается и не записывается"),
  no_session: tr("Никто не был в сеансе Windows"),
  failed: tr("Агент не смог снять экран"),
};

/** Why a recording ended. */
const recordingEndLabel: Record<string, string> = {
  stopped: tr("запись остановлена"),
  abandoned: tr("страница просмотра закрылась"),
  unattended: tr("период записи без открытого просмотра истёк"),
  signed_out: tr("записавший вышел из системы"),
  viewer_access_revoked: tr("доступ к контролю отозван"),
  control_off: tr("компьютер сняли с контроля"),
  disabled: tr("компьютер отключили в «Устройствах»"),
  unregistered: tr("регистрацию компьютера отозвали"),
  server_restart: tr("сервер перезапустили во время записи"),
  not_started: tr("просмотр закончился до начала записи"),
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
  if (stale) return tr("есть более новая регистрация с тем же именем: если это тот же компьютер, отзовите эту в «Устройствах»");
  if (row.status === 'disabled') return tr("отключён администратором — включите его в «Устройствах»");
  const offline = row.status === 'offline' || row.status === 'agent_stopped';
  const since = row.last_seen ? tr("не на связи с ") + formatDateTime(row.last_seen, true) : tr("агент ни разу не выходил на связь");
  if (!row.capable) {
    const why = olderThanLive(row.agent_version)
      ? tr("агент {0} не умеет показывать экран — нужен 0.7.0 или новее", row.agent_version)
      : tr("агент не сообщил, что может показывать экран (агент-служба должна работать от имени системы)");
    return offline ? `${since}; ${why}` : why;
  }
  if (offline) return since + tr(" — запустите агент на компьютере");
  return row.agent_ready ? tr("готов к показу экрана") : tr("агент на связи, канал показа экрана подключается");
}

interface Watching {
  view_id: string;
  endpoint_id: string;
  hostname: string;
  username: string;
  /** The recording of a viewing picked up again on return to the page (GET /control, «recording_views»). */
  recording?: Row | null;
}

/** Releases an ordinary view when the page leaves. The server keeps any recording it has started. */
function leaveViewing(id: string) {
  void fetch(`/api/v1/control/views/${id}/end?leave=1`, { method: 'POST', credentials: 'same-origin', keepalive: true }).catch(() => undefined);
}

/** A recording of the viewing on screen; `since` is its start time on the server. */
interface Recording {
  id: string;
  since: number;
}

/** The recording of a viewing as the server describes it. */
function recordingFrom(kept: Row | null | undefined): Recording | null {
  return kept ? { id: String(kept.id), since: Date.parse(String(kept.started_at)) || Date.now() } : null;
}

/**
 * The live picture of one computer. Pictures are asked for one after another: the server answers as soon as the
 * next one arrives, so the picture follows the screen with a delay of about a second. The server keeps a recording
 * after the browser closes and restores its controls when the officer returns.
 */
function LiveScreen({
  watching,
  keep,
  onStop,
  onEnded,
  onRecorded,
  onRecording,
}: {
  watching: Watching;
  /** How many days a recording is kept (the period on the page «Хранение данных»). */
  keep: number;
  onStop: (recorded: boolean) => Promise<void>;
  onEnded: (recorded: boolean) => void;
  onRecorded: () => void;
  onRecording: (on: boolean) => void;
}) {
  const { notify } = useApp();
  const [image, setImage] = useState('');
  const [frame, setFrame] = useState<Row | null>(null);
  const [problem, setProblem] = useState('');
  const [recording, setRecording] = useState<Recording | null>(() => recordingFrom(watching.recording));
  const [switching, setSwitching] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const stage = useRef<HTMLDivElement>(null);
  const ended = useRef(onEnded);
  ended.current = onEnded;
  const recorded = useRef(recording);
  recorded.current = recording;
  const startingRecording = useRef(false);
  const stoppingView = useRef(false);
  // When the recording was last started or stopped here: the answer to a question asked before tells the old state.
  const changed = useRef(0);
  const told = useRef(onRecording);
  told.current = onRecording;
  useEffect(() => told.current(recording !== null || startingRecording.current), [recording]);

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
            setRecording((known) => (!kept ? null : known?.id === kept.id ? known : recordingFrom(kept)));
          }
          if (next.image) setImage('data:image/jpeg;base64,' + next.image);
          // A pause in the stream keeps the last picture; a locked screen or an excluded window hides it.
          else if (!['connecting', 'agent_offline', 'channel_pending', 'agent_outdated', 'no_live'].includes(String(next.state))) setImage('');
          setProblem('');
        } catch (error) {
          if (stopped) break;
          if ((error as ApiError).status === 404) {
            if (!stoppingView.current) ended.current(recorded.current !== null);
            break;
          }
          setProblem((error as Error).message);
          await new Promise((resolve) => window.setTimeout(resolve, 2000));
        }
      }
    })();
    // Give a start request already sent by this tab time to reach the server.
    const onHide = () => {
      if (!recorded.current && !startingRecording.current) leaveViewing(watching.view_id);
    };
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
    if (on) {
      // Leaving before the start response arrives must not stop the viewing on the server.
      startingRecording.current = true;
      told.current(true);
    }
    try {
      if (on) {
        const started = await api<Row>(`/control/views/${watching.view_id}/recording`, 'POST', undefined, { keepalive: true });
        changed.current = performance.now();
        const next = recordingFrom({ id: started.recording_id, started_at: started.started_at });
        recorded.current = next;
        setRecording(next);
      } else {
        await api(`/control/views/${watching.view_id}/recording`, 'DELETE', undefined, { keepalive: true });
        changed.current = performance.now();
        setRecording(null);
        notify(tr("Запись сохранена: она во вкладке «Записи» и хранится {0} дней", keep), 'success');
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
      if (on) {
        startingRecording.current = false;
        told.current(recorded.current !== null);
      }
      setSwitching(false);
    }
  };

  const stop = async () => {
    stoppingView.current = true;
    setSwitching(true);
    try {
      await onStop(recorded.current !== null);
    } finally {
      stoppingView.current = false;
      setSwitching(false);
    }
  };

  const state = String(frame?.state ?? 'connecting');
  return (
    <Panel
      title={`${watching.hostname}${watching.username ? ' · ' + watching.username : ''}`}
      description={
        recording
          ? tr("Трансляция в реальном времени идёт с записью: показанное сохраняется на сервере и хранится {0} дней.", keep) +
            ' ' +
            tr("Запись продолжается после закрытия браузера. Вернитесь в «Контроль», чтобы её остановить.")
          : tr("Трансляция в реальном времени. Пока запись не включена, кадры не сохраняются ни на сервере, ни в браузере.")
      }
      actions={
        <>
          {recording ? (
            <Button icon={<Icon name="stop_circle" />} disabled={switching} onClick={() => void record(false)}>
              
              {tr("Остановить запись")}
            </Button>
          ) : (
            <Button icon={<Icon name="videocam" />} disabled={switching} onClick={() => void record(true)}>
              
              {tr("Записать видео")}
            </Button>
          )}
          <Button
            icon={<Icon name="fullscreen" />}
            onClick={() => {
              if (document.fullscreenElement) void document.exitFullscreen();
              else void stage.current?.requestFullscreen?.();
            }}
          >
            
            {tr("На весь экран")}
          </Button>
          <Button appearance="danger" icon={<Icon name="stop_circle" />} disabled={switching} onClick={() => void stop()}>
            
            {tr("Остановить")}
          </Button>
        </>
      }
    >
      <div className="dlp-viewer" ref={stage}>
        <ErrorBar message={problem} />
        <div className="dlp-viewer-stage dlp-live-stage">
          {image ? (
            <img src={image} alt={tr("Экран компьютера {0}", watching.hostname)} />
          ) : liveStateExplained[state] ? (
            <EmptyState
              icon={<Icon name="desktop_windows" />}
              title={state === 'agent_outdated' && frame?.agent_version ? tr("Агент {0} не умеет показывать экран", frame.agent_version) : (liveStateLabel[state] ?? state)}
              hint={liveStateExplained[state]}
            />
          ) : (
            <Busy label={liveStateLabel[state] ?? tr("Ожидание кадра…")} />
          )}
        </div>
        <div className="dlp-viewer-caption">
          {recording && (
            <span className="dlp-recording">
              <ToneBadge tone="danger">{tr("Запись")} {span(now - recording.since)}</ToneBadge>
            </span>
          )}
          <ToneBadge tone={liveStateTone[state] ?? 'subtle'}>{liveStateLabel[state] ?? state}</ToneBadge>
          {state === 'streaming' && frame?.captured_at && <b>{clock.format(new Date(frame.captured_at))}</b>}
          {state === 'streaming' && (
            <span>
              {frame?.process || tr("программа не определена")}
              {frame?.title ? ' — ' + frame.title : ''}
            </span>
          )}
          {state === 'streaming' && Number(frame?.monitors ?? 0) > 1 && (
            <Muted>
              
              {tr("монитор")} {Number(frame?.monitor ?? 0) + 1} {tr("из")} {frame?.monitors} {tr("— показан тот, где активное окно")}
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
      title={putUnder ? tr("Контроль компьютера {0}", endpoint.hostname) : tr("Смотреть экран {0}", endpoint.hostname)}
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
        <Button appearance="primary" type="submit" icon={<Icon name="visibility" />} disabled={busy}>
          {putUnder ? tr("Включить и смотреть") : tr("Смотреть")}
        </Button>
      }
    >
      <Stack>
        <Field label={tr("Основание")} required hint={tr("Сохраняется в журнале аудита.")}>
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
    <SideSheet title={tr("Запись экрана {0}", recording.hostname)} size="large" onClose={onClose}>
      <Stack>
        <KeyValues
          items={[
            [tr("Компьютер"), `${info.hostname}${info.username ? ' · ' + info.username : ''}`],
            [tr("Записал"), `${info.started_by} · ${formatDateTime(info.started_at)}`],
            [tr("Основание"), info.reason],
            [tr("Длительность"), `${span(Number(info.seconds ?? 0) * 1000)}${info.recording ? tr(" (запись идёт)") : info.ended_how ? ' · ' + (recordingEndLabel[info.ended_how] ?? info.ended_how) : ''}`],
            [tr("Хранится до"), said(calendarDay, info.expires_at)],
          ]}
        />
        {info.recording && (
          <Note
            actions={
              <Button size="small" onClick={() => void data.reload()}>
                
                {tr("Обновить")}
              </Button>
            }
          >
            
            {tr("Запись ещё идёт: показано записанное к моменту открытия.")}
          </Note>
        )}
        <ErrorBar message={data.error} onRetry={data.reload} />
        {!data.data && !data.error && <Busy />}
        {data.data && !frame && (
          <EmptyState
            icon={<Icon name="videocam" />}
            title={tr("В записи нет кадров")}
            hint={tr("Пока шла запись, компьютер не прислал ни одного кадра: агент был не на связи или канал показа экрана не подключился.")}
          />
        )}
        {frame && (
          <div className="dlp-viewer" ref={stage} tabIndex={0} onKeyDown={onKey} role="group" aria-label={tr("Просмотр записи экрана")}>
            <div className="dlp-viewer-stage dlp-record-stage">
              {frame.image ? (
                <img
                  src={pictureUrl(recording.id, seq, access)}
                  alt={tr("Экран {0}, {1}", info.hostname, said(moment, frame.captured_at))}
                  onLoad={() => setLoaded(seq)}
                  onError={failed}
                />
              ) : (
                <EmptyState icon={<Icon name="desktop_windows" />} title={recordedStateLabel[frame.state] ?? liveStateLabel[frame.state] ?? frame.state} />
              )}
            </div>
            {missing === seq && <Note intent="warning">{tr("Кадр недоступен: файл записи отсутствует или повреждён.")}</Note>}
            <div className="dlp-viewer-caption">
              <b>{said(moment, frame.captured_at)}</b>
              {frame.state === 'streaming' && (
                <span>
                  {frame.process || tr("программа не определена")}
                  {frame.title ? ' — ' + frame.title : ''}
                </span>
              )}
              {frame.state === 'streaming' && Number(frame.monitors ?? 0) > 1 && (
                <Muted>
                  
                  {tr("монитор")} {Number(frame.monitor ?? 0) + 1} {tr("из")} {frame.monitors}
                </Muted>
              )}
            </div>
            <div className="dlp-viewer-scale">
              <Scrubber
                label={tr("Положение в записи")}
                value={Math.round(position / 100)}
                max={Math.ceil(length / 100)}
                text={tr("{0} из {1}", span(position), span(length))}
                onChange={(value) => setPosition(Math.min(length, value * 100))}
              />
              <div className="dlp-viewer-ends">
                <span>{span(position)}</span>
                <span>
                  
                  {tr("Кадр")} {index + 1} {tr("из")} {frames.length}
                </span>
                <span>{span(length)}</span>
              </div>
            </div>
            <div className="dlp-viewer-controls">
              <Button aria-label={tr("В начало")} icon={<Icon name="first_page" />} onClick={() => setPosition(0)} />
              <Button aria-label={tr("Предыдущий кадр")} icon={<Icon name="skip_previous" />} disabled={index === 0} onClick={() => step(-1)} />
              <Button appearance="primary" icon={playing ? <Icon name="pause" /> : <Icon name="play_arrow" />} onClick={toggle}>
                {playing ? tr("Пауза") : tr("Воспроизвести")}
              </Button>
              <Button aria-label={tr("Следующий кадр")} icon={<Icon name="skip_next" />} disabled={index >= frames.length - 1} onClick={() => step(1)} />
              <Button title={tr("Сменить скорость воспроизведения")} onClick={() => setSpeed(speed >= 16 ? 1 : speed * 2)}>
                
                {tr("Скорость: ×")}{speed}
              </Button>
              <Button
                icon={<Icon name="fullscreen" />}
                onClick={() => {
                  if (document.fullscreenElement) void document.exitFullscreen();
                  else void stage.current?.requestFullscreen?.();
                }}
              >
                
                {tr("На весь экран")}
              </Button>
              <Muted>{tr("← → кадр, пробел — пуск и пауза")}</Muted>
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
        if (error instanceof ApiError && error.status === 404) throw new Error(tr("Сервер ещё не умеет записывать трансляции: перезапустите его (start.cmd) и обновите страницу"));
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
      title: tr("Начало"),
      width: '190px',
      sort: (row) => String(row.started_at),
      render: (row) => (
        <Cell
          primary={formatDateTime(row.started_at)}
          secondary={row.recording ? <ToneBadge tone="danger">{tr("идёт запись")}</ToneBadge> : (recordingEndLabel[row.ended_how] ?? row.ended_how)}
        />
      ),
    },
    { key: 'hostname', title: tr("Компьютер"), sort: (row) => String(row.hostname), render: (row) => <Cell primary={row.hostname} secondary={row.username || tr("никто не вошёл")} /> },
    { key: 'started_by', title: tr("Кто записал и почему"), render: (row) => <Cell primary={row.started_by} secondary={row.reason} truncate /> },
    {
      key: 'seconds',
      title: tr("Длительность"),
      width: '160px',
      sort: (row) => Number(row.seconds),
      render: (row) => <Cell primary={span(Number(row.seconds) * 1000)} secondary={tr("кадров {0} · {1}", formatNumber(Number(row.frames)), formatBytes(Number(row.bytes)))} />,
    },
    {
      key: 'expires_at',
      title: tr("Хранится до"),
      width: '140px',
      sort: (row) => String(row.expires_at),
      render: (row) => {
        const left = Math.ceil((Date.parse(String(row.expires_at)) - Date.now()) / 86_400_000);
        return <Cell primary={said(calendarDay, row.expires_at)} secondary={Number.isNaN(left) ? undefined : tr("ещё {0} дн.", Math.max(left, 0))} />;
      },
    },
    {
      key: 'open',
      title: '',
      width: '150px',
      render: (row) => (
        <Button size="small" icon={<Icon name="play_circle" />} onClick={() => onOpen(row)}>
          
          {tr("Смотреть")}
        </Button>
      ),
    },
  ];

  return (
    <>
      <ErrorBar message={data.error} onRetry={data.reload} />
      {(data.data || !data.error) && (
        <Panel flush lead={<Search value={search} onChange={setSearch} placeholder={tr("Компьютер, пользователь, кто записал или основание")} />}>
          {!data.data ? (
            <Busy />
          ) : (
            <DataTable
              label={tr("Записи трансляций")}
              columns={columns}
              rows={items}
              rowKey={(row) => String(row.id)}
              activeKey={opened}
              onOpen={onOpen}
              empty={
                search.trim() ? (
                  <EmptyState
                    icon={<Icon name="videocam" />}
                    title={tr("Ничего не найдено по «{0}»", search.trim())}
                    hint={tr("Поиск идёт по имени компьютера, пользователю, тому, кто записал, и основанию.")}
                    action={
                      <Button size="small" onClick={() => setSearch('')}>
                        
                        {tr("Сбросить поиск")}
                      </Button>
                    }
                  />
                ) : (
                  <EmptyState icon={<Icon name="videocam" />} title={tr("Записей пока нет")} hint={tr("Запись включается кнопкой «Записать видео» во время трансляции экрана.")} />
                )
              }
            />
          )}
        </Panel>
      )}
      {data.data?.limited && <Muted>{tr("Показаны последние 200 записей: найдите нужную поиском.")}</Muted>}
      <Muted>{tr("Записи хранятся")} {days} {tr("дней от начала записи, затем удаляются автоматически. Каждое открытие записи сохраняется в журнале аудита.")}</Muted>
    </>
  );
}

export function ControlPage() {
  const { can, navigate, notify } = useApp();
  const [search, setSearch] = useState('');
  // The server searches all registered computers; the list in the page narrows at once while the answer comes.
  const searched = useDebounced(search.trim(), 300);
  const data = useLoader<Row>(
    () =>
      api<Row>('/control' + query({ q: searched })).catch((error: unknown) => {
        // A server process older than the console: the section is not there yet.
        if (error instanceof ApiError && error.status === 404) throw new Error(tr("Сервер ещё не знает раздел «Контроль»: перезапустите его (start.cmd) и обновите страницу"));
        throw error;
      }),
    [searched],
    10,
  );
  const [dialog, setDialog] = useState<{ endpoint: Row; putUnder: boolean } | null>(null);
  const [watching, setWatching] = useState<Watching | null>(null);
  const current = useRef<Watching | null>(null);
  current.current = watching;
  // «Хранение данных» opens the recordings directly (control?tab=recordings).
  const [params] = useState(routeParams);
  const [tab, setTab] = useState(params.get('tab') === 'recordings' ? 'recordings' : 'computers');
  const [opened, setOpened] = useState<Row | null>(null);
  // Grows when a recording starts or ends: the list of recordings is asked for again.
  const [version, setVersion] = useState(0);
  const recordingsChanged = () => setVersion((now) => now + 1);
  // Whether the viewing on screen is being recorded: such a viewing is not ended by leaving the page.
  const recordingNow = useRef(false);
  // How long recordings are kept: set on the page «Хранение данных».
  const keep = Number(data.data?.keep_days ?? keepDays);

  // Leaving the page releases ordinary viewing. A recording can be resumed after opening the console again.
  useEffect(
    () => () => {
      if (current.current && !recordingNow.current) leaveViewing(current.current.view_id);
    },
    [],
  );

  // The officer's viewings being recorded, which go on behind other pages: by computer.
  const recordedViews = useMemo(() => {
    const found = new Map<string, Watching>();
    for (const item of (data.data?.recording_views ?? []) as Row[]) {
      found.set(String(item.endpoint_id), {
        view_id: String(item.view_id),
        endpoint_id: String(item.endpoint_id),
        hostname: String(item.hostname ?? ''),
        username: String(item.username ?? ''),
        recording: item.recording as Row,
      });
    }
    return found;
  }, [data.data]);

  // Back on the page while a recording goes on: it is shown again at once, with «Остановить запись».
  const resumed = useRef(false);
  useEffect(() => {
    if (resumed.current || !data.data) return;
    resumed.current = true;
    const going = [...recordedViews.values()];
    if (going.length && !current.current) {
      recordingNow.current = true;
      setWatching(going[0]);
      notify(
        going.length > 1
          ? tr("Идут записи экранов: {0}. Показана запись {1}, остальные — кнопка «Идёт запись» в списке", going.map((item) => item.hostname).join(', '), going[0].hostname)
          : tr("Запись экрана {0} продолжается", going[0].hostname),
        'info',
      );
    }
  }, [data.data, recordedViews, notify]);

  const stop = async (recorded: boolean) => {
    if (!watching) return;
    try {
      await api(`/control/views/${watching.view_id}/end`, 'POST', undefined, { keepalive: true });
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 404) {
        notify((error as Error).message, 'error');
        return;
      }
    }
    if (current.current?.view_id === watching.view_id) {
      recordingNow.current = false;
      setWatching(null);
    }
    if (recorded) {
      notify(tr("Просмотр остановлен, запись сохранена: она во вкладке «Записи» и хранится {0} дней", keep), 'success');
      recordingsChanged();
    }
    void data.reload();
  };

  const start = (next: Watching) => {
    // Another computer is shown: a viewing being recorded goes on behind (its button in the list brings it back).
    if (watching && watching.view_id !== next.view_id) {
      if (recordingNow.current) notify(tr("Запись экрана {0} продолжается: вернуться к ней — кнопка «Идёт запись» в списке", watching.hostname), 'info');
      else leaveViewing(watching.view_id);
    }
    recordingNow.current = Boolean(next.recording);
    setWatching(next);
    void data.reload();
  };

  const takeOff = async (endpoint: Row) => {
    try {
      await api(`/control/endpoints/${endpoint.id}`, 'DELETE');
      if (watching?.endpoint_id === endpoint.id) {
        recordingNow.current = false;
        setWatching(null);
      }
      notify(tr("{0} снят с контроля", endpoint.hostname), 'success');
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
    { key: 'hostname', title: tr("Компьютер"), sort: (row) => String(row.hostname), render: (row) => <Cell primary={row.hostname} secondary={[row.department, row.ip].filter(Boolean).join(' · ') || undefined} /> },
    { key: 'username', title: tr("Пользователь"), sort: (row) => String(row.username ?? ''), render: (row) => row.username || <Muted>{tr("никто не вошёл")}</Muted> },
    {
      key: 'status',
      title: tr("Связь"),
      render: (row) => (
        <Cell
          primary={<ToneBadge tone={endpointStatusTone[row.status] ?? 'subtle'}>{endpointStatusLabel[row.status] ?? row.status}</ToneBadge>}
          secondary={readiness(row, stale.has(String(row.id)))}
        />
      ),
    },
    {
      key: 'controlled',
      title: tr("Контроль"),
      width: '120px',
      sort: (row) => Number(row.controlled),
      render: (row) => (
        <Switch
          checked={Boolean(row.controlled)}
          disabled={!row.controlled && row.status === 'disabled'}
          aria-label={tr("Контроль {0}", row.hostname)}
          onChange={(on) => (on ? setDialog({ endpoint: row, putUnder: true }) : void takeOff(row))}
        />
      ),
    },
    {
      key: 'recording',
      title: tr("Запись экрана"),
      width: '180px',
      render: (row) => {
        if (!row.recording && !recordedViews.has(String(row.id))) return <Muted>—</Muted>;
        const state = String(row.recording_state ?? '');
        return <ToneBadge tone={state === 'streaming' ? 'danger' : liveStateTone[state] ?? 'informative'}>{activeRecordingLabel[state] ?? screenRecordingLabel.waiting}</ToneBadge>;
      },
    },
    {
      key: 'watch',
      title: '',
      width: '150px',
      render: (row) => {
        if (!row.controlled) return null;
        const going = recordedViews.get(String(row.id));
        // A recording of this computer goes on behind: the button brings it back, no new viewing is started.
        if (going && watching?.view_id !== going.view_id) {
          return (
            <Button size="small" appearance="danger" icon={<Icon name="videocam" />} onClick={() => start(going)}>
              {tr("Идёт запись")}
            </Button>
          );
        }
        return (
          <Button
            size="small"
            appearance={watching?.endpoint_id === row.id ? 'primary' : 'secondary'}
            icon={<Icon name="visibility" />}
            disabled={row.status === 'disabled' || stale.has(String(row.id))}
            onClick={() => setDialog({ endpoint: row, putUnder: false })}
          >
            {watching?.endpoint_id === row.id ? tr("Смотрите") : tr("Смотреть")}
          </Button>
        );
      },
    },
  ];

  return (
    <Page
      title={tr("Контроль")}
      description={tr("Экран компьютера в реальном времени: включите контроль у компьютера — откроется трансляция. Трансляцию можно записать.")}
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
            keep={keep}
            onStop={stop}
            onRecorded={() => {
              recordingsChanged();
              void data.reload();
            }}
            onRecording={(on) => {
              if (current.current?.view_id === watching.view_id) recordingNow.current = on;
            }}
            onEnded={(recorded) => {
              recordingNow.current = false;
              setWatching(null);
              notify(
                tr("Просмотр завершён на сервере: компьютер сняли с контроля, сервер перезапустили или страница долго не отвечала") +
                  (recorded ? tr(". Записанное до этого сохранено во вкладке «Записи»") : ''),
                'warning',
              );
              recordingsChanged();
              void data.reload();
            }}
          />
        )}
        <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(String(chosen.value))}>
          <Tab value="computers">{tr("Компьютеры")}</Tab>
          <Tab value="recordings">{tr("Записи")}</Tab>
        </TabList>
        {tab === 'recordings' && <Recordings version={version} opened={opened ? String(opened.id) : undefined} onOpen={setOpened} />}
        {tab === 'computers' && <ErrorBar message={data.error} onRetry={data.reload} />}
        {tab === 'computers' && (data.data || !data.error) && (
          <Panel flush lead={<Search value={search} onChange={setSearch} placeholder={tr("Компьютер, пользователь, подразделение или адрес")} />}>
            {!data.data ? (
              <Busy />
            ) : (
              <DataTable
                label={tr("Компьютеры")}
                columns={columns}
                rows={shown}
                rowKey={(row) => String(row.id)}
                activeKey={watching?.endpoint_id}
                empty={
                  search.trim() ? (
                    <EmptyState
                      icon={<Icon name="desktop_windows" />}
                      title={tr("Ничего не найдено по «{0}»", search.trim())}
                      hint={tr("Поиск идёт по имени компьютера, пользователю, подразделению и адресу.")}
                      action={
                        <Button size="small" onClick={() => setSearch('')}>
                          
                          {tr("Сбросить поиск")}
                        </Button>
                      }
                    />
                  ) : (
                    <EmptyState
                      icon={<Icon name="desktop_windows" />}
                      title={tr("Компьютеров нет")}
                      hint={tr("Здесь появятся компьютеры, на которых агент зарегистрирован токеном из «Устройств».")}
                      action={can('devices') && (
                        <Button appearance="primary" onClick={() => navigate('endpoints?enroll=1')}>
                          {tr("Подключить устройство")}
                        </Button>
                      )}
                    />
                  )
                }
              />
            )}
          </Panel>
        )}
        {tab === 'computers' && data.data?.limited && <Muted>{tr("Показаны первые 2000 компьютеров по имени: найдите нужный поиском.")}</Muted>}
        {tab === 'computers' && Number(data.data?.unregistered ?? 0) > 0 && (
          <Muted>{tr("Компьютеров с отозванной регистрацией:")} {data.data?.unregistered}{tr(". Они не показаны здесь — см. «Устройства».")}</Muted>
        )}
      </Stack>
      {dialog && <ReasonDialog endpoint={dialog.endpoint} putUnder={dialog.putUnder} onClose={() => setDialog(null)} onStarted={start} onChanged={() => void data.reload()} />}
      {opened && <RecordingPlayer key={String(opened.id)} recording={opened} onClose={() => setOpened(null)} />}
    </Page>
  );
}
