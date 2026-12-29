import { Scene, Fact } from '../components/Scene';
import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Icon } from '../components/icons';
import { ApiError, api, fileUrl, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, type Loader } from '../services/hooks';
import {
  eventSubject,
  eventTypeName,
  formatBytes,
  formatDateTime,
  formatNumber,
  incidentStatusLabel,
  watchActivityLabel,
  watchBasisLabel,
  watchHistoryLabel,
  watchStatusLabel,
  watchStatusTone,
  watchTriggerLabel,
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
  FilterSelect,
  Filters,
  FormGrid,
  Input,
  KeyValues,
  Link,
  Modal,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  QuickFilters,
  RefreshButton,
  Scrubber,
  Search,
  SectionTitle,
  Select,
  SideSheet,
  Stack,
  StatusBadge,
  Tab,
  TabList,
  Textarea,
  Timeline,
  ToneBadge,
  rowStep,
  useFormStyles,
  type Column,
  type SheetStepper,
} from '../components/ui';
import { PlaceWatchDialog } from './watch-place';
import { locale, tr } from '../services/i18n';

const isOver = (order: Row) => ['ended', 'expired', 'rejected', 'cancelled'].includes(order.status);
const subjectOf = (order: Row) => [order.username || tr("любой пользователь"), order.hostname || tr("любой компьютер")].join(' · ');
const daysLeft = (iso: string) => Math.max(0, Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000));

const clock = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const hourName = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', timeZoneName: 'shortOffset' });
const stamp = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dayName = new Intl.DateTimeFormat(locale, { weekday: 'short', day: 'numeric', month: 'long' });
const timeOf = (iso: string) => clock.format(new Date(iso));
const localDay = (date: Date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
const oneHour = 60 * 60 * 1000;

/* ------------------------------------------------------------------ the viewer of recordings */

interface Moment {
  at: string;
  time: number;
  hostname: string;
  process: string;
  title: string;
  trigger: string;
  frames: Row[];
}

interface Mark {
  key: string;
  index: number;
  kind: 'incident' | 'match' | 'event';
  time: string;
  label: string;
  /** Whether a picture was taken around that moment; otherwise the mark is listed but not put on the scale. */
  recorded: boolean;
}

/** A picture counts as "of that moment" when it was taken within two minutes of it. */
const nearness = 120000;

/** Where a viewer takes its pictures from: an order of special control or a session on a server. */
export interface PictureSource {
  /** Identifies the recording; a change starts the viewer over. */
  id: string;
  /** Timeline address without the query string. */
  timeline: string;
  /** Address of one picture without the query string. */
  picture: (frameId: string) => string;
  /** Caption of the total count of pictures. */
  totalLabel: string;
  total?: number;
  framePages?: boolean;
  hourlySnapshots?: boolean;
}

/**
 * Screen pictures on a scale of time, with what the rules saw meanwhile. All monitors of a moment stand side
 * by side; the marks above the scale are events and incidents and lead to their moment.
 */
export function Viewer({ source, access, onExpired }: { source: PictureSource; access: string; onExpired: () => void }) {
  const [day, setDay] = useState('');
  const [hour, setHour] = useState('');
  const [hourlyOnly, setHourlyOnly] = useState(false);
  const [pages, setPages] = useState<{ from: string; to: string; cursors: string[] }>();
  const dayStart = day ? Date.parse(day + 'T00:00:00') : 0;
  const dayEnd = day ? new Date(dayStart).setHours(24, 0, 0, 0) : 0;
  const hours = Array.from({ length: Math.ceil((dayEnd - dayStart) / oneHour) }, (_, index) => new Date(dayStart + index * oneHour));
  const frameCursor = pages?.cursors.at(-1);
  const requestKey = JSON.stringify([source.id, access, day, hour, hourlyOnly, pages?.from, pages?.to, frameCursor]);
  const expired = useRef(onExpired);
  expired.current = onExpired;
  const data = useLoader<Row>(async (signal) => {
    const start = hour ? Date.parse(hour) : dayStart;
    const end = hour ? Math.min(start + oneHour, dayEnd) : dayEnd;
    try {
      const answer = await api<Row>(source.timeline + query({
        access,
        from: pages?.from ?? (day ? new Date(start).toISOString() : undefined),
        to: pages?.to ?? (day ? new Date(end).toISOString() : undefined),
        frame_cursor: frameCursor,
        trigger: hourlyOnly ? 'hourly' : undefined,
      }), 'GET', undefined, { signal });
      return { ...answer, requestKey, sourceId: source.id };
    } catch (problem) {
      // The half hour of the stated reason is over: the reason is asked again.
      if (problem instanceof ApiError && problem.status === 403) expired.current();
      throw problem;
    }
  }, [requestKey]);
  const timeline = data.data?.requestKey === requestKey ? data.data : undefined;
  const sourceData = data.data?.sourceId === source.id ? data.data : undefined;
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(2);
  const [ready, setReady] = useState(-1);
  const [missing, setMissing] = useState(-1);
  const stage = useRef<HTMLDivElement>(null);

  const moments = useMemo<Moment[]>(() => {
    const byMoment = new Map<string, Moment>();
    for (const frame of (timeline?.frames ?? []) as Row[]) {
      const key = JSON.stringify([frame.captured_at, frame.hostname, frame.trigger]);
      const moment = byMoment.get(key);
      if (moment) moment.frames.push(frame);
      else byMoment.set(key, { at: frame.captured_at, time: Date.parse(frame.captured_at), hostname: frame.hostname, process: frame.process, title: frame.window_title, trigger: frame.trigger, frames: [frame] });
    }
    return [...byMoment.values()];
  }, [timeline]);

  // Index of the first picture taken at or after a moment.
  const indexAt = useMemo(() => {
    return (iso: string) => {
      const time = Date.parse(iso);
      let low = 0;
      let high = Math.max(moments.length - 1, 0);
      while (low < high) {
        const middle = (low + high) >> 1;
        if (moments[middle].time < time) low = middle + 1;
        else high = middle;
      }
      return low;
    };
  }, [moments]);

  const marks = useMemo<Mark[]>(() => {
    if (!timeline || !moments.length) return [];
    // The picture closest to a moment, and whether it is close enough to show that moment.
    const place = (iso: string) => {
      const time = Date.parse(iso);
      const after = indexAt(iso);
      const index = after > 0 && time - moments[after - 1].time < Math.abs(moments[after].time - time) ? after - 1 : after;
      return { index, recorded: Math.abs(moments[index].time - time) <= nearness };
    };
    const incidents: Mark[] = (timeline.incidents as Row[]).map((incident) => ({
      key: 'i' + incident.id,
      kind: 'incident',
      time: incident.created_at,
      label: tr("Инцидент {0}: {1}", incident.number, incident.title),
      ...place(incident.created_at),
    }));
    const events: Mark[] = (timeline.events as Row[]).map((event) => ({
      key: 'e' + event.id,
      kind: event.matches?.length ? 'match' : 'event',
      time: event.occurred_at,
      label: `${eventTypeName(event.event_type)} · ${eventSubject(event.details, event.event_type)}`,
      ...place(event.occurred_at),
    }));
    return [...incidents, ...events].sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
  }, [timeline, moments, indexAt]);

  const days = useMemo(() => {
    const first = sourceData?.first as string | null | undefined;
    const last = sourceData?.last as string | null | undefined;
    if (!first || !last) return [];
    const out: string[] = [];
    const start = new Date(first);
    start.setHours(0, 0, 0, 0);
    const cursor = new Date(last);
    cursor.setHours(0, 0, 0, 0);
    while (cursor >= start && out.length < 62) {
      out.push(localDay(cursor));
      cursor.setDate(cursor.getDate() - 1);
    }
    return out;
  }, [sourceData?.first, sourceData?.last]);

  // Another period or page starts from its first picture.
  useEffect(() => {
    setIndex(0);
    setPlaying(false);
    setReady(-1);
    setMissing(-1);
  }, [requestKey]);

  const position = Math.min(index, Math.max(moments.length - 1, 0));
  const current = moments[position];
  const jump = (next: number) => setIndex(Math.max(0, Math.min(next, moments.length - 1)));

  // Playback waits for the picture on screen: a slow link slows the film down instead of skipping it.
  useEffect(() => {
    if (!playing || (ready !== position && missing !== position)) return;
    if (position >= moments.length - 1) {
      setPlaying(false);
      return;
    }
    const timer = window.setTimeout(() => setIndex(position + 1), 1000 / speed);
    return () => window.clearTimeout(timer);
  }, [playing, ready, missing, position, speed, moments.length]);

  const onKey = (event: KeyboardEvent<HTMLDivElement>) => {
    const target = event.target as HTMLElement;
    if (['INPUT', 'TEXTAREA', 'BUTTON'].includes(target.tagName) || target.closest('[role="combobox"]')) return;
    if (event.key === 'ArrowRight') jump(position + 1);
    else if (event.key === 'ArrowLeft') jump(position - 1);
    else if (event.key === ' ') setPlaying((now) => !now);
    else return;
    event.preventDefault();
  };

  const activity = (timeline?.activity ?? []) as Row[];
  const nextCursor = timeline?.next_frame_cursor as string | undefined;
  const pageNumber = (pages?.cursors.length ?? 0) + 1;
  return (
    <div className="dlp-viewer" ref={stage} tabIndex={0} onKeyDown={onKey} role="group" aria-label={tr("Просмотр записей экрана")}>
      <ErrorBar message={data.error} onRetry={data.reload} />
      <div className="dlp-viewer-bar">
        <span className="dlp-viewer-days">
          <Filters>
            <FilterSelect
              aria-label={tr("Период записи")}
              emphasize={false}
              value={day}
              onChange={(_, chosen) => {
                setDay(chosen.value);
                setHour('');
                setPages(undefined);
              }}
            >
              <option value="">{tr("Последние сутки записи")}</option>
              {days.map((value) => (
                <option key={value} value={value}>
                  {dayName.format(new Date(value + 'T00:00:00'))}
                </option>
              ))}
            </FilterSelect>
            {source.framePages && day && (
              <FilterSelect aria-label={tr("Час записи")} emphasize={false} value={hour} onChange={(_, chosen) => {
                setHour(chosen.value);
                setPages(undefined);
              }}>
                <option value="">{tr("Весь день")}</option>
                {hours.map((value) => (
                  <option key={value.toISOString()} value={value.toISOString()}>{hourName.format(value)}</option>
                ))}
              </FilterSelect>
            )}
            {source.hourlySnapshots && (
              <Checkbox label={tr("Только часовые снимки")} checked={hourlyOnly} onChange={(_, chosen) => {
                setHourlyOnly(chosen.checked);
                setPages(undefined);
              }} />
            )}
            <Muted>
              {source.totalLabel}: {formatNumber(Number(sourceData?.total ?? source.total ?? 0))}
            </Muted>
          </Filters>
        </span>
        <Button
          icon={<Icon name="fullscreen" />}
          onClick={() => {
            if (document.fullscreenElement) void document.exitFullscreen();
            else void stage.current?.requestFullscreen?.();
          }}
        >
          
          {tr("На весь экран")}
        </Button>
      </div>
      {(nextCursor || pages) && (
        <Actions>
          <Button disabled={pageNumber === 1 || data.loading} onClick={() => setPages((current) => current && { ...current, cursors: current.cursors.slice(0, -1) })}>
            {tr("Предыдущая часть")}
          </Button>
          <Muted>{tr("Часть {0}", pageNumber)}</Muted>
          <Button disabled={!nextCursor || data.loading} onClick={() => {
            if (!nextCursor || !timeline) return;
            setPages({ from: timeline.from, to: timeline.to, cursors: [...(pages?.cursors ?? []), nextCursor] });
          }}>
            {tr("Следующая часть")}
          </Button>
        </Actions>
      )}
      {timeline?.truncated && !nextCursor && <Note intent="warning">{tr("За этот период снимков больше, чем помещается в один просмотр. Показаны первые")} {formatNumber(moments.length)} {tr("моментов — выберите отдельный день.")}</Note>}
      {!timeline && !data.error && <Busy />}
      {timeline && !current && <EmptyState title={tr("За этот период снимков нет")} />}
      {current && (
        <>
          <div className="dlp-viewer-stage">
            {current.frames.map((frame, monitor) => (
              <img
                key={monitor}
                src={fileUrl(source.picture(frame.id) + query({ access }))}
                alt={tr("Снимок экрана {0}{1}", stamp.format(new Date(current.at)), current.frames.length > 1 ? `, монитор ${Number(frame.monitor) + 1}` : '')}
                onLoad={monitor === 0 ? () => setReady(position) : undefined}
                onError={
                  monitor === 0
                    ? () => {
                        setMissing(position);
                        // Tells an expired viewing (the reason is asked again) from a picture that is gone.
                        void data.reload();
                      }
                    : undefined
                }
              />
            ))}
          </div>
          {missing === position && <Note intent="warning">{tr("Снимок недоступен: файл записи отсутствует или повреждён.")}</Note>}
          <div className="dlp-viewer-caption">
            <b>{stamp.format(new Date(current.at))}</b>
            <span>
              {current.process || tr("программа не определена")}
              {current.title ? ' — ' + current.title : ''}
            </span>
            <Muted>
              {current.hostname} · {watchTriggerLabel[current.trigger] ?? current.trigger}
              {current.frames.length > 1 ? tr(" · мониторов: {0}", current.frames.length) : ''}
            </Muted>
          </div>
          <div className="dlp-viewer-scale">
            <div className="dlp-viewer-marks">
              {marks
                .filter((mark) => mark.recorded)
                .map((mark) => (
                  <button
                    key={mark.key}
                    type="button"
                    className={'is-' + mark.kind}
                    style={{ left: moments.length > 1 ? `${(mark.index / (moments.length - 1)) * 100}%` : '0' }}
                    title={`${timeOf(mark.time)} · ${mark.label}`}
                    aria-label={`${timeOf(mark.time)} · ${mark.label}`}
                    onClick={() => jump(mark.index)}
                  />
                ))}
            </div>
            <Scrubber label={tr("Положение в записи")} value={position} max={moments.length - 1} text={stamp.format(new Date(current.at))} onChange={jump} />
            <div className="dlp-viewer-ends">
              <span>{timeOf(moments[0].at)}</span>
              <span>
                
                {tr("Снимок")} {position + 1} {tr("из")} {moments.length}
              </span>
              <span>{timeOf(moments[moments.length - 1].at)}</span>
            </div>
          </div>
          <div className="dlp-viewer-controls">
            <Button aria-label={tr("Предыдущий снимок")} icon={<Icon name="skip_previous" />} disabled={position === 0} onClick={() => jump(position - 1)} />
            <Button appearance="primary" icon={playing ? <Icon name="pause" /> : <Icon name="play_arrow" />} onClick={() => setPlaying(!playing)}>
              {playing ? tr("Пауза") : tr("Воспроизвести")}
            </Button>
            <Button aria-label={tr("Следующий снимок")} icon={<Icon name="skip_next" />} disabled={position >= moments.length - 1} onClick={() => jump(position + 1)} />
            <Button title={tr("Сменить скорость воспроизведения")} onClick={() => setSpeed(speed >= 8 ? 1 : speed * 2)}>
              
              {tr("Скорость:")} {speed} {tr("в секунду")}
            </Button>
            <Muted>{tr("← → листать, пробел — пуск и пауза")}</Muted>
          </div>
          <div className="dlp-viewer-lists">
            <div>
              <SectionTitle>{tr("События и инциденты (")}{marks.length})</SectionTitle>
              {marks.length ? (
                <ul className="dlp-viewer-list" aria-label={tr("События и инциденты за период")}>
                  {marks.map((mark) => (
                    <li key={mark.key}>
                      <button type="button" className={mark.recorded && mark.index === position ? 'is-current' : undefined} onClick={() => jump(mark.index)}>
                        <Mono>{timeOf(mark.time)}</Mono>
                        <span>
                          {mark.label}
                          {!mark.recorded && <Muted> {tr("· записи в этот момент нет")}</Muted>}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <Muted>{tr("За этот период правила ничего не зафиксировали.")}</Muted>
              )}
            </div>
            <div>
              <SectionTitle>{tr("Программы и окна (")}{activity.length})</SectionTitle>
              {activity.length ? (
                <ul className="dlp-viewer-list" aria-label={tr("Журнал программ и окон")}>
                  {activity.map((entry, row) => (
                    <li key={row}>
                      <button type="button" onClick={() => jump(indexAt(entry.at))}>
                        <Mono>{timeOf(entry.at)}</Mono>
                        <span>
                          {['app', 'window'].includes(entry.kind) ? [entry.process, entry.title].filter(Boolean).join(' — ') : (watchActivityLabel[entry.kind] ?? entry.kind)}
                          {entry.kind === 'paused' && entry.process ? ` (${entry.process})` : ''}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <Muted>{tr("Журнал за этот период пуст.")}</Muted>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

/** Recordings of an order: nothing is shown until the officer states why they are opened. */
function Recordings({ order }: { order: Row }) {
  const form = useFormStyles();
  const { notify } = useApp();
  const [access, setAccess] = useState('');
  const [busy, setBusy] = useState(false);
  if (order.purged_at) return <EmptyState title={tr("Записи удалены")} hint={tr("Срок хранения истёк: записи удалены {0}. Запись в реестре сохраняется.", formatDateTime(order.purged_at))} />;
  if (!order.frames) {
    return (
      <EmptyState
        title={tr("Записей пока нет")}
        hint={order.status === 'active' ? tr("Агент присылает снимки, пока контролируемый пользователь работает в сеансе. Убедитесь, что на компьютере установлен агент с записью экрана.") : tr("По этой постановке запись не велась.")}
      />
    );
  }
  if (access) {
    return (
      <Stack>
        <Viewer
          source={{
            id: order.id,
            timeline: `/watch/orders/${order.id}/timeline`,
            picture: (frame) => '/watch/frames/' + frame,
            totalLabel: tr("Всего снимков по постановке"),
            total: order.frames,
            framePages: true,
            hourlySnapshots: order.hourly_snapshots,
          }}
          access={access}
          onExpired={() => {
            setAccess('');
            notify(tr("Время просмотра истекло. Укажите основание ещё раз."), 'warning');
          }}
        />
        <ShadowCopies orderId={order.id} access={access} />
      </Stack>
    );
  }
  return (
    <form
      className={form}
      onSubmit={async (event) => {
        event.preventDefault();
        setBusy(true);
        try {
          const opened = await api<Row>(`/watch/orders/${order.id}/access`, 'POST', { reason: formValues(event.currentTarget).reason });
          setAccess(String(opened.access_id));
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
    >
      <Scene art="secure">
        <Note intent="warning" title={tr("Просмотр записей экрана фиксируется")}>

          {tr("Укажите, зачем вы открываете записи. Ваше имя, основание и число просмотренных снимков попадут в журнал просмотров и в журнал аудита. Доступ действует 30 минут.")}
        </Note>
        <Field label={tr("Основание просмотра")} required>
          <Textarea name="reason" required minLength={10} maxLength={1000} placeholder={tr("Например: проверка обстоятельств инцидента по поручению руководителя службы ИБ")} />
        </Field>
        <div>
          <Button appearance="primary" type="submit" icon={<Icon name="visibility" />} disabled={busy}>

            {tr("Открыть записи")}
          </Button>
        </div>
      </Scene>
    </form>
  );
}

/** WT-04: copies of the files that left by a removable medium or to a site while the order was in force. */
function ShadowCopies({ orderId, access }: { orderId: string; access: string }) {
  const copies = useLoader<Row[]>(() => api(`/watch/orders/${orderId}/shadow-copies` + query({ access })), [orderId, access]);
  const columns: Column<Row>[] = [
    { key: 'file', title: tr("Файл"), render: (c) => <Cell primary={c.filename} secondary={`${formatDateTime(c.at)} · ${c.hostname}`} truncate /> },
    {
      key: 'where',
      title: tr("Куда"),
      render: (c) => <Cell primary={c.channel === 'usb' ? tr("Съёмный носитель") : tr("Сайт")} secondary={c.destination} />,
      width: '220px',
    },
    {
      key: 'size',
      title: tr("Размер"),
      render: (c) => <Cell primary={formatBytes(c.size)} secondary={c.truncated ? tr("сохранено начало: {0}", formatBytes(c.stored)) : undefined} />,
      width: '150px',
    },
    {
      key: 'open',
      title: '',
      render: (c) => (
        <Button size="small" icon={<Icon name="download" />} onClick={() => window.open(fileUrl(`/watch/shadow-copies/${c.id}` + query({ access })), '_blank')}>
          
          {tr("Скачать")}
        </Button>
      ),
      width: '130px',
    },
  ];
  return (
    <Panel title={tr("Копии файлов, ушедших на носители и сайты")} count={copies.data?.length} flush>
      <ErrorBar message={copies.error} onRetry={copies.reload} />
      <DataTable
        label={tr("Копии файлов")}
        columns={columns}
        rows={copies.data ?? []}
        rowKey={(c) => c.id}
        loading={copies.loading && !copies.data}
        empty={<EmptyState title={tr("Копий нет")} hint={tr("Файлы, записанные на флешку или отправленные на сайт под этой постановкой, появятся здесь. Скачивание записывается в аудит.")} />}
      />
    </Panel>
  );
}

function AccessLog({ orderId }: { orderId: string }) {
  const log = useLoader<Row[]>(() => api(`/watch/orders/${orderId}/access-log`), [orderId]);
  const columns: Column<Row>[] = [
    { key: 'viewer', title: tr("Кто открывал"), render: (entry) => <Cell primary={entry.viewer} secondary={formatDateTime(entry.opened_at)} />, width: '200px' },
    { key: 'reason', title: tr("Основание"), render: (entry) => entry.reason },
    { key: 'frames', title: tr("Снимков просмотрено"), render: (entry) => formatNumber(entry.frames_viewed), width: '170px' },
  ];
  return (
    <Stack>
      <ErrorBar message={log.error} onRetry={log.reload} />
      <DataTable
        label={tr("Журнал просмотров записей")}
        columns={columns}
        rows={log.data ?? []}
        rowKey={(row) => row.id}
        loading={log.loading}
        empty={<EmptyState title={tr("Записи никто не открывал")} hint={tr("Каждое открытие записей с основанием появится здесь.")} />}
      />
    </Stack>
  );
}

/* ------------------------------------------------------------------ the card of an order */

function OrderSheet({ orderId, onClose, onChanged, step }: { orderId: string; onClose: () => void; onChanged: () => void; step?: SheetStepper }) {
  const form = useFormStyles();
  const { can, notify, refreshCounters } = useApp();
  const order = useLoader<Row>(() => api('/watch/orders/' + orderId), [orderId], 15);
  const incidents = useLoader<Row[]>(() => (can('watch') && can('read') ? api('/incidents') : Promise.resolve([])), []);
  const [tab, setTab] = useState('order');
  const [dialog, setDialog] = useState<'' | 'end' | 'extend' | 'incident'>('');
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState(false);
  const data = order.data?.id === orderId ? order.data : undefined;

  useEffect(() => {
    setTab('order');
    setComment('');
  }, [orderId]);

  const act = async (work: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await work();
      setDialog('');
      await order.reload();
      onChanged();
      refreshCounters();
      notify(done, 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const decide = (approve: boolean) => {
    if (comment.trim().length < 5) {
      notify(tr("Напишите основание решения — не короче пяти знаков"), 'warning');
      return;
    }
    void act(() => api(`/watch/orders/${orderId}/decision`, 'POST', { approve, comment }), approve ? tr("Постановка утверждена: особый контроль действует") : tr("Постановка отклонена"));
  };

  return (
    <SideSheet title={data ? `${data.number} · ${subjectOf(data)}` : tr("Постановка")} size="large" onClose={onClose} step={step}>
      <ErrorBar message={order.error} onRetry={order.reload} />
      {!data && !order.error && <Busy />}
      {data && (
        <Stack>
          <div className="dlp-sheet-head">
            <Actions>
              <StatusBadge value={data.status} labels={watchStatusLabel} tones={watchStatusTone} />
              {data.expiring && <ToneBadge tone="warning">{tr("Осталось")} {daysLeft(data.expires_at)} {tr("дн.")}</ToneBadge>}
            </Actions>
            {can('watch') && (
              <Actions>
                {data.status === 'active' && <Button onClick={() => setDialog('extend')}>{tr("Продлить…")}</Button>}
                {!isOver(data) && (
                  <Button appearance={data.status === 'active' ? 'danger' : 'secondary'} onClick={() => setDialog('end')}>
                    {data.status === 'active' ? tr("Снять досрочно…") : tr("Отозвать…")}
                  </Button>
                )}
              </Actions>
            )}
          </div>
          <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(chosen.value)}>
            <Tab value="order">{tr("Постановка")}</Tab>
            {can('recordings') && <Tab value="recordings">{tr("Записи экрана")}</Tab>}
            <Tab value="log">{tr("Журнал просмотров")}</Tab>
          </TabList>
          {tab === 'order' && (
            <Stack>
              {data.status === 'pending' &&
                (can('watch_approve') ? (
                  <div className={form}>
                    <Note intent="warning" title={tr("Нужно ваше решение")}>
                      
                      {tr("Постановка подана до того, как постановки стали вступать в силу сразу (")}{data.requested_by}{tr("). Проверьте основание и срок: после утверждения агент начнёт запись экрана пользователя.")}
                    </Note>
                    <Field label={tr("Основание решения")} required>
                      <Textarea value={comment} onChange={(_, typed) => setComment(typed.value)} maxLength={1000} placeholder={tr("Что проверено и почему решение такое")} />
                    </Field>
                    <Actions>
                      <Button appearance="primary" disabled={busy} onClick={() => decide(true)}>
                        
                        {tr("Утвердить")}
                      </Button>
                      <Button disabled={busy} onClick={() => decide(false)}>
                        
                        {tr("Отклонить")}
                      </Button>
                    </Actions>
                  </div>
                ) : (
                  <Note>{tr("Постановка ждёт решения администратора.")}</Note>
                ))}
              <KeyValues
                // What has not happened yet (a decision, an end) is left out instead of shown as a dash.
                items={(
                  [
                  [tr("Пользователь"), data.username || tr("любой пользователь компьютера")],
                  [tr("Компьютер"), data.hostname ? `${data.hostname}${data.department ? ' · ' + data.department : ''}` : tr("любой, где работает пользователь")],
                  [tr("Основание"), watchBasisLabel[data.basis] ?? data.basis],
                  [tr("Обоснование"), data.reason],
                  [
                    tr("Инцидент"),
                    data.incident_id ? (
                      <Link key="incident" href={'#/incidents?open=' + data.incident_id}>
                        {data.incident_number} · {incidentStatusLabel[data.incident_status] ?? data.incident_status}
                      </Link>
                    ) : (
                      ''
                    ),
                  ],
                  [tr("Срок"), tr("{0} дн.", data.days)],
                  [tr("Запись экрана"), data.interval_seconds === 1 ? tr("Непрерывная видеозапись") : tr("{0} с", data.interval_seconds)],
                  [tr("Часовые снимки"), data.hourly_snapshots ? tr("Включены") : ''],
                  [tr("Подал"), `${data.requested_by} · ${formatDateTime(data.requested_at)}`],
                  [tr("Решение"), data.approver ? `${data.approver} · ${formatDateTime(data.decided_at)} · ${data.decision_comment}` : ''],
                  [tr("Действует"), data.starts_at ? `${formatDateTime(data.starts_at)} — ${formatDateTime(data.expires_at)}` : ''],
                  [tr("Завершён"), data.ended_at ? `${formatDateTime(data.ended_at)} · ${data.ended_by === 'system' ? tr("автоматически") : data.ended_by} · ${data.outcome}` : ''],
                  [tr("Записи"), data.purged_at ? tr("удалены {0}", formatDateTime(data.purged_at)) : data.starts_at ? tr("{0} снимков", formatNumber(data.frames)) : ''],
                  ] as Array<[string, ReactNode]>
                ).filter(([, value]) => value !== '')}
              />
              {can('watch') && data.status !== 'pending' && data.status !== 'rejected' && data.status !== 'cancelled' && (
                <div>
                  <Button onClick={() => setDialog('incident')}>{data.incident_id ? tr("Сменить инцидент…") : tr("Привязать инцидент…")}</Button>{' '}
                  <Caption1>{tr("Записи постановки, привязанной к подтверждённому инциденту, хранятся вместе с ним.")}</Caption1>
                </div>
              )}
              <SectionTitle>{tr("История")}</SectionTitle>
              <Timeline
                items={(data.history as Row[]).map((entry, row) => ({
                  key: String(row),
                  title: watchHistoryLabel[entry.action] ?? entry.action,
                  meta: `${formatDateTime(entry.at)} · ${entry.actor === 'system' ? tr("система") : entry.actor}`,
                  body: <Caption1>{entry.comment}</Caption1>,
                }))}
              />
            </Stack>
          )}
          {tab === 'recordings' && <Recordings order={data} />}
          {tab === 'log' && <AccessLog orderId={data.id} />}
        </Stack>
      )}
      {data && dialog === 'end' && (
        <Modal
          title={data.status === 'active' ? tr("Снять особый контроль {0}", data.number) : tr("Отозвать постановку {0}", data.number)}
          onClose={() => setDialog('')}
          onSubmit={(target) =>
            void act(() => api(`/watch/orders/${orderId}/end`, 'POST', { outcome: formValues(target).outcome }), data.status === 'active' ? tr("Особый контроль снят") : tr("Постановка отозвана"))
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {data.status === 'active' ? tr("Снять контроль") : tr("Отозвать")}
            </Button>
          }
        >
          <Stack>
            {data.status === 'active' && <Note>{tr("Агент прекратит запись при следующем обращении к серверу. Записи хранятся ещё 30 дней, если постановка не привязана к подтверждённому инциденту.")}</Note>}
            <Field label={data.status === 'active' ? tr("Итог") : tr("Причина")} required>
              <Textarea name="outcome" required minLength={5} maxLength={2000} placeholder={data.status === 'active' ? tr("Что установлено проверкой") : tr("Почему постановка отзывается")} />
            </Field>
          </Stack>
        </Modal>
      )}
      {data && dialog === 'incident' && (
        <Modal
          title={tr("Инцидент постановки")}
          onClose={() => setDialog('')}
          onSubmit={(target) => void act(() => api(`/watch/orders/${orderId}/incident`, 'POST', { incident_id: formValues(target).incident_id }), tr("Инцидент привязан к постановке"))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Привязать")}
            </Button>
          }
        >
          <Field label={tr("Инцидент")} required>
            <Select name="incident_id" required defaultValue={data.incident_id ?? ''} key={incidents.data?.length ?? 0}>
              <option value="">{tr("Выберите инцидент")}</option>
              {(incidents.data ?? []).map((incident) => (
                <option key={incident.id} value={incident.id}>
                  {incident.number} · {incident.title} · {incident.hostname}
                </option>
              ))}
            </Select>
          </Field>
        </Modal>
      )}
      {data && dialog === 'extend' && (
        <PlaceWatchDialog
          extend={data}
          onClose={() => setDialog('')}
          onSaved={() => {
            onChanged();
            refreshCounters();
          }}
        />
      )}
    </SideSheet>
  );
}

/* ------------------------------------------------------------------ the register and the settings */

const orderColumns: Column<Row>[] = [
  {
    key: 'subject',
    title: tr("Кого контролируют"),
    render: (order) => <Cell primary={subjectOf(order)} secondary={`${order.number} · ${watchBasisLabel[order.basis] ?? order.basis}`} />,
    sort: (order) => subjectOf(order),
  },
  {
    key: 'status',
    title: tr("Состояние"),
    render: (order) => <StatusBadge value={order.status} labels={watchStatusLabel} tones={watchStatusTone} />,
    sort: (order) => order.status,
    width: '180px',
  },
  {
    key: 'term',
    title: tr("Срок"),
    render: (order) =>
      order.status === 'active' ? (
        <Cell primary={tr("до ") + formatDateTime(order.expires_at, true)} secondary={tr("осталось {0} дн.", daysLeft(order.expires_at))} />
      ) : order.status === 'pending' ? (
        tr("{0} дн.", order.days)
      ) : order.ended_at ? (
        <Cell primary={formatDateTime(order.ended_at, true)} secondary={tr("{0} дн.", order.days)} />
      ) : (
        tr("{0} дн.", order.days)
      ),
    sort: (order) => order.expires_at || order.requested_at,
    width: '190px',
  },
  {
    key: 'officers',
    title: tr("Подал и утвердил"),
    render: (order) => <Cell primary={order.requested_by} secondary={order.approver ? (order.status === 'rejected' ? tr("отклонил ") : tr("утвердил ")) + order.approver : tr("решения нет")} />,
    sort: (order) => order.requested_by,
    width: '190px',
  },
  {
    key: 'frames',
    title: tr("Записи"),
    render: (order) => (order.purged_at ? <Muted>{tr("удалены")}</Muted> : order.frames ? formatNumber(order.frames) : '—'),
    sort: (order) => order.frames,
    width: '110px',
  },
];

function Orders() {
  const { can, refreshCounters } = useApp();
  const [params] = useState(routeParams);
  const [search, setSearch] = useState('');
  const [view, setView] = useState(params.get('open') || params.get('view') === 'all' ? 'all' : 'current');
  const [open, setOpen] = useState(params.get('open') ?? '');
  const [place, setPlace] = useState(false);
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/watch/orders' + query({ q })), [q], 60);
  const views = useMemo(() => {
    const all = list.data ?? [];
    return {
      current: all.filter((item) => !isOver(item)),
      mine: all.filter((item) => item.status === 'pending'),
      over: all.filter(isOver),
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
      <Scene art="secure">
        <Fact icon="lock">{tr("Особый контроль")}</Fact>
        <QuickFilters
          label={tr("Вид реестра")}
          value={view}
          onChange={setView}
          options={[
            { value: 'current', label: tr("Текущие"), count: views.current.length },
            ...(can('watch_approve') ? [{ value: 'mine', label: tr("Ждут решения"), count: views.mine.length }] : []),
            { value: 'over', label: tr("Завершённые"), count: views.over.length },
            { value: 'all', label: tr("Все"), count: views.all.length },
          ]}
        />
      </Scene>
      <Panel
        flush
        actions={
          <Filters>
            <Search placeholder={tr("Пользователь, компьютер или номер")} value={search} onChange={setSearch} />
            <RefreshButton onClick={reload} />
            {can('watch') && (
              <Button appearance="primary" icon={<Icon name="add" />} onClick={() => setPlace(true)}>
                
                {tr("Поставить под контроль")}
              </Button>
            )}
          </Filters>
        }
      >
        <DataTable
          label={tr("Реестр особого контроля")}
          columns={orderColumns}
          rows={views[view] ?? views.all}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          empty={
            <EmptyState
              title={list.data?.length ? tr("В этом виде постановок нет") : tr("Под особым контролем никого нет")}
              hint={list.data?.length ? tr("Выберите другой вид реестра.") : tr("Постановку вводит администратор с основанием и сроком до 30 дней; она действует сразу.")}
            />
          }
        />
      </Panel>
      {open && <OrderSheet orderId={open} onClose={() => setOpen('')} onChanged={() => void reload()} step={() => rowStep(order.current, (row) => row.id === open, (row) => setOpen(row.id))} />}
      {place && (
        <PlaceWatchDialog
          onClose={() => setPlace(false)}
          onSaved={(created) => {
            void reload();
            setView('current');
            setOpen(created.id);
          }}
        />
      )}
    </Stack>
  );
}

const lines = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);

function Rules({ rules }: { rules: Loader<Row> }) {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const [busy, setBusy] = useState(false);
  const data = rules.data;
  const editable = can('watch_approve');
  if (!data) {
    return (
      <>
        <ErrorBar message={rules.error} onRetry={rules.reload} />
        {!rules.error && <Busy />}
      </>
    );
  }
  return (
    <Stack>
      <Panel title={tr("Настройки записи экрана")} description={data.recorded_by ? tr("Изменил {0} · {1}", data.recorded_by, formatDateTime(data.recorded_at)) : tr("Действуют настройки по умолчанию")}>
        <form
          className={form}
          key={data.recorded_at}
          onSubmit={async (event) => {
            event.preventDefault();
            const values = formValues(event.currentTarget);
            setBusy(true);
            try {
              await api('/watch/procedure', 'PUT', {
                interval_seconds: Number(values.interval_seconds),
                show_indicator: 'show_indicator' in values,
                exclusions: { processes: lines(values.processes), titles: lines(values.titles), sites: lines(values.sites) },
              });
              await rules.reload();
              notify(tr("Настройки сохранены"), 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          <FormGrid>
            <Field label={tr("Интервал снимков по умолчанию, секунд")} required hint={tr("От 5 до 300.")}>
              <Input name="interval_seconds" type="number" min={5} max={300} defaultValue={data.interval_seconds} required disabled={!editable} />
            </Field>
          </FormGrid>
          <Checkbox name="show_indicator" label={tr("Показывать пользователю признак записи экрана")} defaultChecked={data.show_indicator} disabled={!editable} />
          <Field label={tr("Программы, которые не записываются")} hint={tr("Имена исполняемых файлов, по одному в строке. Пока такая программа активна, снимки не делаются.")}>
            <Textarea name="processes" defaultValue={(data.exclusions?.processes ?? []).join('\n')} disabled={!editable} placeholder="keepass.exe" />
          </Field>
          <Field label={tr("Слова в заголовке окна, при которых запись приостанавливается")} hint={tr("По одному в строке: например, «интернет-банк».")}>
            <Textarea name="titles" defaultValue={(data.exclusions?.titles ?? []).join('\n')} disabled={!editable} placeholder={tr("интернет-банк")} />
          </Field>
          <Field label={tr("Сайты, на которых запись приостанавливается")} hint={tr("Домены, по одному в строке; поддомены тоже. Какая страница на экране, агенту сообщает расширение браузера DLP.")}>
            <Textarea name="sites" defaultValue={(data.exclusions?.sites ?? []).join('\n')} disabled={!editable} placeholder="homebank.kz" />
          </Field>
          {editable ? (
            <div>
              <Button appearance="primary" type="submit" disabled={busy}>
                
                {tr("Сохранить")}
              </Button>
            </div>
          ) : (
            <Muted>{tr("Настройки меняет администратор.")}</Muted>
          )}
        </form>
      </Panel>
    </Stack>
  );
}

export function WatchPage() {
  const [params] = useState(routeParams);
  const [tab, setTab] = useState(params.get('tab') === 'rules' ? 'rules' : 'orders');
  const rules = useLoader<Row>(() => api('/watch/procedure'), []);
  return (
    <Page title={tr("Особый контроль")} description={tr("Запись экрана пользователя или компьютера на срок до 30 дней.")}>
      <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(chosen.value)}>
        <Tab value="orders">{tr("Постановки")}</Tab>
        <Tab value="rules">{tr("Настройки")}</Tab>
      </TabList>
      {tab === 'orders' && <Orders />}
      {tab === 'rules' && <Rules rules={rules} />}
    </Page>
  );
}
