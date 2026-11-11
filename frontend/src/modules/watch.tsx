import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { CaretRightOutlined, ExpandOutlined, EyeOutlined, PauseOutlined, PlusOutlined, StepBackwardOutlined, StepForwardOutlined } from '@ant-design/icons';
import { ApiError, api, fileUrl, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, type Loader } from '../services/hooks';
import {
  eventSubject,
  eventTypeName,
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

const isOver = (order: Row) => ['ended', 'expired', 'rejected', 'cancelled'].includes(order.status);
const subjectOf = (order: Row) => [order.username || 'любой пользователь', order.hostname || 'любой компьютер'].join(' · ');
const daysLeft = (iso: string) => Math.max(0, Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000));

const clock = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const stamp = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dayName = new Intl.DateTimeFormat('ru-RU', { weekday: 'short', day: 'numeric', month: 'long' });
const timeOf = (iso: string) => clock.format(new Date(iso));
const localDay = (date: Date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;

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
}

/**
 * Screen pictures on a scale of time, with what the rules saw meanwhile. All monitors of a moment stand side
 * by side; the marks above the scale are events and incidents and lead to their moment.
 */
export function Viewer({ source, access, onExpired }: { source: PictureSource; access: string; onExpired: () => void }) {
  const [day, setDay] = useState('');
  const expired = useRef(onExpired);
  expired.current = onExpired;
  const data = useLoader<Row>(async () => {
    const start = day ? new Date(day + 'T00:00:00') : null;
    const span = start ? { from: start.toISOString(), to: new Date(start.getFullYear(), start.getMonth(), start.getDate() + 1).toISOString() } : {};
    try {
      return await api<Row>(source.timeline + query({ access, ...span }));
    } catch (problem) {
      // The half hour of the stated reason is over: the reason is asked again.
      if (problem instanceof ApiError && problem.status === 403) expired.current();
      throw problem;
    }
  }, [source.id, access, day]);
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(2);
  const [ready, setReady] = useState(-1);
  const [missing, setMissing] = useState(-1);
  const stage = useRef<HTMLDivElement>(null);

  const moments = useMemo<Moment[]>(() => {
    const out: Moment[] = [];
    for (const frame of (data.data?.frames ?? []) as Row[]) {
      const last = out[out.length - 1];
      if (last && last.at === frame.captured_at && last.hostname === frame.hostname) last.frames.push(frame);
      else out.push({ at: frame.captured_at, time: Date.parse(frame.captured_at), hostname: frame.hostname, process: frame.process, title: frame.window_title, trigger: frame.trigger, frames: [frame] });
    }
    return out;
  }, [data.data]);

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
    if (!data.data || !moments.length) return [];
    // The picture closest to a moment, and whether it is close enough to show that moment.
    const place = (iso: string) => {
      const time = Date.parse(iso);
      const after = indexAt(iso);
      const index = after > 0 && time - moments[after - 1].time < Math.abs(moments[after].time - time) ? after - 1 : after;
      return { index, recorded: Math.abs(moments[index].time - time) <= nearness };
    };
    const incidents: Mark[] = (data.data.incidents as Row[]).map((incident) => ({
      key: 'i' + incident.id,
      kind: 'incident',
      time: incident.created_at,
      label: `Инцидент ${incident.number}: ${incident.title}`,
      ...place(incident.created_at),
    }));
    const events: Mark[] = (data.data.events as Row[]).map((event) => ({
      key: 'e' + event.id,
      kind: event.matches?.length ? 'match' : 'event',
      time: event.occurred_at,
      label: `${eventTypeName(event.event_type)} · ${eventSubject(event.details)}`,
      ...place(event.occurred_at),
    }));
    return [...incidents, ...events].sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
  }, [data.data, moments, indexAt]);

  const days = useMemo(() => {
    const first = data.data?.first as string | null | undefined;
    const last = data.data?.last as string | null | undefined;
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
  }, [data.data?.first, data.data?.last]);

  // Another day starts from its first picture.
  useEffect(() => {
    setIndex(0);
    setPlaying(false);
    setReady(-1);
    setMissing(-1);
  }, [source.id, day]);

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

  const activity = (data.data?.activity ?? []) as Row[];
  return (
    <div className="dlp-viewer" ref={stage} tabIndex={0} onKeyDown={onKey} role="group" aria-label="Просмотр записей экрана">
      <ErrorBar message={data.error} onRetry={data.reload} />
      <div className="dlp-viewer-bar">
        <span className="dlp-viewer-days">
          <Filters>
            <FilterSelect aria-label="Период записи" emphasize={false} value={day} onChange={(_, chosen) => setDay(chosen.value)}>
              <option value="">Последние сутки записи</option>
              {days.map((value) => (
                <option key={value} value={value}>
                  {dayName.format(new Date(value + 'T00:00:00'))}
                </option>
              ))}
            </FilterSelect>
            <Muted>
              {source.totalLabel}: {formatNumber(Number(data.data?.total ?? source.total ?? 0))}
            </Muted>
          </Filters>
        </span>
        <Button
          icon={<ExpandOutlined />}
          onClick={() => {
            if (document.fullscreenElement) void document.exitFullscreen();
            else void stage.current?.requestFullscreen?.();
          }}
        >
          На весь экран
        </Button>
      </div>
      {data.data?.truncated && <Note intent="warning">За этот период снимков больше, чем помещается в один просмотр. Показаны первые {formatNumber(moments.length)} моментов — выберите отдельный день.</Note>}
      {!data.data && !data.error && <Busy />}
      {data.data && !current && <EmptyState title="За этот период снимков нет" hint="Выберите другой день: запись ведётся только пока пользователь работает в сеансе." />}
      {current && (
        <>
          <div className="dlp-viewer-stage">
            {current.frames.map((frame, monitor) => (
              <img
                key={monitor}
                src={fileUrl(source.picture(frame.id) + query({ access }))}
                alt={`Снимок экрана ${stamp.format(new Date(current.at))}${current.frames.length > 1 ? `, монитор ${Number(frame.monitor) + 1}` : ''}`}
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
          {missing === position && <Note intent="warning">Снимок недоступен: файл записи отсутствует или повреждён.</Note>}
          <div className="dlp-viewer-caption">
            <b>{stamp.format(new Date(current.at))}</b>
            <span>
              {current.process || 'программа не определена'}
              {current.title ? ' — ' + current.title : ''}
            </span>
            <Muted>
              {current.hostname} · {watchTriggerLabel[current.trigger] ?? current.trigger}
              {current.frames.length > 1 ? ` · мониторов: ${current.frames.length}` : ''}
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
            <Scrubber label="Положение в записи" value={position} max={moments.length - 1} text={stamp.format(new Date(current.at))} onChange={jump} />
            <div className="dlp-viewer-ends">
              <span>{timeOf(moments[0].at)}</span>
              <span>
                Снимок {position + 1} из {moments.length}
              </span>
              <span>{timeOf(moments[moments.length - 1].at)}</span>
            </div>
          </div>
          <div className="dlp-viewer-controls">
            <Button aria-label="Предыдущий снимок" icon={<StepBackwardOutlined />} disabled={position === 0} onClick={() => jump(position - 1)} />
            <Button appearance="primary" icon={playing ? <PauseOutlined /> : <CaretRightOutlined />} onClick={() => setPlaying(!playing)}>
              {playing ? 'Пауза' : 'Воспроизвести'}
            </Button>
            <Button aria-label="Следующий снимок" icon={<StepForwardOutlined />} disabled={position >= moments.length - 1} onClick={() => jump(position + 1)} />
            <Button title="Сменить скорость воспроизведения" onClick={() => setSpeed(speed >= 8 ? 1 : speed * 2)}>
              Скорость: {speed} в секунду
            </Button>
            <Muted>← → листать, пробел — пуск и пауза</Muted>
          </div>
          <div className="dlp-viewer-lists">
            <div>
              <SectionTitle>События и инциденты ({marks.length})</SectionTitle>
              {marks.length ? (
                <ul className="dlp-viewer-list" aria-label="События и инциденты за период">
                  {marks.map((mark) => (
                    <li key={mark.key}>
                      <button type="button" className={mark.recorded && mark.index === position ? 'is-current' : undefined} onClick={() => jump(mark.index)}>
                        <Mono>{timeOf(mark.time)}</Mono>
                        <span>
                          {mark.label}
                          {!mark.recorded && <Muted> · записи в этот момент нет</Muted>}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <Muted>За этот период правила ничего не зафиксировали.</Muted>
              )}
            </div>
            <div>
              <SectionTitle>Программы и окна ({activity.length})</SectionTitle>
              {activity.length ? (
                <ul className="dlp-viewer-list" aria-label="Журнал программ и окон">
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
                <Muted>Журнал за этот период пуст.</Muted>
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
  if (order.purged_at) return <EmptyState title="Записи удалены" hint={`Срок хранения истёк: записи удалены ${formatDateTime(order.purged_at)}. Запись в реестре сохраняется.`} />;
  if (!order.frames) {
    return (
      <EmptyState
        title="Записей пока нет"
        hint={order.status === 'active' ? 'Агент присылает снимки, пока контролируемый пользователь работает в сеансе. Убедитесь, что на компьютере установлен агент с записью экрана.' : 'По этой постановке запись не велась.'}
      />
    );
  }
  if (access) {
    return (
      <Viewer
        source={{ id: order.id, timeline: `/watch/orders/${order.id}/timeline`, picture: (frame) => '/watch/frames/' + frame, totalLabel: 'Всего снимков по постановке', total: order.frames }}
        access={access}
        onExpired={() => {
          setAccess('');
          notify('Время просмотра истекло. Укажите основание ещё раз.', 'warning');
        }}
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
          const opened = await api<Row>(`/watch/orders/${order.id}/access`, 'POST', { reason: formValues(event.currentTarget).reason });
          setAccess(String(opened.access_id));
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
    >
      <Note intent="warning" title="Просмотр записей экрана фиксируется">
        Укажите, зачем вы открываете записи. Ваше имя, основание и число просмотренных снимков попадут в журнал просмотров и в журнал аудита. Доступ действует 30 минут.
      </Note>
      <Field label="Основание просмотра" required>
        <Textarea name="reason" required minLength={10} maxLength={1000} placeholder="Например: проверка обстоятельств инцидента по поручению руководителя службы ИБ" />
      </Field>
      <div>
        <Button appearance="primary" type="submit" icon={<EyeOutlined />} disabled={busy}>
          Открыть записи
        </Button>
      </div>
    </form>
  );
}

function AccessLog({ orderId }: { orderId: string }) {
  const log = useLoader<Row[]>(() => api(`/watch/orders/${orderId}/access-log`), [orderId]);
  const columns: Column<Row>[] = [
    { key: 'viewer', title: 'Кто открывал', render: (entry) => <Cell primary={entry.viewer} secondary={formatDateTime(entry.opened_at)} />, width: '200px' },
    { key: 'reason', title: 'Основание', render: (entry) => entry.reason },
    { key: 'frames', title: 'Снимков просмотрено', render: (entry) => formatNumber(entry.frames_viewed), width: '170px' },
  ];
  return (
    <Stack>
      <ErrorBar message={log.error} onRetry={log.reload} />
      <DataTable
        label="Журнал просмотров записей"
        columns={columns}
        rows={log.data ?? []}
        rowKey={(row) => row.id}
        loading={log.loading}
        empty={<EmptyState title="Записи никто не открывал" hint="Каждое открытие записей с основанием появится здесь." />}
      />
    </Stack>
  );
}

/* ------------------------------------------------------------------ the card of an order */

function OrderSheet({ orderId, onClose, onChanged, step }: { orderId: string; onClose: () => void; onChanged: () => void; step?: SheetStepper }) {
  const form = useFormStyles();
  const { can, me, notify, refreshCounters } = useApp();
  const order = useLoader<Row>(() => api('/watch/orders/' + orderId), [orderId]);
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
      notify('Напишите основание решения — не короче пяти знаков', 'warning');
      return;
    }
    void act(() => api(`/watch/orders/${orderId}/decision`, 'POST', { approve, comment }), approve ? 'Постановка утверждена: особый контроль действует' : 'Постановка отклонена');
  };

  const own = data?.requested_by === me.username;
  return (
    <SideSheet title={data ? `${data.number} · ${subjectOf(data)}` : 'Постановка'} size="large" onClose={onClose} step={step}>
      <ErrorBar message={order.error} onRetry={order.reload} />
      {!data && !order.error && <Busy />}
      {data && (
        <Stack>
          <div className="dlp-sheet-head">
            <Actions>
              <StatusBadge value={data.status} labels={watchStatusLabel} tones={watchStatusTone} />
              {data.expiring && <ToneBadge tone="warning">Осталось {daysLeft(data.expires_at)} дн.</ToneBadge>}
            </Actions>
            {can('watch') && (
              <Actions>
                {data.status === 'active' && <Button onClick={() => setDialog('extend')}>Продлить…</Button>}
                {!isOver(data) && (
                  <Button appearance={data.status === 'active' ? 'danger' : 'secondary'} onClick={() => setDialog('end')}>
                    {data.status === 'active' ? 'Снять досрочно…' : 'Отозвать…'}
                  </Button>
                )}
              </Actions>
            )}
          </div>
          <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(chosen.value)}>
            <Tab value="order">Постановка</Tab>
            {can('recordings') && <Tab value="recordings">Записи экрана</Tab>}
            <Tab value="log">Журнал просмотров</Tab>
          </TabList>
          {tab === 'order' && (
            <Stack>
              {data.status === 'pending' &&
                (can('watch_approve') && !own ? (
                  <div className={form}>
                    <Note intent="warning" title="Нужно ваше решение">
                      Постановку подал {data.requested_by}. Проверьте основание и срок: после утверждения агент начнёт запись экрана пользователя.
                    </Note>
                    <Field label="Основание решения" required>
                      <Textarea value={comment} onChange={(_, typed) => setComment(typed.value)} maxLength={1000} placeholder="Что проверено и почему решение такое" />
                    </Field>
                    <Actions>
                      <Button appearance="primary" disabled={busy} onClick={() => decide(true)}>
                        Утвердить
                      </Button>
                      <Button disabled={busy} onClick={() => decide(false)}>
                        Отклонить
                      </Button>
                    </Actions>
                  </div>
                ) : (
                  <Note>{own ? 'Постановка ждёт решения другого сотрудника с правом утверждения. Утвердить собственную постановку нельзя.' : 'Постановка ждёт решения сотрудника с правом утверждения.'}</Note>
                ))}
              <KeyValues
                // What has not happened yet (a decision, an end) is left out instead of shown as a dash.
                items={(
                  [
                  ['Пользователь', data.username || 'любой пользователь компьютера'],
                  ['Компьютер', data.hostname ? `${data.hostname}${data.department ? ' · ' + data.department : ''}` : 'любой, где работает пользователь'],
                  ['Основание', watchBasisLabel[data.basis] ?? data.basis],
                  ['Обоснование', data.reason],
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
                  ['Срок', `${data.days} дн.`],
                  ['Интервал снимков', `${data.interval_seconds} с`],
                  ['Подал', `${data.requested_by} · ${formatDateTime(data.requested_at)}`],
                  ['Решение', data.approver ? `${data.approver} · ${formatDateTime(data.decided_at)} · ${data.decision_comment}` : ''],
                  ['Действует', data.starts_at ? `${formatDateTime(data.starts_at)} — ${formatDateTime(data.expires_at)}` : ''],
                  ['Завершён', data.ended_at ? `${formatDateTime(data.ended_at)} · ${data.ended_by === 'system' ? 'автоматически' : data.ended_by} · ${data.outcome}` : ''],
                  ['Записи', data.purged_at ? `удалены ${formatDateTime(data.purged_at)}` : data.starts_at ? `${formatNumber(data.frames)} снимков` : ''],
                  ] as Array<[string, ReactNode]>
                ).filter(([, value]) => value !== '')}
              />
              {can('watch') && data.status !== 'pending' && data.status !== 'rejected' && data.status !== 'cancelled' && (
                <div>
                  <Button onClick={() => setDialog('incident')}>{data.incident_id ? 'Сменить инцидент…' : 'Привязать инцидент…'}</Button>{' '}
                  <Caption1>Записи постановки, привязанной к подтверждённому инциденту, хранятся вместе с ним.</Caption1>
                </div>
              )}
              <SectionTitle>История</SectionTitle>
              <Timeline
                items={(data.history as Row[]).map((entry, row) => ({
                  key: String(row),
                  title: watchHistoryLabel[entry.action] ?? entry.action,
                  meta: `${formatDateTime(entry.at)} · ${entry.actor === 'system' ? 'система' : entry.actor}`,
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
          title={data.status === 'active' ? `Снять особый контроль ${data.number}` : `Отозвать постановку ${data.number}`}
          onClose={() => setDialog('')}
          onSubmit={(target) =>
            void act(() => api(`/watch/orders/${orderId}/end`, 'POST', { outcome: formValues(target).outcome }), data.status === 'active' ? 'Особый контроль снят' : 'Постановка отозвана')
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {data.status === 'active' ? 'Снять контроль' : 'Отозвать'}
            </Button>
          }
        >
          <Stack>
            {data.status === 'active' && <Note>Агент прекратит запись при следующем обращении к серверу. Записи хранятся ещё 30 дней, если постановка не привязана к подтверждённому инциденту.</Note>}
            <Field label={data.status === 'active' ? 'Итог' : 'Причина'} required>
              <Textarea name="outcome" required minLength={5} maxLength={2000} placeholder={data.status === 'active' ? 'Что установлено проверкой' : 'Почему постановка отзывается'} />
            </Field>
          </Stack>
        </Modal>
      )}
      {data && dialog === 'incident' && (
        <Modal
          title="Инцидент постановки"
          onClose={() => setDialog('')}
          onSubmit={(target) => void act(() => api(`/watch/orders/${orderId}/incident`, 'POST', { incident_id: formValues(target).incident_id }), 'Инцидент привязан к постановке')}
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

/* ------------------------------------------------------------------ the register and the rules */

const orderColumns: Column<Row>[] = [
  {
    key: 'subject',
    title: 'Кого контролируют',
    render: (order) => <Cell primary={subjectOf(order)} secondary={`${order.number} · ${watchBasisLabel[order.basis] ?? order.basis}`} />,
    sort: (order) => subjectOf(order),
  },
  {
    key: 'status',
    title: 'Состояние',
    render: (order) => <StatusBadge value={order.status} labels={watchStatusLabel} tones={watchStatusTone} />,
    sort: (order) => order.status,
    width: '180px',
  },
  {
    key: 'term',
    title: 'Срок',
    render: (order) =>
      order.status === 'active' ? (
        <Cell primary={'до ' + formatDateTime(order.expires_at, true)} secondary={`осталось ${daysLeft(order.expires_at)} дн.`} />
      ) : order.status === 'pending' ? (
        `${order.days} дн. после утверждения`
      ) : order.ended_at ? (
        <Cell primary={formatDateTime(order.ended_at, true)} secondary={`${order.days} дн.`} />
      ) : (
        `${order.days} дн.`
      ),
    sort: (order) => order.expires_at || order.requested_at,
    width: '190px',
  },
  {
    key: 'officers',
    title: 'Подал и утвердил',
    render: (order) => <Cell primary={order.requested_by} secondary={order.approver ? (order.status === 'rejected' ? 'отклонил ' : 'утвердил ') + order.approver : 'решения нет'} />,
    sort: (order) => order.requested_by,
    width: '190px',
  },
  {
    key: 'frames',
    title: 'Записи',
    render: (order) => (order.purged_at ? <Muted>удалены</Muted> : order.frames ? formatNumber(order.frames) : '—'),
    sort: (order) => order.frames,
    width: '110px',
  },
];

function Orders({ rules, onRules }: { rules: Row | undefined; onRules: () => void }) {
  const { can, me, refreshCounters } = useApp();
  const [params] = useState(routeParams);
  const [search, setSearch] = useState('');
  const [view, setView] = useState(params.get('open') ? 'all' : 'current');
  const [open, setOpen] = useState(params.get('open') ?? '');
  const [place, setPlace] = useState(false);
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/watch/orders' + query({ q })), [q], 60);
  const views = useMemo(() => {
    const all = list.data ?? [];
    return {
      current: all.filter((item) => !isOver(item)),
      mine: all.filter((item) => item.status === 'pending' && item.requested_by !== me.username),
      over: all.filter(isOver),
      all,
    } as Record<string, Row[]>;
  }, [list.data, me.username]);
  const reload = async () => {
    await list.reload();
    refreshCounters();
  };
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      {rules && !rules.ready && (
        <Note
          intent="warning"
          title="Особый контроль выключен: не внесён утверждённый порядок"
          actions={
            can('watch_approve') && (
              <Button size="small" onClick={onRules}>
                Внести реквизиты
              </Button>
            )
          }
        >
          Запись экрана допустима только по порядку, который утвердил университет и с которым работники ознакомлены под подпись. До этого постановки не принимаются.
        </Note>
      )}
      <Panel
        flush
        lead={
          <QuickFilters
            label="Вид реестра"
            value={view}
            onChange={setView}
            options={[
              { value: 'current', label: 'Текущие', count: views.current.length },
              ...(can('watch_approve') ? [{ value: 'mine', label: 'Ждут моего решения', count: views.mine.length }] : []),
              { value: 'over', label: 'Завершённые', count: views.over.length },
              { value: 'all', label: 'Все', count: views.all.length },
            ]}
          />
        }
        actions={
          <Filters>
            <Search placeholder="Пользователь, компьютер или номер" value={search} onChange={setSearch} />
            <RefreshButton onClick={reload} />
            {can('watch') && (
              <Button appearance="primary" icon={<PlusOutlined />} disabled={rules ? !rules.ready : false} onClick={() => setPlace(true)}>
                Поставить под контроль
              </Button>
            )}
          </Filters>
        }
      >
        <DataTable
          label="Реестр особого контроля"
          columns={orderColumns}
          rows={views[view] ?? views.all}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          empty={
            <EmptyState
              title={list.data?.length ? 'В этом виде постановок нет' : 'Под особым контролем никого нет'}
              hint={list.data?.length ? 'Выберите другой вид реестра.' : 'Постановку подаёт сотрудник ИБ с основанием и сроком до 30 дней; утверждает её другой сотрудник.'}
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
      <Note intent={data.ready ? 'info' : 'warning'} title={data.ready ? 'Порядок особого контроля внесён' : 'Особый контроль выключен: не внесён утверждённый порядок'}>
        Запись экрана допустима только по порядку, который утвердил университет и с которым работники ознакомлены под подпись. Пока реквизиты документа не внесены, система не принимает постановки.
        Клавиатура, звук и веб-камера не записываются ни в каком режиме.
      </Note>
      <Panel title="Правила особого контроля" description={data.recorded_by ? `Изменил ${data.recorded_by} · ${formatDateTime(data.recorded_at)}` : 'Ещё не заполнялись'}>
        <form
          className={form}
          key={data.recorded_at}
          onSubmit={async (event) => {
            event.preventDefault();
            const values = formValues(event.currentTarget);
            setBusy(true);
            try {
              await api('/watch/procedure', 'PUT', {
                document: values.document,
                approved_on: values.approved_on,
                interval_seconds: Number(values.interval_seconds),
                show_indicator: 'show_indicator' in values,
                exclusions: { processes: lines(values.processes), titles: lines(values.titles) },
              });
              await rules.reload();
              notify('Правила особого контроля сохранены', 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          <FormGrid>
            <Field label="Документ, утвердивший порядок" required hint="Вид, номер и название документа.">
              <Input name="document" defaultValue={data.document} required minLength={5} maxLength={300} disabled={!editable} />
            </Field>
            <Field label="Дата утверждения" required>
              <Input name="approved_on" type="date" defaultValue={data.approved_on} required disabled={!editable} />
            </Field>
            <Field label="Интервал снимков по умолчанию, секунд" required hint="От 5 до 300.">
              <Input name="interval_seconds" type="number" min={5} max={300} defaultValue={data.interval_seconds} required disabled={!editable} />
            </Field>
          </FormGrid>
          <Checkbox name="show_indicator" label="Показывать пользователю признак записи экрана" defaultChecked={data.show_indicator} disabled={!editable} />
          <Field label="Программы, которые не записываются" hint="Имена исполняемых файлов, по одному в строке. Пока такая программа активна, снимки не делаются.">
            <Textarea name="processes" defaultValue={(data.exclusions?.processes ?? []).join('\n')} disabled={!editable} placeholder="keepass.exe" />
          </Field>
          <Field label="Слова в заголовке окна, при которых запись приостанавливается" hint="По одному в строке: например, «интернет-банк».">
            <Textarea name="titles" defaultValue={(data.exclusions?.titles ?? []).join('\n')} disabled={!editable} placeholder="интернет-банк" />
          </Field>
          {editable ? (
            <div>
              <Button appearance="primary" type="submit" disabled={busy}>
                Сохранить правила
              </Button>
            </div>
          ) : (
            <Muted>Правила меняет сотрудник с правом утверждения постановок.</Muted>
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
    <Page title="Особый контроль" description="Временное усиленное наблюдение за пользователем или компьютером: постановку подаёт один сотрудник ИБ, утверждает другой.">
      <TabList selectedValue={tab} onTabSelect={(_, chosen) => setTab(chosen.value)}>
        <Tab value="orders">Постановки</Tab>
        <Tab value="rules">Правила</Tab>
      </TabList>
      {tab === 'orders' && <Orders rules={rules.data} onRules={() => setTab('rules')} />}
      {tab === 'rules' && <Rules rules={rules} />}
    </Page>
  );
}
