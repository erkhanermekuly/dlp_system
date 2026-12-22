import { useId, useMemo, useState, type CSSProperties, type ReactNode } from 'react';
import { Icon } from '../components/icons';
import { api, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { channelLabel, formatMoment, formatNumber, incidentStatusLabel, incidentStatusTone, policyChannels, severityLabel, severityOrder } from '../services/labels';
import { useApp } from '../components/app-context';
import { chartColors } from '../theme';
import { Busy, Button, Cell, DataTable, EmptyState, ErrorBar, Mono, Muted, Page, Panel, RefreshButton, Segments, SeverityBadge, SeverityMark, StatCard, StatusBadge } from '../components/ui';
import { locale, tr } from '../services/i18n';
import { ChannelPlan, PLAN_WIDTH, useWidth } from './ChannelPlan';
import './dashboard.css';

const cx = (...names: Array<string | false | null | undefined>) => names.filter(Boolean).join(' ');
const severities = ['critical', 'high', 'medium', 'low'];
/** The newest open incidents on the overview; the section «Инциденты» holds the rest. */
const NEWEST = 6;

interface Task {
  key: string;
  count: number;
  /** danger: act now; severe: act today; none: keep in mind. */
  level: 'danger' | 'severe' | 'none';
  title: string;
  hint: string;
  route: string;
}

/** A section of the overview: a heading, a note beside it, and what it holds, on the ground of the page. */
function Section({ title, note, children, className }: { title: string; note?: ReactNode; children: ReactNode; className?: string }) {
  const heading = useId();
  return (
    <section className={cx('dlp-ov', className)} aria-labelledby={heading}>
      <header className="dlp-ov-head">
        <h2 id={heading}>{title}</h2>
        {note && <p>{note}</p>}
      </header>
      {children}
    </section>
  );
}

function Attention({ tasks, onOpen }: { tasks: Task[]; onOpen: (route: string) => void }) {
  if (!tasks.length) {
    return (
      <div className="dlp-calm">
        <b>{tr("Сейчас нет задач, требующих действия")}</b>
        <Muted>{tr("Это не подтверждает полную защиту: проверьте раздел «Покрытие защиты».")}</Muted>
      </div>
    );
  }
  return (
    <ul className="dlp-tasks">
      {tasks.map((task) => (
        <li key={task.key}>
          <button type="button" className="dlp-task" onClick={() => onOpen(task.route)}>
            <b className={`dlp-task-count is-${task.level}`}>{formatNumber(task.count)}</b>
            <span className="dlp-task-copy">
              <b>{task.title}</b>
              <span className="dlp-task-hint">{task.hint}</span>
            </span>
            <Icon name="chevron_right" aria-hidden />
          </button>
        </li>
      ))}
    </ul>
  );
}

/** The new incidents of the period by severity: the key to the marks of the plan and the way to each list. */
function Severity({ severity, onOpen }: { severity: Record<string, number>; onOpen?: (key: string) => void }) {
  return (
    <div className="dlp-sev">
      {severities.map((key) => {
        const count = severity[key] ?? 0;
        const content = (
          <>
            <SeverityMark value={key} />
            <b>{formatNumber(count)}</b>
            <span>{severityLabel[key]}</span>
          </>
        );
        const look = { className: cx('dlp-sev-entry', count === 0 && 'is-none'), style: { '--tone': chartColors.severity[key] } as CSSProperties };
        return onOpen ? (
          <button key={key} type="button" {...look} onClick={() => onOpen(key)}>
            {content}
          </button>
        ) : (
          <div key={key} {...look}>
            {content}
          </div>
        );
      })}
    </div>
  );
}

const dayFormat = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short', timeZone: 'UTC' });
/** Chromium has no Kazakh names of the months and writes «M12» in their place. */
const kazakhMonths = ['қаң', 'ақп', 'нау', 'сәу', 'мам', 'мау', 'шіл', 'там', 'қыр', 'қаз', 'қар', 'жел'];
/** A report's calendar date in its parts, without changing its time zone or adding a period: a phone shows the day alone. */
const dayParts = (value: string) => {
  const date = new Date(value.slice(0, 10) + 'T00:00:00Z');
  const parts = dayFormat.formatToParts(date);
  const month = parts.find((part) => part.type === 'month')?.value ?? '';
  return {
    day: parts.find((part) => part.type === 'day')?.value ?? '',
    month: locale === 'kk-KZ' ? kazakhMonths[date.getUTCMonth()] : month.replace(/\.$/, ''),
  };
};
/** «24 нояб». */
const dayLabel = (value: string) => {
  const { day, month } = dayParts(value);
  return `${day} ${month}`;
};

/** Events per calendar day as bars, the busiest day lit, and the new incidents of the same days under them. */
function DayBars({ trend }: { trend: Row[] }) {
  const values = trend.map((day) => Number(day.events ?? 0));
  const peak = Math.max(1, ...values);
  const peakIndex = values.lastIndexOf(peak);
  // With a week every bar carries its number; with a month only the busiest one, or they would run together.
  const numbered = trend.length <= 10;
  const every = Math.max(1, Math.ceil(trend.length / 8));
  return (
    <>
      <div className={cx('dlp-days', !numbered && 'is-dense')}>
        {trend.map((day, index) => {
          const value = values[index];
          const best = index === peakIndex;
          const name = tr("{0}: событий {1}, новых инцидентов {2}", dayLabel(day.date), formatNumber(value), formatNumber(day.incidents ?? 0));
          const { day: number, month } = dayParts(day.date);
          return (
            <div key={day.date} className={cx('dlp-days-col', best && 'is-peak', index === trend.length - 1 && 'is-today')} title={name} aria-label={name} role="img">
              <span className="dlp-days-plot">
                <i style={{ height: `${(value / peak) * 100}%` }}>{(numbered || best) && <em>{formatNumber(value)}</em>}</i>
              </span>
              <small>
                {(trend.length - 1 - index) % every === 0 && (
                  <>
                    {number}
                    <span>&nbsp;{month}</span>
                  </>
                )}
              </small>
            </div>
          );
        })}
      </div>
      <div className={cx('dlp-days-found', !numbered && 'is-dense')}>
        <small>{tr("Новые инциденты по дням")}</small>
        <div aria-hidden>
          {trend.map((day) => (
            <span key={day.date} className={day.incidents > 0 ? 'is-some' : undefined}>
              {numbered || day.incidents > 0 ? formatNumber(day.incidents ?? 0) : '·'}
            </span>
          ))}
        </div>
      </div>
    </>
  );
}

/** The channels as a list, where the page is too narrow for the plan: the four largest, and the rest together. */
function ChannelList({ channels, onOpen }: { channels: Record<string, number>; onOpen?: (channel: string) => void }) {
  const sorted = [...policyChannels].map((key) => ({ key, count: channels[key] ?? 0 })).sort((a, b) => b.count - a.count);
  const total = sorted.reduce((sum, item) => sum + item.count, 0);
  if (!total) return <Muted>{tr("Событий за период нет.")}</Muted>;
  const rows = [
    ...sorted.slice(0, 4).map((item) => ({ ...item, label: channelLabel[item.key] ?? item.key, rest: false })),
    { key: '', count: sorted.slice(4).reduce((sum, item) => sum + item.count, 0), label: tr("Остальные каналы"), rest: true },
  ].filter((row) => row.count > 0);
  return (
    <div className="dlp-channels">
      {rows.map((row) => {
        const share = (row.count / total) * 100;
        const content = (
          <>
            <span className="dlp-channel-body">
              <span className="dlp-channel-name">{row.label}</span>
              <span className={cx('dlp-channel-bar', row.rest && 'is-rest')} aria-hidden>
                <i style={{ width: `${share}%` }} />
              </span>
            </span>
            <b className="dlp-channel-count">{formatNumber(row.count)}</b>
            <span className="dlp-channel-share">{share < 0.5 ? '<1%' : `${Math.round(share)}%`}</span>
            {onOpen && <Icon name="chevron_right" aria-hidden />}
          </>
        );
        return onOpen ? (
          <button key={row.key} type="button" className="dlp-channel" onClick={() => onOpen(row.key)}>
            {content}
          </button>
        ) : (
          <div key={row.key} className="dlp-channel">
            {content}
          </div>
        );
      })}
    </div>
  );
}

/** Where the events of the period came from: the plan, or the list on a narrow page, and the incidents by severity. */
function Channels({ summary: s, onChannel, onSeverity }: { summary: Row; onChannel?: (channel: string) => void; onSeverity?: (severity: string) => void }) {
  const [stage, width] = useWidth<HTMLDivElement>();
  const plan = width >= PLAN_WIDTH;
  const silent = (s.departments as Row[]).filter((item) => !item.events && item.name).map((item) => String(item.name));
  return (
    <Section
      title={tr("Каналы контроля")}
      note={
        plan ? (
          <>
            {tr("Ширина двери показывает число событий канала, площадь комнаты показывает события подразделения.")}
            {silent.length > 0 && <> {silent.length > 3 ? tr("Подразделений без событий: {0}.", silent.length) : tr("Без событий: {0}.", silent.join(', '))}</>}
          </>
        ) : undefined
      }
    >
      <div ref={stage}>
        {width > 0 &&
          (plan ? (
            <ChannelPlan width={width} channels={s.channels} incidents={s.channel_incidents ?? {}} departments={s.departments} events={s.events} onOpen={onChannel} />
          ) : (
            <ChannelList channels={s.channels} onOpen={onChannel} />
          ))}
      </div>
      <div className="dlp-ov-key">
        <h2>{tr("Критичность")}</h2>
        <Severity severity={s.severity} onOpen={onSeverity} />
        <small>{tr("Новых инцидентов за период: {0}", formatNumber(s.incidents))}</small>
      </div>
    </Section>
  );
}

/** The newest open incidents: the card of one is a click away. */
function OpenIncidents({ rows, onOpen, onAll }: { rows: Row[]; onOpen: (id: string) => void; onAll: () => void }) {
  return (
    <Panel flush title={tr("Открытые инциденты")} actions={<Button onClick={onAll}>{tr("Все инциденты")}</Button>}>
      <DataTable
        label={tr("Открытые инциденты")}
        columns={[
          { key: 'title', title: tr("Инцидент"), render: (i: Row) => <Cell primary={i.title} secondary={<Mono>{i.number}</Mono>} />, sort: (i: Row) => i.title },
          { key: 'device', title: tr("Устройство"), render: (i: Row) => <Cell primary={i.hostname} secondary={i.department} />, sort: (i: Row) => i.hostname, width: '22%' },
          { key: 'severity', title: tr("Критичность"), render: (i: Row) => <SeverityBadge value={i.severity} />, sort: (i: Row) => severityOrder[i.severity] ?? 9, width: '170px' },
          { key: 'status', title: tr("Статус"), render: (i: Row) => <StatusBadge value={i.status} labels={incidentStatusLabel} tones={incidentStatusTone} />, sort: (i: Row) => i.status, width: '190px' },
          {
            key: 'created',
            title: tr("Обнаружен"),
            render: (i: Row) => {
              const moment = formatMoment(i.created_at);
              return <Cell plain primary={moment.time} secondary={moment.day} />;
            },
            sort: (i: Row) => i.created_at,
            width: '130px',
          },
        ]}
        rows={rows}
        rowKey={(row) => row.id}
        onOpen={(row) => onOpen(row.id)}
        empty={<EmptyState title={tr("Открытых инцидентов нет")} />}
      />
    </Panel>
  );
}

export function DashboardPage() {
  const { can, navigate } = useApp();
  const [days, setDays] = useState(7);
  const investigator = can('read');
  const summary = useLoader<Row>((signal) => api('/reports/summary?days=' + days, 'GET', undefined, { signal }), [days], 60);
  // The counts the server makes of the open critical incidents and of those nobody has taken: no page of the list
  // holds them all.
  const incidents = useLoader<{ critical: number; unassigned: number }>(
    () =>
      investigator
        ? Promise.all([api<Row>('/incidents' + query({ view: 'open', severity: 'critical', limit: 1 })), api<Row>('/incidents' + query({ view: 'unassigned', limit: 1 }))]).then(
            ([critical, unassigned]) => ({ critical: Number(critical.total ?? 0), unassigned: Number(unassigned.total ?? 0) }),
          )
        : Promise.resolve({ critical: 0, unassigned: 0 }),
    [],
    60,
  );
  const newest = useLoader<Row>(() => (investigator ? api('/incidents' + query({ view: 'open', limit: NEWEST })) : Promise.resolve({ items: [] })), [], 60);
  const alerts = useLoader<Row>(() => (investigator ? api('/operations/alerts' + query({ status: 'active', limit: 1 })) : Promise.resolve({ total: 0 })), [], 60);
  const s = summary.data?.days === days ? summary.data : undefined;
  const period = { since: s?.since, until: s?.until };
  const reload = () => Promise.all([summary.reload(), incidents.reload(), newest.reload(), alerts.reload()]);

  const tasks = useMemo<Task[]>(() => {
    if (!s) return [];
    const candidates: Task[] = [
      {
        key: 'critical',
        count: incidents.data?.critical ?? 0,
        level: 'danger',
        title: tr("Открытые критические инциденты"),
        hint: tr("Проверьте их в первую очередь."),
        route: 'incidents?view=open&severity=critical',
      },
      {
        key: 'unassigned',
        count: incidents.data?.unassigned ?? 0,
        level: 'severe',
        title: tr("Инциденты без ответственного"),
        hint: tr("Назначьте аналитика, чтобы начать расследование."),
        route: 'incidents?view=unassigned',
      },
      {
        key: 'alerts',
        count: alerts.data?.total ?? 0,
        level: 'danger',
        title: tr("Оперативные тревоги"),
        hint: tr("Сбои связи, доставки политик, сроков или резервных копий."),
        route: 'alerts',
      },
      { key: 'attention', count: s.attention, level: 'severe', title: tr("Устройства требуют внимания"), hint: tr("Агент сообщает о проблеме."), route: 'endpoints?status=attention' },
      {
        key: 'agent_stopped',
        count: s.agent_stopped ?? 0,
        level: 'severe',
        title: tr("Агент удалён или остановлен"),
        hint: tr("Компьютер молчит, а его агент был остановлен или удалён."),
        route: 'endpoints?status=agent_stopped',
      },
      { key: 'offline', count: s.offline, level: 'none', title: tr("Устройства не в сети"), hint: tr("Агент давно не выходил на связь."), route: 'endpoints?status=offline' },
      {
        key: 'unregistered',
        count: s.unregistered,
        level: 'none',
        title: tr("Устройства без регистрации"),
        hint: tr("Регистрация отозвана или не завершена."),
        route: 'endpoints?status=unregistered',
      },
      {
        key: 'outdated',
        count: s.outdated,
        level: 'none',
        title: tr("Агенты версии ниже {0}", s.agent_target_version),
        hint: tr("Запланируйте обновление агентов."),
        route: 'endpoints',
      },
    ];
    return candidates.filter((task) => task.count > 0);
  }, [s, incidents.data, alerts.data]);

  const peak = s ? Math.max(0, ...s.trend.map((day: Row) => Number(day.events ?? 0))) : 0;
  const offline = s ? s.offline + (s.agent_stopped ?? 0) : 0;

  return (
    <Page
      title={tr("Обзор")}
      actions={
        <>
          <Segments
            label={tr("Период")}
            value={String(days)}
            onChange={(value) => setDays(Number(value))}
            options={[
              { value: '1', label: tr("Сегодня") },
              { value: '7', label: tr("7 дней") },
              { value: '30', label: tr("30 дней") },
            ]}
          />
          <RefreshButton onClick={reload} />
        </>
      }
    >
      <ErrorBar message={summary.error} onRetry={summary.reload} />
      {!s && !summary.error && <Busy />}
      {s && (
        <>
          <div className="dlp-stats">
            <StatCard
              title={tr("Открытые инциденты")}
              value={formatNumber(s.open_incidents)}
              hint={tr("Требуют анализа, за всё время")}
              lit={s.open_incidents > 0}
              onClick={investigator ? () => navigate('incidents?view=open') : undefined}
            />
            <StatCard
              title={tr("Новые инциденты")}
              value={formatNumber(s.incidents)}
              hint={tr("Зарегистрированы за период")}
              onClick={investigator ? () => navigate('incidents' + query({ view: 'all', ...period })) : undefined}
            />
            <StatCard
              title={tr("Устройства")}
              value={formatNumber(s.endpoints)}
              hint={[tr("{0} активны", formatNumber(s.active)), offline > 0 && tr("{0} не в сети", formatNumber(offline))].filter(Boolean).join(', ')}
              onClick={investigator ? () => navigate('endpoints') : undefined}
            />
            <StatCard
              title={tr("События")}
              value={formatNumber(s.events)}
              hint={tr("Все каналы контроля за период")}
              onClick={investigator ? () => navigate('events' + query(period)) : undefined}
            />
          </div>
          <Channels
            summary={s}
            onChannel={investigator ? (channel) => navigate('events' + query({ channel, ...period })) : undefined}
            onSeverity={investigator ? (severity) => navigate('incidents' + query({ view: 'all', severity, ...period })) : undefined}
          />
          <div className={cx(investigator && 'dlp-grid-halves')}>
            {investigator && (
              <Section title={tr("Требует внимания")}>
                <Attention tasks={tasks} onOpen={navigate} />
              </Section>
            )}
            <Section title={tr("Динамика событий")} note={tr("Пик за день: {0}", formatNumber(peak))}>
              <DayBars trend={s.trend} />
            </Section>
          </div>
          {investigator && newest.data && <OpenIncidents rows={newest.data.items ?? []} onOpen={(id) => navigate('incidents?open=' + id)} onAll={() => navigate('incidents')} />}
        </>
      )}
    </Page>
  );
}
