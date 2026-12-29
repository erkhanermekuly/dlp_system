import { useId, useMemo, useState, type CSSProperties, type ReactNode } from 'react';
import { Icon } from '../components/icons';
import { api, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { channelLabel, formatNumber, policyChannels, severityLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { chartColors } from '../theme';
import { Busy, ErrorBar, Muted, Page, RefreshButton, Segments, StatCard } from '../components/ui';
import { locale, tr } from '../services/i18n';
import './dashboard.css';

const cx = (...names: Array<string | false | null | undefined>) => names.filter(Boolean).join(' ');
const severities = ['critical', 'high', 'medium', 'low'];

// Cable centrelines in network.webp pixels, starting at the server racks.
const networkLinks = [
  { path: 'M859 456 V452 Q859 442 848 442 H787 C730 442 766 379 708 379 H394 Q382 379 376 372 H235', delay: '-0.4s' },
  { path: 'M1313 456 V452 Q1313 442 1324 442 H1386 C1442 442 1406 379 1464 379 H1778 Q1790 379 1796 372 H1919', delay: '-2.1s' },
  { path: 'M859 489 V476 Q859 465 848 465 H783 Q755 465 745 489 L723 542 Q714 565 690 565 H652 Q647 580 634 580 H452 Q440 580 440 572 H376 Q367 583 350 583 H202', delay: '-1.5s' },
  { path: 'M1313 489 V476 Q1313 465 1324 465 H1390 Q1418 465 1428 489 L1450 542 Q1459 565 1484 565 H1521 Q1526 580 1540 580 H1725 Q1737 580 1737 572 H1800 Q1809 583 1826 583 H1959', delay: '-3.2s' },
];

function NetworkScene() {
  const glow = useId();
  return (
    <div className="dlp-scene scene-network" aria-hidden>
      <svg viewBox="0 0 2172 724">
        <defs>
          <radialGradient id={glow}>
            <stop stopColor="#eafff8" />
            <stop offset=".25" stopColor="#51ffc2" stopOpacity=".9" />
            <stop offset="1" stopColor="#00ff91" stopOpacity="0" />
          </radialGradient>
        </defs>
        {networkLinks.map(({ path, delay }) => (
          <g key={path}>
            <animateMotion path={path} rotate="auto" dur="3.8s" begin={delay} repeatCount="indefinite" />
            <animate attributeName="opacity" values="0;1;1;0;0" keyTimes="0;.06;.88;.96;1" dur="3.8s" begin={delay} repeatCount="indefinite" />
            <ellipse rx="56" ry="28" fill={`url(#${glow})`} />
            <ellipse rx="18" ry="4" fill="white" />
          </g>
        ))}
      </svg>
    </div>
  );
}

interface Task {
  key: string;
  count: number;
  /** danger: act now; severe: act today; none: keep in mind. */
  level: 'danger' | 'severe' | 'none';
  title: string;
  hint: string;
  route: string;
}

function Card({ kind, title, subtitle, figures, children }: { kind: 'attention' | 'severity' | 'trend' | 'channels'; title: string; subtitle?: string; figures?: ReactNode; children: ReactNode }) {
  const heading = useId();
  return (
    <section className={`dlp-ov-card is-${kind}`} aria-labelledby={heading}>
      <header className="dlp-ov-head">
        <div>
          <h2 id={heading}>{title}</h2>
          {subtitle && <small>{subtitle}</small>}
        </div>
        {figures}
      </header>
      {children}
    </section>
  );
}

function Attention({ tasks, onOpen }: { tasks: Task[]; onOpen: (route: string) => void }) {
  if (!tasks.length) {
    return (
      <div className="dlp-calm">
        <span>
          <Icon name="check" />
        </span>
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
            <span className="dlp-task-copy">
              <b>{task.title}</b>
              <span className="dlp-task-hint">{task.hint}</span>
            </span>
            <b className={`dlp-task-count is-${task.level}`}>{formatNumber(task.count)}</b>
            <Icon name="chevron_right" aria-hidden />
          </button>
        </li>
      ))}
    </ul>
  );
}

function Severity({ severity, total, onOpen }: { severity: Record<string, number>; total: number; onOpen?: (key: string) => void }) {
  const rows = severities.map((key) => ({ key, count: severity[key] ?? 0, color: chartColors.severity[key] }));
  const segments: string[] = [];
  let offset = 0;
  for (const { count, color } of rows) {
    if (count <= 0 || total <= 0) continue;
    const end = Math.min(100, offset + (count / total) * 100);
    segments.push(`${color} ${offset}% ${end}%`);
    offset = end;
  }
  if (offset < 100) segments.push(`var(--dlp-surface-3) ${offset}% 100%`);
  return (
    <div className="dlp-sev">
      <div className="dlp-sev-ring" style={{ '--dlp-sev-fill': `conic-gradient(${segments.join(', ')})` } as CSSProperties}
        role="img" aria-label={rows.map(({ key, count }) => `${severityLabel[key]}: ${formatNumber(count)}`).join(', ')}>
        <span className="dlp-sev-center">
          <b>{formatNumber(total)}</b>
          <small>{tr("всего")}</small>
        </span>
      </div>
      <div className="dlp-sev-legend">
        {rows.map(({ key, count, color }) => {
          const content = (
            <>
              <i aria-hidden />
              <span>{severityLabel[key]}</span>
              <b>{formatNumber(count)}</b>
            </>
          );
          const look = { className: 'dlp-sev-entry', style: { '--tone': color } as CSSProperties };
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
    </div>
  );
}

const dayFormat = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short', timeZone: 'UTC' });
const dayOf = (date: string) => new Date(date.slice(0, 10) + 'T00:00:00Z');
/** «24 нояб»: format a report's calendar date without changing its time zone or adding a period. */
const dayLabel = (date: string) => dayFormat.format(dayOf(date)).replace(/\.$/, '');
/** The same date in its parts, so that a phone can show the day alone. */
const dayParts = (date: string) => {
  const parts = dayFormat.formatToParts(dayOf(date));
  return { day: parts.find((part) => part.type === 'day')?.value ?? '', month: (parts.find((part) => part.type === 'month')?.value ?? '').replace(/\.$/, '') };
};

/** A scale of round numbers over the tallest bar, with room left above it for its number. */
function scale(peak: number): number[] {
  const wanted = Math.max(peak * 1.12, 4) / 5;
  const power = 10 ** Math.floor(Math.log10(wanted));
  const steps = power >= 10 ? [1, 2, 2.5, 5, 10] : [1, 2, 5, 10];
  const step = Math.max(1, (steps.find((m) => m * power >= wanted) ?? 10) * power);
  const top = Math.ceil(Math.max(peak * 1.12, 4) / step) * step;
  return Array.from({ length: Math.round(top / step) + 1 }, (_, index) => index * step);
}

/** Events per calendar day as bars; the busiest day is the strong one, its number over it. */
function DayBars({ trend }: { trend: Row[] }) {
  const values = trend.map((day) => Number(day.events ?? 0));
  const peak = Math.max(0, ...values);
  const peakIndex = values.lastIndexOf(peak);
  const ticks = scale(peak);
  const top = ticks[ticks.length - 1];
  // With a week every bar carries its number; with a month only the busiest one, or they would run together.
  const numbered = trend.length <= 10;
  const every = Math.max(1, Math.ceil(trend.length / 8));
  return (
    <div className="dlp-days">
      <div className="dlp-days-plot">
        {ticks.map((tick) => (
          <div key={tick} className="dlp-days-line" style={{ bottom: `${(tick / top) * 100}%` }}>
            <span>{formatNumber(tick)}</span>
          </div>
        ))}
        <div className="dlp-days-bars">
          {trend.map((day, index) => {
            const value = values[index];
            const name = tr("{0}: событий {1}, новых инцидентов {2}", dayLabel(day.date), formatNumber(value), formatNumber(day.incidents ?? 0));
            return (
              <div key={day.date} className="dlp-days-col" title={name} aria-label={name} role="img">
                {value > 0 ? (
                  <span className={cx('dlp-days-bar', index === peakIndex && 'is-peak')} style={{ height: `${(value / top) * 100}%` }}>
                    {(numbered || index === peakIndex) && <em>{formatNumber(value)}</em>}
                  </span>
                ) : (
                  <span className="dlp-days-stub" />
                )}
              </div>
            );
          })}
        </div>
      </div>
      <div className="dlp-days-dates" aria-hidden>
        {trend.map((day, index) => (
          <small key={day.date} className={cx(index === trend.length - 1 && 'is-today')}>
            {(trend.length - 1 - index) % every === 0 && (
              <>
                {dayParts(day.date).day}
                <span>&nbsp;{dayParts(day.date).month}</span>
              </>
            )}
          </small>
        ))}
      </div>
    </div>
  );
}

/** The share of every channel in the events of the period: the four largest, and the rest together. */
function Channels({ channels, onOpen }: { channels: Record<string, number>; onOpen?: (channel: string) => void }) {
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
  const alerts = useLoader<Row>(() => (investigator ? api('/operations/alerts' + query({ status: 'active', limit: 1 })) : Promise.resolve({ total: 0 })), [], 60);
  const s = summary.data?.days === days ? summary.data : undefined;
  const period = { since: s?.since, until: s?.until };
  const reload = () => Promise.all([summary.reload(), incidents.reload(), alerts.reload()]);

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
          <div className={cx('dlp-overview-summary', s.open_incidents > 0 && 'has-open-incidents')}>
            <StatCard
              title={tr("Открытые инциденты")}
              value={formatNumber(s.open_incidents)}
              hint={tr("Требуют анализа, за всё время")}
              icon={<Icon name="warning" />}
              tone={s.open_incidents > 0 ? 'severe' : 'neutral'}
              onClick={investigator ? () => navigate('incidents?view=open') : undefined}
            />
            <StatCard
              title={tr("Новые инциденты")}
              value={formatNumber(s.incidents)}
              hint={tr("Зарегистрированы за период")}
              icon={<Icon name="add" />}
              tone="brand"
              onClick={investigator ? () => navigate('incidents' + query({ view: 'all', ...period })) : undefined}
            />
            <StatCard
              title={tr("Устройства")}
              value={formatNumber(s.endpoints)}
              hint={
                <>
                  <span>
                    <i className="dlp-dot is-success" />
                    {tr("{0} активны", formatNumber(s.active))}
                  </span>
                  {offline > 0 && (
                    <span>
                      <i className="dlp-dot" />
                      {tr("{0} не в сети", formatNumber(offline))}
                    </span>
                  )}
                </>
              }
              icon={<Icon name="desktop_windows" />}
              onClick={investigator ? () => navigate('endpoints') : undefined}
            />
            <StatCard
              title={tr("События")}
              value={formatNumber(s.events)}
              hint={tr("Все каналы контроля за период")}
              icon={<Icon name="bolt" />}
              onClick={investigator ? () => navigate('events' + query(period)) : undefined}
            />
          </div>
          <NetworkScene />
          <div className="dlp-overview-grid">
            <div className="dlp-overview-column">
              {investigator && (
                <Card kind="attention" title={tr("Требует внимания")}>
                  <Attention tasks={tasks} onOpen={navigate} />
                </Card>
              )}
              <Card kind="severity" title={tr("Критичность")} subtitle={tr("Инциденты за период")}>
                <Severity severity={s.severity} total={s.incidents} onOpen={investigator ? (key) => navigate('incidents' + query({ view: 'all', severity: key, ...period })) : undefined} />
              </Card>
            </div>
            <div className="dlp-overview-column">
              <Card
                kind="trend"
                title={tr("Динамика событий")}
                figures={
                  <div className="dlp-ov-figures">
                    <small>{tr("Пик за день")}</small>
                    <b>{formatNumber(peak)}</b>
                  </div>
                }
              >
                <DayBars trend={s.trend} />
              </Card>
              <Card kind="channels" title={tr("Каналы контроля")} subtitle={tr("Доля событий")}>
                <Channels channels={s.channels} onOpen={investigator ? (channel) => navigate('events' + query({ channel, ...period })) : undefined} />
              </Card>
            </div>
          </div>
        </>
      )}
    </Page>
  );
}
