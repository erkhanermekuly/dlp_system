/** The overview, after the owner's picture of 26.11.2026: headline numbers, what needs a decision, the incidents of
 *  the period by severity, the events by day and by channel. Every number leads to the records behind it. */
import { useMemo, useState, type CSSProperties, type ReactNode } from 'react';
import { Icon } from '../components/icons';
import { api, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { channelLabel, formatNumber, policyChannels, severityLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { grid } from '../components/charts';
import { chartColors } from '../theme';
import { Busy, ErrorBar, Muted, Page, RefreshButton, Segments, StatCard } from '../components/ui';
import { locale, tr } from '../services/i18n';

const cx = (...names: Array<string | false | null | undefined>) => names.filter(Boolean).join(' ');
const severities = ['critical', 'high', 'medium', 'low'];

interface Task {
  key: string;
  count: number;
  /** danger: act now; severe: act today; none: keep in mind. */
  level: 'danger' | 'severe' | 'none';
  title: string;
  hint: string;
  /** The word of the link at the foot of the card. */
  action: string;
  route: string;
}

/** A card of the overview: a heading with a quiet note on its right, or figures in its place. */
function Card({ title, subtitle, note, figures, filled = false, children }: { title: string; subtitle?: string; note?: string; figures?: ReactNode; filled?: boolean; children: ReactNode }) {
  return (
    <section className={cx('dlp-ov-card', filled && 'is-filled')}>
      <header className="dlp-ov-head">
        <div>
          <h2>{title}</h2>
          {subtitle && <small>{subtitle}</small>}
        </div>
        {note && <span className="dlp-ov-note">{note}</span>}
        {figures}
      </header>
      {children}
    </section>
  );
}

/** What needs a decision now: the three most urgent as cards, the most urgent on the left, the others as links under
 *  them. Every card and link leads to exactly those records. */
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
  const more = tasks.slice(3);
  return (
    <>
      <div className="dlp-tasks">
        {tasks.slice(0, 3).map((task) => (
        <button key={task.key} type="button" className="dlp-task" onClick={() => onOpen(task.route)}>
          <span className="dlp-task-head">
            <span className={'dlp-task-count is-' + task.level}>{formatNumber(task.count)}</span>
            <b>{task.title}</b>
          </span>
          <span className="dlp-task-hint">{task.hint}</span>
          <span className="dlp-task-go">
            {task.action}
            <Icon name="arrow_forward" />
          </span>
        </button>
        ))}
      </div>
      {more.length > 0 && (
        <div className="dlp-tasks-more">
          <span>{tr("Ещё:")}</span>
          {more.map((task) => (
            <button key={task.key} type="button" onClick={() => onOpen(task.route)}>
              <b className={'is-' + task.level}>{formatNumber(task.count)}</b>
              {task.title}
              <Icon name="arrow_forward" />
            </button>
          ))}
        </div>
      )}
    </>
  );
}

const severityPlural: Record<string, string> = { critical: tr("критические"), high: tr("высокие"), medium: tr("средние"), low: tr("низкие") };

/** Incidents of the period: their number, one bar of the shares, and a tile for every severity. */
function Severity({ severity, total, onOpen }: { severity: Record<string, number>; total: number; onOpen?: (key: string) => void }) {
  const only = severities.find((key) => total > 0 && (severity[key] ?? 0) === total);
  const caption = !total ? tr("инцидентов за период нет") : only ? tr("всего, все — {0}", severityPlural[only]) : tr("всего за период");
  return (
    <div className="dlp-sev">
      <div className="dlp-sev-total">
        <b>{formatNumber(total)}</b>
        <span>{caption}</span>
      </div>
      <div className="dlp-sev-bar" role="img" aria-label={severities.map((key) => `${severityLabel[key]}: ${severity[key] ?? 0}`).join(', ')}>
        {severities
          .filter((key) => (severity[key] ?? 0) > 0)
          .map((key) => (
            <i key={key} style={{ flexGrow: severity[key], background: chartColors.severity[key] }} />
          ))}
      </div>
      <div className="dlp-sev-tiles">
        {severities.map((key) => {
          const count = severity[key] ?? 0;
          const content = (
            <>
              <span>
                <i />
                {severityLabel[key]}
              </span>
              <b>{formatNumber(count)}</b>
            </>
          );
          const look = { className: cx('dlp-sev-tile', count > 0 && 'is-on'), style: { '--tone': chartColors.severity[key] } as CSSProperties };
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
  const ticks = scale(peak);
  const top = ticks[ticks.length - 1];
  const today = new Date().toISOString().slice(0, 10);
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
                  <span className={cx('dlp-days-bar', value === peak && 'is-peak')} style={{ height: `${(value / top) * 100}%` }}>
                    {(numbered || value === peak) && <em>{formatNumber(value)}</em>}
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
          <small key={day.date} className={cx(String(day.date).startsWith(today) && 'is-today')}>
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
  ].filter((row) => !row.rest || row.count > 0);
  const top = Math.max(1, ...rows.map((row) => row.count));
  return (
    <div className="dlp-channels">
      {rows.map((row) => {
        const share = row.count ? Math.max(1, Math.round((row.count / total) * 100)) : 0;
        const content = (
          <>
            <span className={cx('dlp-channel-share', row.rest && 'is-rest')}>{share}%</span>
            <span className="dlp-channel-body">
              <span className="dlp-channel-line">
                <span>{row.label}</span>
                <b>{formatNumber(row.count)}</b>
              </span>
              <span className={cx('dlp-channel-bar', row.rest && 'is-rest')}>
                <i style={{ width: `${(row.count / top) * 100}%` }} />
              </span>
            </span>
          </>
        );
        return onOpen ? (
          <button key={row.label} type="button" className="dlp-channel" onClick={() => onOpen(row.key)}>
            {content}
          </button>
        ) : (
          <div key={row.label} className="dlp-channel">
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
        action: tr("Разобрать"),
        route: 'incidents?view=open&severity=critical',
      },
      {
        key: 'unassigned',
        count: incidents.data?.unassigned ?? 0,
        level: 'severe',
        title: tr("Инциденты без ответственного"),
        hint: tr("Назначьте аналитика, чтобы начать расследование."),
        action: tr("Распределить"),
        route: 'incidents?view=unassigned',
      },
      {
        key: 'alerts',
        count: alerts.data?.total ?? 0,
        level: 'danger',
        title: tr("Оперативные тревоги"),
        hint: tr("Сбои связи, доставки политик, сроков или резервных копий."),
        action: tr("Разобрать"),
        route: 'alerts',
      },
      { key: 'attention', count: s.attention, level: 'severe', title: tr("Устройства требуют внимания"), hint: tr("Агент сообщает о проблеме."), action: tr("Проверить"), route: 'endpoints?status=attention' },
      {
        key: 'agent_stopped',
        count: s.agent_stopped ?? 0,
        level: 'severe',
        title: tr("Агент удалён или остановлен"),
        hint: tr("Компьютер молчит, а его агент был остановлен или удалён."),
        action: tr("Проверить"),
        route: 'endpoints?status=agent_stopped',
      },
      { key: 'offline', count: s.offline, level: 'none', title: tr("Устройства не в сети"), hint: tr("Агент давно не выходил на связь."), action: tr("Проверить"), route: 'endpoints?status=offline' },
      {
        key: 'unregistered',
        count: s.unregistered,
        level: 'none',
        title: tr("Устройства без регистрации"),
        hint: tr("Регистрация отозвана или не завершена."),
        action: tr("Проверить"),
        route: 'endpoints?status=unregistered',
      },
      {
        key: 'outdated',
        count: s.outdated,
        level: 'none',
        title: tr("Агенты версии ниже {0}", s.agent_target_version),
        hint: tr("Запланируйте обновление агентов."),
        action: tr("Обновить"),
        route: 'endpoints',
      },
    ];
    return candidates.filter((task) => task.count > 0);
  }, [s, incidents.data, alerts.data]);

  const severityCard = s && (
    <Card title={tr("Критичность")} note={tr("Инциденты за период")}>
      <Severity severity={s.severity} total={s.incidents} onOpen={investigator ? (key) => navigate('incidents' + query({ view: 'all', severity: key, ...period })) : undefined} />
    </Card>
  );
  const channelCard = s && (
    <Card title={tr("Каналы контроля")} note={tr("Доля событий")}>
      <Channels channels={s.channels} onOpen={investigator ? (channel) => navigate('events' + query({ channel, ...period })) : undefined} />
    </Card>
  );
  const peak = s ? Math.max(0, ...s.trend.map((day: Row) => Number(day.events ?? 0))) : 0;
  const offline = s ? s.offline + (s.agent_stopped ?? 0) : 0;

  return (
    <Page
      title={tr("Обзор")}
      description={tr("Инциденты, события и состояние агентов за выбранный период")}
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
          <div className={grid.stats}>
            <StatCard
              title={tr("Открытые инциденты")}
              value={formatNumber(s.open_incidents)}
              hint={tr("Требуют анализа, за всё время")}
              icon={<Icon name="warning" />}
              tone="severe"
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
              title={tr("Агенты на устройствах")}
              value={formatNumber(s.endpoints)}
              hint={
                <>
                  <span>
                    <i className="dlp-dot is-success" />
                    {tr("{0} активны", formatNumber(s.active))}
                  </span>
                  <span>
                    <i className="dlp-dot" />
                    {tr("{0} не в сети", formatNumber(offline))}
                  </span>
                </>
              }
              icon={<Icon name="desktop_windows" />}
              onClick={investigator ? () => navigate('endpoints') : undefined}
            />
            <StatCard
              title={tr("События")}
              value={formatNumber(s.events)}
              hint={tr("Все каналы контроля за период")}
              trend={s.trend.map((day: Row) => Number(day.events ?? 0))}
              onClick={investigator ? () => navigate('events' + query(period)) : undefined}
            />
          </div>
          {investigator && (
            <div className={grid.two}>
              <Card title={tr("Требует внимания")} note={tr("Самое срочное слева")} filled>
                <Attention tasks={tasks} onOpen={navigate} />
              </Card>
              {severityCard}
            </div>
          )}
          <div className={grid.two}>
            <Card
              title={tr("Динамика событий")}
              subtitle={tr("События по календарным дням")}
              figures={
                <div className="dlp-ov-figures">
                  <span>
                    <small>{tr("Событий")}</small>
                    <b>{formatNumber(s.events)}</b>
                  </span>
                  <span>
                    <small>{tr("Новых инцидентов")}</small>
                    <b>{formatNumber(s.incidents)}</b>
                  </span>
                  <span>
                    <small>{tr("Пик за день")}</small>
                    <b>{formatNumber(peak)}</b>
                  </span>
                </div>
              }
            >
              <DayBars trend={s.trend} />
            </Card>
            {investigator ? channelCard : severityCard}
          </div>
          {!investigator && channelCard}
        </>
      )}
    </Page>
  );
}
