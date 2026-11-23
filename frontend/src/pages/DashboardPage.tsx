import { useMemo, useState } from 'react';
import { AlertOutlined, CheckOutlined, DesktopOutlined, RightOutlined, ThunderboltOutlined, WarningOutlined } from '@ant-design/icons';
import { api, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { auditActionLabel, channelLabel, endpointStatusLabel, formatDateTime, formatNumber, policyChannels } from '../services/labels';
import { useApp } from '../components/app-context';
import { PeriodSelect, SeverityChart, ShareRow, TopPolicies, TrendChart, grid } from '../components/charts';
import { Busy, Button, DataTable, EmptyState, ErrorBar, KeyValues, Muted, Note, Page, Panel, ProgressBar, RefreshButton, StatCard } from '../components/ui';
import { IncidentSheet, incidentColumns } from './IncidentsPage';
import { tr } from '../services/i18n';

interface Task {
  key: string;
  count: number;
  /** danger: act now; severe: act today; none: keep in mind. */
  level: 'danger' | 'severe' | 'none';
  title: string;
  hint: string;
  route: string;
}

/** What needs a decision now, most urgent first. Every line leads to exactly those records. */
function TaskList({ tasks, onOpen }: { tasks: Task[]; onOpen: (route: string) => void }) {
  if (!tasks.length) {
    return (
      <div className="dlp-calm">
        <span>
          <CheckOutlined />
        </span>
        <b>{tr("Сейчас нет задач, требующих действия")}</b>
        <Muted>{tr("Это не подтверждает полную защиту: проверьте раздел «Покрытие защиты».")}</Muted>
      </div>
    );
  }
  return (
    <div>
      {tasks.map((task) => (
        <button key={task.key} type="button" className="dlp-task" onClick={() => onOpen(task.route)}>
          <span className={'dlp-task-count is-' + task.level}>{formatNumber(task.count)}</span>
          <span className="dlp-task-text">
            <b>{task.title}</b>
            <Muted>{task.hint}</Muted>
          </span>
          <RightOutlined />
        </button>
      ))}
    </div>
  );
}

/** Events per channel on one scale; a line leads to the events of that channel. */
function ChannelBars({ channels, onOpen }: { channels: Record<string, number>; onOpen?: (channel: string) => void }) {
  const keys = [...policyChannels].sort((a, b) => (channels[b] ?? 0) - (channels[a] ?? 0));
  const top = Math.max(1, ...keys.map((key) => channels[key] ?? 0));
  return (
    <div className={grid.list}>
      {keys.map((key) => (
        <ShareRow key={key} label={channelLabel[key]} value={channels[key] ?? 0} top={top} onClick={onOpen && (() => onOpen(key))} />
      ))}
    </div>
  );
}

export function DashboardPage() {
  const { can, navigate } = useApp();
  const [days, setDays] = useState(7);
  const [open, setOpen] = useState('');
  const investigator = can('read');
  const summary = useLoader<Row>(() => api('/reports/summary?days=' + days), [days], 60);
  // The newest incidents for the table, and the counts the server makes of the open critical incidents and of those
  // nobody has taken: no page of the list holds them all.
  const incidents = useLoader<{ recent: Row[]; critical: number; unassigned: number }>(
    () =>
      investigator
        ? Promise.all([
            api<Row>('/incidents' + query({ view: 'all', limit: 5 })),
            api<Row>('/incidents' + query({ view: 'open', severity: 'critical', limit: 1 })),
            api<Row>('/incidents' + query({ view: 'unassigned', limit: 1 })),
          ]).then(([recent, critical, unassigned]) => ({
            recent: (recent.items ?? []) as Row[],
            critical: Number(critical.total ?? 0),
            unassigned: Number(unassigned.total ?? 0),
          }))
        : Promise.resolve({ recent: [], critical: 0, unassigned: 0 }),
    [],
    60,
  );
  const alerts = useLoader<Row>(() => (investigator ? api('/operations/alerts' + query({ status: 'active', limit: 1 })) : Promise.resolve({ total: 0 })), [], 60);
  const s = summary.data;
  const reload = () => Promise.all([summary.reload(), incidents.reload(), alerts.reload()]);

  const tasks = useMemo<Task[]>(() => {
    if (!s) return [];
    const critical = incidents.data?.critical ?? 0;
    const unassigned = incidents.data?.unassigned ?? 0;
    const candidates: Task[] = [
      { key: 'critical', count: critical, level: 'danger', title: tr("Открытые критические инциденты"), hint: tr("Проверить в первую очередь"), route: 'incidents?view=open&severity=critical' },
      { key: 'unassigned', count: unassigned, level: 'severe', title: tr("Инциденты без ответственного"), hint: tr("Назначить аналитика"), route: 'incidents?view=unassigned' },
      { key: 'alerts', count: alerts.data?.total ?? 0, level: 'severe', title: tr("Оперативные тревоги"), hint: tr("Сбои связи, доставки политик, сроков или резервных копий"), route: 'alerts' },
      { key: 'attention', count: s.attention, level: 'severe', title: tr("Устройства требуют внимания"), hint: tr("Агент сообщает о проблеме"), route: 'endpoints?status=attention' },
      { key: 'agent_stopped', count: s.agent_stopped ?? 0, level: 'severe', title: tr("Агент удалён или остановлен"), hint: tr("Компьютер молчит, а его агент был остановлен или удалён"), route: 'endpoints?status=agent_stopped' },
      { key: 'offline', count: s.offline, level: 'none', title: tr("Устройства не в сети"), hint: tr("Агент давно не выходил на связь"), route: 'endpoints?status=offline' },
      { key: 'unregistered', count: s.unregistered, level: 'none', title: tr("Устройства без регистрации"), hint: tr("Регистрация отозвана или не завершена"), route: 'endpoints?status=unregistered' },
      { key: 'outdated', count: s.outdated, level: 'none', title: tr("Агенты версии ниже {0}", s.agent_target_version), hint: tr("Запланировать обновление"), route: 'endpoints' },
    ];
    return candidates.filter((task) => task.count > 0);
  }, [s, incidents.data, alerts.data]);

  const severityPanel = s && (
    <Panel title={tr("Критичность инцидентов")} description={tr("За период: {0}", formatNumber(s.incidents))}>
      <SeverityChart severity={s.severity} total={s.incidents} />
    </Panel>
  );
  const channelPanel = s && (
    <Panel title={tr("Каналы контроля")} description={tr("События за период")}>
      <ChannelBars channels={s.channels} onOpen={investigator ? (channel) => navigate('events?channel=' + channel) : undefined} />
    </Panel>
  );

  return (
    <Page
      title={tr("Обзор")}
      description={tr("Что требует действия и как работает защита.")}
      actions={
        <>
          <PeriodSelect days={days} onChange={setDays} />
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
              icon={<AlertOutlined />}
              danger={s.open_incidents > 0}
              onClick={investigator ? () => navigate('incidents?view=open') : undefined}
            />
            <StatCard
              title={tr("Критические инциденты")}
              value={formatNumber(s.severity.critical)}
              hint={tr("Зарегистрированы за период")}
              icon={<WarningOutlined />}
              danger={s.severity.critical > 0}
              onClick={investigator ? () => navigate('incidents?view=all&severity=critical') : undefined}
            />
            <StatCard
              title={tr("Защищаемые устройства")}
              value={formatNumber(s.endpoints)}
              hint={tr("{0} активны · {1} не в сети", s.active, s.offline + (s.agent_stopped ?? 0))}
              icon={<DesktopOutlined />}
              onClick={investigator ? () => navigate('endpoints') : undefined}
            />
            <StatCard
              title={tr("События за период")}
              value={formatNumber(s.events)}
              hint={tr("Все каналы контроля")}
              icon={<ThunderboltOutlined />}
              trend={s.trend.map((day: Row) => day.events ?? 0)}
              onClick={investigator ? () => navigate('events') : undefined}
            />
          </div>
          {investigator && (
            <div className={grid.two}>
              <Panel flush title={tr("Требует внимания")} description={tr("Самое срочное сверху")}>
                <TaskList tasks={tasks} onOpen={navigate} />
              </Panel>
              {severityPanel}
            </div>
          )}
          <div className={grid.two}>
            <Panel title={tr("Динамика событий")} description={tr("События и новые инциденты по дням, UTC")}>
              <TrendChart trend={s.trend} />
            </Panel>
            {investigator ? channelPanel : severityPanel}
          </div>
          {investigator && (
            <Panel
              flush
              title={tr("Последние инциденты")}
              description={tr("Срабатывания правил, требующие проверки")}
              actions={
                <Button appearance="subtle" onClick={() => navigate('incidents')}>
                  
                  {tr("Все инциденты")}
                </Button>
              }
            >
              <DataTable
                label={tr("Последние инциденты")}
                columns={incidentColumns}
                rows={incidents.data?.recent ?? []}
                rowKey={(row) => row.id}
                onOpen={(row) => setOpen(row.id)}
                activeKey={open}
                loading={incidents.loading}
                empty={<EmptyState title={tr("Инцидентов пока нет")} />}
              />
            </Panel>
          )}
          <div className={grid.thirds}>
            <Panel
              title={tr("Состояние агентов")}
              actions={
                investigator ? (
                  <Button appearance="subtle" onClick={() => navigate('endpoints')}>
                    
                    {tr("Открыть реестр")}
                  </Button>
                ) : undefined
              }
            >
              <div className={grid.list}>
                <ProgressBar value={s.endpoints ? s.active / s.endpoints : 0} thickness="large" aria-label={tr("Доля активных агентов")} />
                <KeyValues
                  items={[
                    [tr("Активные"), tr("{0} из {1}", s.active, s.endpoints)],
                    [tr("Не в сети"), s.offline],
                    [endpointStatusLabel.agent_stopped, s.agent_stopped ?? 0],
                    [tr("Требуют внимания"), s.attention],
                    [tr("Версия ниже {0}", s.agent_target_version), s.outdated],
                    [tr("Отключены администратором"), s.disabled],
                    [tr("Не зарегистрированы"), s.unregistered],
                  ]}
                />
              </div>
            </Panel>
            {investigator ? (
              <Panel title={tr("Часто срабатывающие политики")} description={tr("Число событий, совпавших с правилом")}>
                <TopPolicies policies={s.policies} limit={5} />
              </Panel>
            ) : (
              channelPanel
            )}
            <Panel
              title={tr("Последние административные действия")}
              actions={
                can('audit') ? (
                  <Button appearance="subtle" onClick={() => navigate('audit')}>
                    
                    {tr("Журнал аудита")}
                  </Button>
                ) : undefined
              }
            >
              {s.admin_actions.length ? (
                <div className={grid.list}>
                  {s.admin_actions.map((action: Row, index: number) => (
                    <div key={index} className={grid.row}>
                      <span>
                        {auditActionLabel[action.action] ?? action.action}
                        <br />
                        <Muted>{action.actor}</Muted>
                      </span>
                      <Muted>{formatDateTime(action.created_at, true)}</Muted>
                    </div>
                  ))}
                </div>
              ) : (
                <Muted>{can('audit') ? tr("Действий пока нет.") : tr("Доступно ролям с правом чтения аудита.")}</Muted>
              )}
            </Panel>
          </div>
          <Note>{tr("Режим пилота: наличие политики и запись события не доказывают предотвращение передачи. Блокировка USB требует испытания на стенде.")}</Note>
        </>
      )}
      {open && <IncidentSheet incidentId={open} onClose={() => setOpen('')} onChanged={incidents.reload} />}
    </Page>
  );
}
