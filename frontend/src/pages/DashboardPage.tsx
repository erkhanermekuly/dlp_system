import { useMemo, useState } from 'react';
import { AlertOutlined, CheckOutlined, DesktopOutlined, RightOutlined, ThunderboltOutlined, WarningOutlined } from '@ant-design/icons';
import { api, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { auditActionLabel, channelLabel, formatDateTime, formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import { PeriodSelect, SeverityChart, ShareRow, TopPolicies, TrendChart, grid } from '../components/charts';
import { Busy, Button, DataTable, EmptyState, ErrorBar, KeyValues, Muted, Note, Page, Panel, ProgressBar, RefreshButton, StatCard } from '../components/ui';
import { IncidentSheet, incidentColumns } from './IncidentsPage';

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
        <b>Сейчас нет задач, требующих действия</b>
        <Muted>Это не подтверждает полную защиту: проверьте раздел «Покрытие защиты».</Muted>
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
  const keys = ['usb', 'file', 'web', 'email', 'print'].sort((a, b) => (channels[b] ?? 0) - (channels[a] ?? 0));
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
  const incidents = useLoader<Row[]>(() => (investigator ? api('/incidents') : Promise.resolve([])), [], 60);
  const alerts = useLoader<Row>(() => (investigator ? api('/operations/alerts' + query({ status: 'active', limit: 1 })) : Promise.resolve({ total: 0 })), [], 60);
  const s = summary.data;
  const reload = () => Promise.all([summary.reload(), incidents.reload(), alerts.reload()]);

  const tasks = useMemo<Task[]>(() => {
    if (!s) return [];
    const active = (incidents.data ?? []).filter((incident) => !['closed', 'false_positive'].includes(incident.status));
    const critical = active.filter((incident) => incident.severity === 'critical').length;
    const unassigned = active.filter((incident) => !incident.assignee).length;
    const candidates: Task[] = [
      { key: 'critical', count: critical, level: 'danger', title: 'Открытые критические инциденты', hint: 'Проверить в первую очередь', route: 'incidents?view=open&severity=critical' },
      { key: 'unassigned', count: unassigned, level: 'severe', title: 'Инциденты без ответственного', hint: 'Назначить аналитика', route: 'incidents?view=unassigned' },
      { key: 'alerts', count: alerts.data?.total ?? 0, level: 'severe', title: 'Оперативные тревоги', hint: 'Сбои связи, доставки политик, сроков или резервных копий', route: 'alerts' },
      { key: 'attention', count: s.attention, level: 'severe', title: 'Устройства требуют внимания', hint: 'Агент сообщает о проблеме', route: 'endpoints?status=attention' },
      { key: 'offline', count: s.offline, level: 'none', title: 'Устройства не в сети', hint: 'Агент давно не выходил на связь', route: 'endpoints?status=offline' },
      { key: 'unregistered', count: s.unregistered, level: 'none', title: 'Устройства без регистрации', hint: 'Регистрация отозвана или не завершена', route: 'endpoints?status=unregistered' },
      { key: 'outdated', count: s.outdated, level: 'none', title: `Агенты версии ниже ${s.agent_target_version}`, hint: 'Запланировать обновление', route: 'endpoints' },
    ];
    return candidates.filter((task) => task.count > 0);
  }, [s, incidents.data, alerts.data]);

  const severityPanel = s && (
    <Panel title="Критичность инцидентов" description={`За период: ${formatNumber(s.incidents)}`}>
      <SeverityChart severity={s.severity} total={s.incidents} />
    </Panel>
  );
  const channelPanel = s && (
    <Panel title="Каналы контроля" description="События за период">
      <ChannelBars channels={s.channels} onOpen={investigator ? (channel) => navigate('events?channel=' + channel) : undefined} />
    </Panel>
  );

  return (
    <Page
      title="Обзор"
      description="Что требует действия и как работает защита."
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
              title="Открытые инциденты"
              value={formatNumber(s.open_incidents)}
              hint="Требуют анализа, за всё время"
              icon={<AlertOutlined />}
              danger={s.open_incidents > 0}
              onClick={investigator ? () => navigate('incidents?view=open') : undefined}
            />
            <StatCard
              title="Критические инциденты"
              value={formatNumber(s.severity.critical)}
              hint="Зарегистрированы за период"
              icon={<WarningOutlined />}
              danger={s.severity.critical > 0}
              onClick={investigator ? () => navigate('incidents?view=all&severity=critical') : undefined}
            />
            <StatCard
              title="Защищаемые устройства"
              value={formatNumber(s.endpoints)}
              hint={`${s.active} активны · ${s.offline} не в сети`}
              icon={<DesktopOutlined />}
              onClick={investigator ? () => navigate('endpoints') : undefined}
            />
            <StatCard
              title="События за период"
              value={formatNumber(s.events)}
              hint="Все каналы контроля"
              icon={<ThunderboltOutlined />}
              trend={s.trend.map((day: Row) => day.events ?? 0)}
              onClick={investigator ? () => navigate('events') : undefined}
            />
          </div>
          {investigator && (
            <div className={grid.two}>
              <Panel flush title="Требует внимания" description="Самое срочное сверху">
                <TaskList tasks={tasks} onOpen={navigate} />
              </Panel>
              {severityPanel}
            </div>
          )}
          <div className={grid.two}>
            <Panel title="Динамика событий" description="События и новые инциденты по дням, UTC">
              <TrendChart trend={s.trend} />
            </Panel>
            {investigator ? channelPanel : severityPanel}
          </div>
          {investigator && (
            <Panel
              flush
              title="Последние инциденты"
              description="Срабатывания правил, требующие проверки"
              actions={
                <Button appearance="subtle" onClick={() => navigate('incidents')}>
                  Все инциденты
                </Button>
              }
            >
              <DataTable
                label="Последние инциденты"
                columns={incidentColumns}
                rows={(incidents.data ?? []).slice(0, 5)}
                rowKey={(row) => row.id}
                onOpen={(row) => setOpen(row.id)}
                activeKey={open}
                loading={incidents.loading}
                empty={<EmptyState title="Инцидентов пока нет" />}
              />
            </Panel>
          )}
          <div className={grid.thirds}>
            <Panel
              title="Состояние агентов"
              actions={
                investigator ? (
                  <Button appearance="subtle" onClick={() => navigate('endpoints')}>
                    Открыть реестр
                  </Button>
                ) : undefined
              }
            >
              <div className={grid.list}>
                <ProgressBar value={s.endpoints ? s.active / s.endpoints : 0} thickness="large" aria-label="Доля активных агентов" />
                <KeyValues
                  items={[
                    ['Активные', `${s.active} из ${s.endpoints}`],
                    ['Не в сети', s.offline],
                    ['Требуют внимания', s.attention],
                    [`Версия ниже ${s.agent_target_version}`, s.outdated],
                    ['Отключены администратором', s.disabled],
                    ['Не зарегистрированы', s.unregistered],
                  ]}
                />
              </div>
            </Panel>
            {investigator ? (
              <Panel title="Часто срабатывающие политики" description="Число событий, совпавших с правилом">
                <TopPolicies policies={s.policies} limit={5} />
              </Panel>
            ) : (
              channelPanel
            )}
            <Panel
              title="Последние административные действия"
              actions={
                can('audit') ? (
                  <Button appearance="subtle" onClick={() => navigate('audit')}>
                    Журнал аудита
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
                <Muted>{can('audit') ? 'Действий пока нет.' : 'Доступно ролям с правом чтения аудита.'}</Muted>
              )}
            </Panel>
          </div>
          <Note>Режим пилота: наличие политики и запись события не доказывают предотвращение передачи. Блокировка USB требует испытания на стенде.</Note>
        </>
      )}
      {open && <IncidentSheet incidentId={open} onClose={() => setOpen('')} onChanged={incidents.reload} />}
    </Page>
  );
}
