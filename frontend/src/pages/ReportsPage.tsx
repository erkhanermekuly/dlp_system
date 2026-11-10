import { useState } from 'react';
import { Button, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger } from '@fluentui/react-components';
import { ArrowDownload20Regular, ArrowSync20Regular } from '@fluentui/react-icons';
import { api, fileUrl, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { auditActionLabel, formatDateTime, formatNumber, incidentStatusLabel, incidentStatusTone, outcomeLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Busy, Cell, DataTable, EmptyState, ErrorBar, Mono, Note, Page, Panel, SeverityBadge, StatusBadge, ToneBadge } from '../components/ui';
import { PeriodSelect, SeverityChart, TopPolicies, TrendChart, useChartStyles } from './DashboardPage';

/** Reports of specification 8.5. A department head sees only the own department. */
export function ReportsPage() {
  const styles = useChartStyles();
  const { can } = useApp();
  const [days, setDays] = useState(30);
  const summary = useLoader<Row>(() => api('/reports/summary?days=' + Math.min(days, 90)), [days]);
  const report = useLoader<Row>(() => api('/reports/operational?days=' + days), [days]);
  const s = summary.data;
  const r = report.data;
  return (
    <Page
      title="Отчёты"
      description="Показатели за период и выгрузки."
      actions={
        <>
          <PeriodSelect days={days} onChange={setDays} />
          {can('export') && (
            <Menu>
              <MenuTrigger disableButtonEnhancement>
                <Button icon={<ArrowDownload20Regular />}>Экспорт CSV</Button>
              </MenuTrigger>
              <MenuPopover>
                <MenuList>
                  <MenuItem onClick={() => window.location.assign(fileUrl('/reports/events.csv'))}>События</MenuItem>
                  <MenuItem onClick={() => window.location.assign(fileUrl('/reports/incidents.csv'))}>Инциденты</MenuItem>
                  <MenuItem onClick={() => window.location.assign(fileUrl('/reports/endpoints.csv'))}>Устройства</MenuItem>
                </MenuList>
              </MenuPopover>
            </Menu>
          )}
          <Button
            icon={<ArrowSync20Regular />}
            onClick={() => {
              void summary.reload();
              void report.reload();
            }}
          >
            Обновить
          </Button>
        </>
      }
    >
      <ErrorBar message={summary.error || report.error} />
      {(!s || !r) && !summary.error && !report.error && <Busy />}
      {s && r && (
        <>
          <Note>
            Область отчёта: {r.scope}. {r.note}
          </Note>
          <div className={styles.two}>
            <Panel title="События по периодам" description="События и новые инциденты по дням, UTC">
              <TrendChart trend={s.trend} />
            </Panel>
            <Panel title="Инциденты по критичности" description={`За период: ${formatNumber(s.incidents)}`}>
              <SeverityChart severity={s.severity} total={s.incidents} />
            </Panel>
          </div>
          <div className={styles.halves}>
            <Panel flush title="Нарушения по подразделениям">
              <DataTable
                label="Нарушения по подразделениям"
                columns={[
                  { key: 'name', title: 'Подразделение', render: (d: Row) => d.name, sort: (d: Row) => d.name },
                  { key: 'events', title: 'События', render: (d: Row) => formatNumber(d.events), sort: (d: Row) => d.events },
                  { key: 'incidents', title: 'Инциденты', render: (d: Row) => formatNumber(d.incidents), sort: (d: Row) => d.incidents },
                ]}
                rows={s.departments}
                rowKey={(row) => row.name}
                empty={<EmptyState title="Подразделений нет" />}
              />
            </Panel>
            <Panel title="Часто срабатывающие политики" description="Число событий, совпавших с правилом">
              <TopPolicies policies={s.policies} limit={10} />
            </Panel>
          </div>
          <div className={styles.halves}>
            <Panel flush title="Устройства без связи" count={r.offline.length} description="Агент не выходил на связь дольше установленного порога">
              <DataTable
                label="Устройства без связи"
                pageSize={10}
                columns={[
                  { key: 'host', title: 'Компьютер', render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                  { key: 'seen', title: 'Последняя связь', render: (e: Row) => formatDateTime(e.last_seen), sort: (e: Row) => e.last_seen },
                ]}
                rows={r.offline}
                rowKey={(row) => row.hostname + row.last_seen}
                empty={<EmptyState title="Все включённые агенты на связи" />}
              />
            </Panel>
            <Panel flush title="Устаревшие версии агентов" count={r.outdated.length} description={`Целевая версия агента: ${r.agent_target_version}`}>
              <DataTable
                label="Устаревшие версии агентов"
                pageSize={10}
                columns={[
                  { key: 'host', title: 'Компьютер', render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                  { key: 'version', title: 'Версия', render: (e: Row) => <Mono>v{e.agent_version}</Mono>, sort: (e: Row) => e.agent_version },
                ]}
                rows={r.outdated}
                rowKey={(row) => row.hostname + row.agent_version}
                empty={<EmptyState title="Устаревших версий нет" />}
              />
            </Panel>
          </div>
          {can('read') && (
            <>
              <Panel flush title="Применение политик" description="Сколько устройств области подтвердили действующую версию">
                <DataTable
                  label="Применение политик"
                  columns={[
                    { key: 'policy', title: 'Политика', render: (p: Row) => p.policy, sort: (p: Row) => p.policy },
                    { key: 'version', title: 'Версия', render: (p: Row) => 'v' + p.version },
                    { key: 'mode', title: 'Режим', render: (p: Row) => String(p.mode).toUpperCase() },
                    { key: 'targeted', title: 'Устройств в области', render: (p: Row) => p.targeted, sort: (p: Row) => p.targeted },
                    {
                      key: 'confirmed',
                      title: 'Подтвердили',
                      render: (p: Row) => <ToneBadge tone={p.confirmed === p.targeted ? 'success' : 'warning'}>{p.confirmed} из {p.targeted}</ToneBadge>,
                      sort: (p: Row) => p.confirmed,
                    },
                  ]}
                  rows={r.policy_application}
                  rowKey={(row) => row.policy + row.version}
                  empty={<EmptyState title="Опубликованных политик нет" />}
                />
              </Panel>
              <Panel flush title="Ошибки применения политик" count={r.policy_errors.length} description="Компьютеры на связи, не подтвердившие действующую версию">
                <DataTable
                  label="Ошибки применения политик"
                  pageSize={10}
                  columns={[
                    { key: 'host', title: 'Компьютер', render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                    { key: 'policy', title: 'Политика', render: (e: Row) => e.policy, sort: (e: Row) => e.policy },
                    { key: 'expected', title: 'Ожидалась', render: (e: Row) => 'v' + e.expected_version },
                    {
                      key: 'reported',
                      title: 'Сообщено агентом',
                      render: (e: Row) => (e.reported_version ? `v${e.reported_version} · ` : '') + (outcomeLabel[e.reported_status] ?? e.reported_status),
                    },
                  ]}
                  rows={r.policy_errors}
                  rowKey={(row) => row.hostname + row.policy}
                  empty={<EmptyState title="Все компьютеры на связи подтвердили свои политики" />}
                />
              </Panel>
            </>
          )}
          <Panel
            flush
            title="Результаты расследований"
            description={
              `Инцидентов за период: ${r.investigations.total}` +
              (r.investigations.average_hours_to_close !== null ? ` · среднее время до закрытия: ${r.investigations.average_hours_to_close} ч` : '')
            }
            actions={
              <Actions>
                {Object.entries(r.investigations.by_status as Record<string, number>).map(([status, count]) => (
                  <ToneBadge key={status} tone={incidentStatusTone[status] ?? 'subtle'}>
                    {incidentStatusLabel[status] ?? status}: {count}
                  </ToneBadge>
                ))}
              </Actions>
            }
          >
            <DataTable
              label="Результаты расследований"
              pageSize={10}
              columns={[
                { key: 'incident', title: 'Инцидент', render: (i: Row) => <Cell primary={i.title} secondary={`${i.number} · ${i.department}`} />, sort: (i: Row) => i.title },
                { key: 'severity', title: 'Критичность', render: (i: Row) => <SeverityBadge value={i.severity} /> },
                { key: 'status', title: 'Решение', render: (i: Row) => <StatusBadge value={i.status} labels={incidentStatusLabel} tones={incidentStatusTone} /> },
                { key: 'assignee', title: 'Ответственный', render: (i: Row) => i.assignee || '—' },
                { key: 'resolution', title: 'Итог расследования', render: (i: Row) => i.resolution || '—' },
                { key: 'closed', title: 'Закрыт', render: (i: Row) => <Cell primary={formatDateTime(i.closed_at, true)} secondary={`${i.hours_to_close} ч`} />, sort: (i: Row) => i.closed_at },
              ]}
              rows={r.investigations.results}
              rowKey={(row) => row.number}
              empty={<EmptyState title="Завершённых расследований за период нет" />}
            />
          </Panel>
          {r.admin_actions.length > 0 && (
            <Panel flush title="Действия администраторов" description="Количество записанных действий за период">
              <DataTable
                label="Действия администраторов"
                columns={[
                  { key: 'actor', title: 'Пользователь', render: (a: Row) => a.actor, sort: (a: Row) => a.actor },
                  { key: 'total', title: 'Всего действий', render: (a: Row) => a.total, sort: (a: Row) => a.total },
                  {
                    key: 'top',
                    title: 'Чаще всего',
                    render: (a: Row) => (a.top_actions as Array<[string, number]>).map(([name, count]) => `${auditActionLabel[name] ?? name} × ${count}`).join(', '),
                  },
                ]}
                rows={r.admin_actions}
                rowKey={(row) => row.actor}
              />
            </Panel>
          )}
        </>
      )}
    </Page>
  );
}
