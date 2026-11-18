import { useState } from 'react';
import { DownloadOutlined } from '@ant-design/icons';
import { api, fileUrl, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { auditActionLabel, formatDateTime, formatNumber, incidentStatusLabel, incidentStatusTone, outcomeLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Busy, Cell, DataTable, EmptyState, ErrorBar, Mono, Note, Page, Panel, RefreshButton, SeverityBadge, StatusBadge, ToneBadge, MenuButton } from '../components/ui';
import { PeriodSelect, SeverityChart, TopPolicies, TrendChart, useChartStyles } from '../components/charts';
import { tr } from '../services/i18n';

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
      title={tr("Отчёты")}
      description={tr("Показатели за период и выгрузки.")}
      actions={
        <>
          <PeriodSelect days={days} onChange={setDays} />
          {can('export') && (
            <MenuButton
              label={tr("Экспорт CSV")}
              icon={<DownloadOutlined />}
              items={[
                { key: 'events', label: tr("События"), onClick: () => window.location.assign(fileUrl('/reports/events.csv')) },
                { key: 'incidents', label: tr("Инциденты"), onClick: () => window.location.assign(fileUrl('/reports/incidents.csv')) },
                { key: 'endpoints', label: tr("Устройства"), onClick: () => window.location.assign(fileUrl('/reports/endpoints.csv')) },
              ]}
            />
          )}
          {can('export') && (
            <MenuButton
              label={tr("Экспорт PDF")}
              icon={<DownloadOutlined />}
              items={[
                { key: 'operational', label: tr("Этот отчёт"), onClick: () => window.location.assign(fileUrl('/reports/operational.pdf?days=' + days)) },
                { key: 'events', label: tr("События"), onClick: () => window.location.assign(fileUrl('/reports/events.pdf')) },
                { key: 'incidents', label: tr("Инциденты"), onClick: () => window.location.assign(fileUrl('/reports/incidents.pdf')) },
                { key: 'endpoints', label: tr("Устройства"), onClick: () => window.location.assign(fileUrl('/reports/endpoints.pdf')) },
              ]}
            />
          )}
          <RefreshButton onClick={() => Promise.all([summary.reload(), report.reload()])} />
        </>
      }
    >
      <ErrorBar message={summary.error || report.error} />
      {(!s || !r) && !summary.error && !report.error && <Busy />}
      {s && r && (
        <>
          <Note>
            
            {tr("Область отчёта:")} {r.scope}. {r.note}
          </Note>
          <div className={styles.two}>
            <Panel title={tr("События по периодам")} description={tr("События и новые инциденты по дням, UTC")}>
              <TrendChart trend={s.trend} />
            </Panel>
            <Panel title={tr("Инциденты по критичности")} description={tr("За период: {0}", formatNumber(s.incidents))}>
              <SeverityChart severity={s.severity} total={s.incidents} />
            </Panel>
          </div>
          <div className={styles.halves}>
            <Panel flush title={tr("Нарушения по подразделениям")}>
              <DataTable
                label={tr("Нарушения по подразделениям")}
                columns={[
                  { key: 'name', title: tr("Подразделение"), render: (d: Row) => d.name, sort: (d: Row) => d.name },
                  { key: 'events', title: tr("События"), render: (d: Row) => formatNumber(d.events), sort: (d: Row) => d.events },
                  { key: 'incidents', title: tr("Инциденты"), render: (d: Row) => formatNumber(d.incidents), sort: (d: Row) => d.incidents },
                ]}
                rows={s.departments}
                rowKey={(row) => row.name}
                empty={<EmptyState title={tr("Подразделений нет")} />}
              />
            </Panel>
            <Panel title={tr("Часто срабатывающие политики")} description={tr("Число событий, совпавших с правилом")}>
              <TopPolicies policies={s.policies} limit={10} />
            </Panel>
          </div>
          <div className={styles.halves}>
            <Panel flush title={tr("Устройства без связи")} count={r.offline.length} description={tr("Агент не выходил на связь дольше установленного порога")}>
              <DataTable
                label={tr("Устройства без связи")}
                pageSize={10}
                columns={[
                  { key: 'host', title: tr("Компьютер"), render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                  { key: 'seen', title: tr("Последняя связь"), render: (e: Row) => formatDateTime(e.last_seen), sort: (e: Row) => e.last_seen },
                ]}
                rows={r.offline}
                rowKey={(row) => row.hostname + row.last_seen}
                empty={<EmptyState title={tr("Все включённые агенты на связи")} />}
              />
            </Panel>
            <Panel flush title={tr("Устаревшие версии агентов")} count={r.outdated.length} description={tr("Целевая версия агента: {0}", r.agent_target_version)}>
              <DataTable
                label={tr("Устаревшие версии агентов")}
                pageSize={10}
                columns={[
                  { key: 'host', title: tr("Компьютер"), render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                  { key: 'version', title: tr("Версия"), render: (e: Row) => <Mono>v{e.agent_version}</Mono>, sort: (e: Row) => e.agent_version },
                ]}
                rows={r.outdated}
                rowKey={(row) => row.hostname + row.agent_version}
                empty={<EmptyState title={tr("Устаревших версий нет")} />}
              />
            </Panel>
          </div>
          {can('read') && (
            <>
              <Panel flush title={tr("Применение политик")} description={tr("Сколько устройств области подтвердили действующую версию")}>
                <DataTable
                  label={tr("Применение политик")}
                  columns={[
                    { key: 'policy', title: tr("Политика"), render: (p: Row) => p.policy, sort: (p: Row) => p.policy },
                    { key: 'version', title: tr("Версия"), render: (p: Row) => 'v' + p.version },
                    { key: 'mode', title: tr("Режим"), render: (p: Row) => String(p.mode).toUpperCase() },
                    { key: 'targeted', title: tr("Устройств в области"), render: (p: Row) => p.targeted, sort: (p: Row) => p.targeted },
                    {
                      key: 'confirmed',
                      title: tr("Подтвердили"),
                      render: (p: Row) => <ToneBadge tone={p.confirmed === p.targeted ? 'success' : 'warning'}>{p.confirmed} {tr("из")} {p.targeted}</ToneBadge>,
                      sort: (p: Row) => p.confirmed,
                    },
                  ]}
                  rows={r.policy_application}
                  rowKey={(row) => row.policy + row.version}
                  empty={<EmptyState title={tr("Опубликованных политик нет")} />}
                />
              </Panel>
              <Panel flush title={tr("Ошибки применения политик")} count={r.policy_errors.length} description={tr("Компьютеры на связи, не подтвердившие действующую версию")}>
                <DataTable
                  label={tr("Ошибки применения политик")}
                  pageSize={10}
                  columns={[
                    { key: 'host', title: tr("Компьютер"), render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                    { key: 'policy', title: tr("Политика"), render: (e: Row) => e.policy, sort: (e: Row) => e.policy },
                    { key: 'expected', title: tr("Ожидалась"), render: (e: Row) => 'v' + e.expected_version },
                    {
                      key: 'reported',
                      title: tr("Сообщено агентом"),
                      render: (e: Row) => (e.reported_version ? `v${e.reported_version} · ` : '') + (outcomeLabel[e.reported_status] ?? e.reported_status),
                    },
                  ]}
                  rows={r.policy_errors}
                  rowKey={(row) => row.hostname + row.policy}
                  empty={<EmptyState title={tr("Все компьютеры на связи подтвердили свои политики")} />}
                />
              </Panel>
            </>
          )}
          <Panel
            flush
            title={tr("Результаты расследований")}
            description={
              tr("Инцидентов за период: {0}", r.investigations.total) +
              (r.investigations.average_hours_to_close !== null ? tr(" · среднее время до закрытия: {0} ч", r.investigations.average_hours_to_close) : '')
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
              label={tr("Результаты расследований")}
              pageSize={10}
              columns={[
                { key: 'incident', title: tr("Инцидент"), render: (i: Row) => <Cell primary={i.title} secondary={`${i.number} · ${i.department}`} />, sort: (i: Row) => i.title },
                { key: 'severity', title: tr("Критичность"), render: (i: Row) => <SeverityBadge value={i.severity} /> },
                { key: 'status', title: tr("Решение"), render: (i: Row) => <StatusBadge value={i.status} labels={incidentStatusLabel} tones={incidentStatusTone} /> },
                { key: 'assignee', title: tr("Ответственный"), render: (i: Row) => i.assignee || '—' },
                { key: 'resolution', title: tr("Итог расследования"), render: (i: Row) => i.resolution || '—' },
                { key: 'closed', title: tr("Закрыт"), render: (i: Row) => <Cell primary={formatDateTime(i.closed_at, true)} secondary={tr("{0} ч", i.hours_to_close)} />, sort: (i: Row) => i.closed_at },
              ]}
              rows={r.investigations.results}
              rowKey={(row) => row.number}
              empty={<EmptyState title={tr("Завершённых расследований за период нет")} />}
            />
          </Panel>
          {r.false_positives.length > 0 && (
            <Panel flush title={tr("Доля ложных срабатываний по политикам")} description={tr("Из инцидентов, по которым принято решение: подтверждён, закрыт или ложное срабатывание")}>
              <DataTable
                label={tr("Доля ложных срабатываний по политикам")}
                pageSize={10}
                columns={[
                  { key: 'policy', title: tr("Политика"), render: (p: Row) => p.policy, sort: (p: Row) => p.policy },
                  { key: 'incidents', title: tr("Инциденты"), render: (p: Row) => formatNumber(p.incidents), sort: (p: Row) => p.incidents },
                  { key: 'decided', title: tr("С решением"), render: (p: Row) => formatNumber(p.decided), sort: (p: Row) => p.decided },
                  { key: 'false', title: tr("Ложные"), render: (p: Row) => formatNumber(p.false_positive), sort: (p: Row) => p.false_positive },
                  {
                    key: 'share',
                    title: tr("Доля ложных"),
                    render: (p: Row) => (p.share_percent === null ? '—' : <ToneBadge tone={p.share_percent >= 50 ? 'danger' : p.share_percent >= 20 ? 'warning' : 'success'}>{p.share_percent} %</ToneBadge>),
                    sort: (p: Row) => p.share_percent ?? -1,
                  },
                ]}
                rows={r.false_positives}
                rowKey={(row) => row.policy_id}
              />
            </Panel>
          )}
          {r.admin_actions.length > 0 && (
            <Panel flush title={tr("Действия администраторов")} description={tr("Количество записанных действий за период")}>
              <DataTable
                label={tr("Действия администраторов")}
                columns={[
                  { key: 'actor', title: tr("Пользователь"), render: (a: Row) => a.actor, sort: (a: Row) => a.actor },
                  { key: 'total', title: tr("Всего действий"), render: (a: Row) => a.total, sort: (a: Row) => a.total },
                  {
                    key: 'top',
                    title: tr("Чаще всего"),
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
