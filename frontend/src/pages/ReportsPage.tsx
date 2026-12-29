import { ReportChart } from '../components/GlassCharts';
import { useState } from 'react';
import { Icon } from '../components/icons';
import { api, ApiError, query, withRequestDeadline, type Row } from '../services/api';
import { useLoader, useReportDownload } from '../services/hooks';
import { auditActionLabel, formatNumber, incidentStatusLabel, incidentStatusTone, modeLabel, outcomeLabel, policyDeliveryLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Busy, Button, Cell, DataTable, EmptyState, ErrorBar, Mono, Note, Page, Panel, RefreshButton, SeverityBadge, StatusBadge, ToneBadge, MenuButton } from '../components/ui';
import { PeriodSelect, SeverityChart, TopPolicies, TrendChart, useChartStyles } from '../components/charts';
import { locale, tr } from '../services/i18n';

async function loadPart(path: string, owner: AbortSignal): Promise<{ data?: Row; error: string }> {
  try {
    return { data: await withRequestDeadline((signal) => api(path, 'GET', undefined, { signal }), 30_000, owner), error: '' };
  } catch (problem) {
    return { error: problem instanceof ApiError ? problem.message : tr("Не удалось загрузить отчёт. Повторите попытку.") };
  }
}

const reportClock = new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short', timeZone: 'UTC' });

function reportMoment(value: string, offset: number): string {
  const stamp = Date.parse(value);
  return Number.isFinite(stamp) ? reportClock.format(new Date(stamp + offset * 3_600_000)) : '—';
}

function limitedRows(rows: Row[], total?: number): string {
  return total !== undefined && total > rows.length ? ' ' + tr("Показано {0} из {1} записей.", formatNumber(rows.length), formatNumber(total)) : '';
}

/** Reports of specification 8.5. A department head sees only the own department. */
export function ReportsPage() {
  const styles = useChartStyles();
  const { can, navigate } = useApp();
  const [days, setDays] = useState(30);
  const summary = useLoader(async (signal) => ({ days, ...await loadPart('/reports/summary' + query({ days }), signal) }), [days]);
  const selection = summary.data?.days === days ? summary.data : undefined;
  const report = useLoader(async (signal) => {
    if (!selection) return undefined;
    const bounds = { days, since: selection.data?.since, until: selection.data?.until };
    return { selection, ...await loadPart('/reports/operational' + query(bounds), signal) };
  }, [selection]);
  const files = useReportDownload();
  const details = report.data?.selection === selection ? report.data : undefined;
  const s = selection?.data;
  const r = details?.data;
  const since = s?.since ?? r?.since;
  const until = s?.until ?? r?.until;
  const hasPeriod = typeof since === 'string' && typeof until === 'string' && Number.isFinite(Date.parse(since)) && Number.isFinite(Date.parse(until));
  const filtered = query({ since, until });
  const offset = r?.utc_offset_hours ?? s?.utc_offset_hours ?? 0;
  const documents = [
    { key: 'pdf-operational', label: tr("Отчёт о работе системы"), onClick: () => files.download('/reports/operational.pdf' + query({ days, since, until })) },
    { key: 'pdf-incidents', label: tr("Журнал инцидентов"), onClick: () => files.download('/reports/incidents.pdf' + filtered) },
    { key: 'pdf-events', label: tr("Журнал событий"), onClick: () => files.download('/reports/events.pdf' + filtered) },
  ];
  const timezone = 'UTC' + (offset > 0 ? '+' + offset : offset < 0 ? String(offset) : '');
  return (
    <Page
      title={tr("Отчёты")}
      description={tr("Показатели за период и выгрузки.")}
      actions={
        <>
          <PeriodSelect days={days} onChange={setDays} />
          <RefreshButton onClick={summary.reload} />
          {can('read') && <Button onClick={() => navigate('acts?tab=issued')}>{tr("Выданные документы")}</Button>}
          {can('export') && (
            <MenuButton
              label={tr("Экспорт")}
              icon={<Icon name="download" />}
              disabled={!hasPeriod}
              loading={files.pending}
              sections={[
                {
                  title: tr("Документ PDF"),
                  items: [
                    ...documents,
                    { key: 'pdf-acts', label: tr("Журнал актов"), onClick: () => files.download('/incident-documents/journal.pdf' + filtered) },
                    ...(can('audit') ? [{ key: 'pdf-audit', label: tr("Журнал аудита"), onClick: () => files.download('/reports/audit.pdf' + filtered) }] : []),
                    { key: 'pdf-endpoints', label: tr("Перечень компьютеров"), onClick: () => files.download('/reports/endpoints.pdf') },
                  ],
                },
                {
                  title: tr("Таблица CSV"),
                  items: [
                    { key: 'csv-events', label: tr("События"), onClick: () => files.download('/reports/events.csv' + filtered) },
                    { key: 'csv-incidents', label: tr("Инциденты"), onClick: () => files.download('/reports/incidents.csv' + filtered) },
                    { key: 'csv-endpoints', label: tr("Устройства"), onClick: () => files.download('/reports/endpoints.csv') },
                  ],
                },
              ]}
            />
          )}
        </>
      }
    >
      <ErrorBar message={files.error} />
      <ErrorBar message={selection?.error ? tr("Сводка: {0}", selection.error) : summary.error} onRetry={summary.reload} />
      {!selection && !summary.error && <Busy />}
      {hasPeriod && (
        <Note title={tr("Период отчёта: {0} — {1} ({2})", reportMoment(since, offset), reportMoment(until, offset), timezone)}>
          {tr("Перечень компьютеров составляется на момент выгрузки.")}
        </Note>
      )}
      {s && (
        <>
          <ReportChart summary={s} />
          {can('export') && (
            <Panel title={tr("Документ PDF")}>
              {documents.map(item => (
                <div className="report-file" key={item.key}>
                  <Icon name="task" /><span>{item.label}</span>
                  <Button icon={<Icon name="download" />} disabled={!hasPeriod || files.pending} onClick={item.onClick}>PDF</Button>
                </div>
              ))}
            </Panel>
          )}
          <div className={styles.two}>
            <Panel title={tr("События по периодам")} description={tr("События и новые инциденты по дням ({0})", timezone)}>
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
                  { key: 'events', title: tr("События"), render: (d: Row) => formatNumber(d.events), sort: (d: Row) => d.events, width: '120px' },
                  { key: 'incidents', title: tr("Инциденты"), render: (d: Row) => formatNumber(d.incidents), sort: (d: Row) => d.incidents, width: '130px' },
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
        </>
      )}
      <ErrorBar message={details?.error ? tr("Отчёт о работе системы: {0}", details.error) : report.error} onRetry={report.reload} />
      {selection && !details && !report.error && <Busy />}
      {r && (
        <>
          <Note>
            {tr("Область отчёта:")} {r.scope === 'Все подразделения' ? tr("Все подразделения") : r.scope}. {tr(String(r.note ?? ''))}
          </Note>
          <div className={styles.halves}>
            <Panel flush title={tr("Устройства без связи")} count={r.offline_total ?? r.offline.length} description={tr("Агент не выходил на связь дольше установленного порога") + limitedRows(r.offline, r.offline_total)}>
              <DataTable
                label={tr("Устройства без связи")}
                pageSize={10}
                columns={[
                  { key: 'host', title: tr("Компьютер"), render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                  { key: 'seen', title: tr("Последняя связь"), render: (e: Row) => reportMoment(e.last_seen, offset), sort: (e: Row) => e.last_seen, width: '190px' },
                ]}
                rows={r.offline}
                rowKey={(row) => row.endpoint_id ?? row.hostname + row.department + row.last_seen}
                empty={<EmptyState title={tr("Все включённые агенты на связи")} />}
              />
            </Panel>
            <Panel flush title={tr("Устаревшие версии агентов")} count={r.outdated_total ?? r.outdated.length} description={tr("Целевая версия агента: {0}", r.agent_target_version) + limitedRows(r.outdated, r.outdated_total)}>
              <DataTable
                label={tr("Устаревшие версии агентов")}
                pageSize={10}
                columns={[
                  { key: 'host', title: tr("Компьютер"), render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                  { key: 'version', title: tr("Версия"), render: (e: Row) => <Mono>v{e.agent_version}</Mono>, sort: (e: Row) => e.agent_version, width: '130px' },
                ]}
                rows={r.outdated}
                rowKey={(row) => row.endpoint_id ?? row.hostname + row.department + row.agent_version}
                empty={<EmptyState title={tr("Устаревших версий нет")} />}
              />
            </Panel>
          </div>
          {can('read') && (
            <>
              <Panel flush title={tr("Доставка политик")} description={tr("Подтверждения действующей версии от агентов на связи. Для системного запрета USB подтверждается настройка Windows.")}>
                <DataTable
                  label={tr("Доставка политик")}
                  columns={[
                    { key: 'policy', title: tr("Политика"), render: (p: Row) => p.policy, sort: (p: Row) => p.policy },
                    { key: 'version', title: tr("Версия"), render: (p: Row) => 'v' + p.version, width: '100px' },
                    { key: 'mode', title: tr("Режим"), render: (p: Row) => modeLabel[p.mode] ?? p.mode, width: '220px' },
                    { key: 'targeted', title: tr("Устройств в области"), render: (p: Row) => p.targeted, sort: (p: Row) => p.targeted, width: '200px' },
                    {
                      key: 'confirmed',
                      title: tr("Подтвердили"),
                      render: (p: Row) => <ToneBadge tone={p.confirmed !== p.targeted ? 'warning' : p.configuration_only || !p.targeted ? 'informative' : 'success'}>{p.confirmed} {tr("из")} {p.targeted}</ToneBadge>,
                      sort: (p: Row) => p.confirmed,
                      width: '170px',
                    },
                  ]}
                  rows={r.policy_application}
                  rowKey={(row) => row.policy_id ?? row.policy + row.version}
                  empty={<EmptyState title={tr("Опубликованных политик нет")} />}
                />
              </Panel>
              <Panel flush title={tr("Ошибки применения политик")} count={r.policy_errors_total ?? r.policy_errors.length} description={tr("Компьютеры на связи, не подтвердившие действующую версию") + limitedRows(r.policy_errors, r.policy_errors_total)}>
                <DataTable
                  label={tr("Ошибки применения политик")}
                  pageSize={10}
                  columns={[
                    { key: 'host', title: tr("Компьютер"), render: (e: Row) => <Cell primary={e.hostname} secondary={e.department} />, sort: (e: Row) => e.hostname },
                    { key: 'policy', title: tr("Политика"), render: (e: Row) => e.policy, sort: (e: Row) => e.policy },
                    { key: 'expected', title: tr("Ожидалась"), render: (e: Row) => 'v' + e.expected_version, width: '130px' },
                    {
                      key: 'reported',
                      width: '240px',
                      title: tr("Сообщено агентом"),
                      render: (e: Row) => (e.reported_version ? `v${e.reported_version} · ` : '') + (policyDeliveryLabel[e.delivery_state] ?? outcomeLabel[e.reported_status] ?? tr(String(e.reported_status ?? ''))),
                    },
                  ]}
                  rows={r.policy_errors}
                  rowKey={(row) => (row.endpoint_id ?? row.hostname + row.department) + ':' + (row.policy_id ?? row.policy)}
                  empty={<EmptyState title={tr("Все компьютеры на связи подтвердили свои политики")} />}
                />
              </Panel>
            </>
          )}
          <Panel
            flush
            title={tr("Результаты расследований")}
            description={
              tr("Инцидентов за период: {0}", formatNumber(r.investigations.total)) +
              (r.investigations.average_hours_to_close !== null ? tr(" · среднее время до закрытия: {0} ч", formatNumber(r.investigations.average_hours_to_close)) : '') +
              limitedRows(r.investigations.results, r.investigations.results_total)
            }
            actions={
              <Actions>
                {Object.entries(r.investigations.by_status as Record<string, number>).map(([status, count]) => (
                  <ToneBadge key={status} tone={incidentStatusTone[status] ?? 'subtle'}>
                    {incidentStatusLabel[status] ?? status}: {formatNumber(count)}
                  </ToneBadge>
                ))}
              </Actions>
            }
          >
            <DataTable
              label={tr("Результаты расследований")}
              pageSize={10}
              columns={[
                { key: 'incident', title: tr("Инцидент"), render: (i: Row) => <Cell primary={i.title} secondary={`${i.number} · ${i.department}`} truncate />, sort: (i: Row) => i.title },
                { key: 'severity', title: tr("Критичность"), render: (i: Row) => <SeverityBadge value={i.severity} />, width: '168px' },
                { key: 'status', title: tr("Решение"), render: (i: Row) => <StatusBadge value={i.status} labels={incidentStatusLabel} tones={incidentStatusTone} />, width: '180px' },
                { key: 'assignee', title: tr("Ответственный"), render: (i: Row) => i.assignee || '—', width: '160px' },
                { key: 'resolution', title: tr("Итог расследования"), render: (i: Row) => i.resolution || '—', width: '20%' },
                { key: 'closed', title: tr("Закрыт"), render: (i: Row) => <Cell plain primary={reportMoment(i.closed_at, offset)} secondary={tr("{0} ч", formatNumber(i.hours_to_close))} />, sort: (i: Row) => i.closed_at, width: '130px' },
              ]}
              rows={r.investigations.results}
              rowKey={(row) => row.number}
              empty={<EmptyState title={tr("Завершённых расследований за период нет")} />}
            />
          </Panel>
          {can('read') && (
            <Panel flush title={tr("Доля ложных срабатываний по политикам")} description={tr("Из инцидентов, по которым принято решение: подтверждён, закрыт или ложное срабатывание")}>
              <DataTable
                label={tr("Доля ложных срабатываний по политикам")}
                pageSize={10}
                columns={[
                  { key: 'policy', title: tr("Политика"), render: (p: Row) => p.policy, sort: (p: Row) => p.policy },
                  { key: 'incidents', title: tr("Инциденты"), render: (p: Row) => formatNumber(p.incidents), sort: (p: Row) => p.incidents, width: '130px' },
                  { key: 'decided', title: tr("С решением"), render: (p: Row) => formatNumber(p.decided), sort: (p: Row) => p.decided, width: '140px' },
                  { key: 'false', title: tr("Ложные"), render: (p: Row) => formatNumber(p.false_positive), sort: (p: Row) => p.false_positive, width: '120px' },
                  {
                    key: 'share',
                    title: tr("Доля ложных"),
                    render: (p: Row) => (p.share_percent === null ? '—' : <ToneBadge tone={p.share_percent >= 50 ? 'danger' : p.share_percent >= 20 ? 'warning' : 'success'}>{p.share_percent} %</ToneBadge>),
                    sort: (p: Row) => p.share_percent ?? -1,
                    width: '150px',
                  },
                ]}
                rows={r.false_positives}
                rowKey={(row) => row.policy_id}
                empty={<EmptyState title={tr("Инцидентов с решением за период нет")} />}
              />
            </Panel>
          )}
          {can('audit') && (
            <Panel flush title={tr("Действия администраторов")} description={tr("Количество записанных действий за период")}>
              <DataTable
                label={tr("Действия администраторов")}
                columns={[
                  { key: 'actor', title: tr("Пользователь"), render: (a: Row) => a.actor, sort: (a: Row) => a.actor, width: '200px' },
                  { key: 'total', title: tr("Всего действий"), render: (a: Row) => a.total, sort: (a: Row) => a.total, width: '160px' },
                  {
                    key: 'top',
                    title: tr("Чаще всего"),
                    render: (a: Row) => (a.top_actions as Array<[string, number]>).map(([name, count]) => `${auditActionLabel[name] ?? name} × ${count}`).join(', '),
                  },
                ]}
                rows={r.admin_actions}
                rowKey={(row) => row.actor}
                empty={<EmptyState title={tr("Действий за период нет")} />}
              />
            </Panel>
          )}
        </>
      )}
    </Page>
  );
}
