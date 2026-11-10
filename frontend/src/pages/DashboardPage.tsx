import { useState } from 'react';
import { Button, Caption1, ProgressBar, Select, Text, makeStyles, tokens } from '@fluentui/react-components';
import { ArrowSync20Regular, Desktop20Regular, Pulse20Regular, ShieldError20Regular, Warning20Regular } from '@fluentui/react-icons';
import { Area, AreaChart, CartesianGrid, Cell as PieCell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { auditActionLabel, channelLabel, formatDateTime, formatNumber, severityLabel } from '../services/labels';
import { chartColors } from '../theme';
import { useApp } from '../components/app-context';
import { Busy, DataTable, EmptyState, ErrorBar, KeyValues, Muted, Note, Page, Panel, StatCard } from '../components/ui';
import { IncidentSheet, incidentColumns } from './IncidentsPage';

export const useChartStyles = makeStyles({
  stats: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: tokens.spacingHorizontalL },
  two: { display: 'grid', gridTemplateColumns: 'minmax(0, 2fr) minmax(0, 1fr)', gap: tokens.spacingHorizontalL, '@media (max-width: 1100px)': { gridTemplateColumns: 'minmax(0, 1fr)' } },
  halves: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: tokens.spacingHorizontalL },
  chart: { height: '260px', color: tokens.colorNeutralForeground3 },
  donut: { height: '180px' },
  legend: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
  legendRow: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalS },
  dot: { width: '10px', height: '10px', borderRadius: tokens.borderRadiusCircular, flexShrink: 0 },
  grow: { flexGrow: 1 },
  list: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  row: { display: 'flex', justifyContent: 'space-between', gap: tokens.spacingHorizontalM, alignItems: 'baseline' },
});

/** Events and incidents per day (UTC). */
export function TrendChart({ trend }: { trend: Row[] }) {
  const styles = useChartStyles();
  return (
    <div className={styles.chart}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={trend} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
          <defs>
            <linearGradient id="events-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={chartColors.events} stopOpacity={0.25} />
              <stop offset="100%" stopColor={chartColors.events} stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 4" vertical={false} stroke={chartColors.grid} strokeOpacity={0.3} />
          <XAxis dataKey="date" tickFormatter={(value: string) => value.slice(8) + '.' + value.slice(5, 7)} axisLine={false} tickLine={false} fontSize={12} tick={{ fill: 'currentColor' }} />
          <YAxis allowDecimals={false} axisLine={false} tickLine={false} fontSize={12} tick={{ fill: 'currentColor' }} />
          <Tooltip labelFormatter={(value) => String(value)} />
          <Area isAnimationActive={false} name="События" type="monotone" dataKey="events" stroke={chartColors.events} strokeWidth={2} fill="url(#events-fill)" />
          <Area isAnimationActive={false} name="Новые инциденты" type="monotone" dataKey="incidents" stroke={chartColors.incidents} strokeWidth={2} fill="transparent" />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Incidents opened in the period, by severity. */
export function SeverityChart({ severity, total }: { severity: Record<string, number>; total: number }) {
  const styles = useChartStyles();
  const data = Object.keys(severityLabel).map((key) => ({ key, name: severityLabel[key], value: severity[key] ?? 0 }));
  return (
    <>
      <div className={styles.donut}>
        {total ? (
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={data} dataKey="value" nameKey="name" innerRadius={52} outerRadius={78} paddingAngle={2} isAnimationActive={false} stroke="none">
                {data.map((entry) => (
                  <PieCell key={entry.key} fill={chartColors.severity[entry.key]} />
                ))}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        ) : (
          <EmptyState title="Инцидентов за период нет" />
        )}
      </div>
      <div className={styles.legend}>
        {data.map((entry) => (
          <div key={entry.key} className={styles.legendRow}>
            <span className={styles.dot} style={{ backgroundColor: chartColors.severity[entry.key] }} />
            <Text className={styles.grow}>{entry.name}</Text>
            <Text weight="semibold">{formatNumber(entry.value)}</Text>
          </div>
        ))}
      </div>
    </>
  );
}

export function TopPolicies({ policies, limit }: { policies: Row[]; limit: number }) {
  const styles = useChartStyles();
  const matched = policies.filter((policy) => policy.matches > 0).slice(0, limit);
  if (!matched.length) return <Muted>За период срабатываний нет.</Muted>;
  const top = matched[0].matches;
  return (
    <div className={styles.list}>
      {matched.map((policy) => (
        <div key={policy.id}>
          <div className={styles.row}>
            <Text>{policy.name}</Text>
            <Text weight="semibold">{formatNumber(policy.matches)}</Text>
          </div>
          <ProgressBar value={policy.matches / top} thickness="medium" aria-label={policy.name} />
        </div>
      ))}
    </div>
  );
}

export function PeriodSelect({ days, onChange }: { days: number; onChange: (days: number) => void }) {
  return (
    <Select aria-label="Период" value={String(days)} onChange={(_, data) => onChange(Number(data.value))}>
      <option value="1">Последние 24 часа</option>
      <option value="7">Последние 7 дней</option>
      <option value="30">Последние 30 дней</option>
      <option value="90">Последние 90 дней</option>
    </Select>
  );
}

export function DashboardPage() {
  const styles = useChartStyles();
  const { can, navigate } = useApp();
  const [days, setDays] = useState(7);
  const [open, setOpen] = useState('');
  const summary = useLoader<Row>(() => api('/reports/summary?days=' + days), [days], 60);
  const incidents = useLoader<Row[]>(() => (can('read') ? api('/incidents') : Promise.resolve([])), [], 60);
  const s = summary.data;
  const reload = () => {
    void summary.reload();
    void incidents.reload();
  };
  return (
    <Page
      title="Обзор"
      description="Состояние защиты и события безопасности за выбранный период."
      actions={
        <>
          <PeriodSelect days={days} onChange={setDays} />
          <Button icon={<ArrowSync20Regular />} onClick={reload}>
            Обновить
          </Button>
        </>
      }
    >
      <ErrorBar message={summary.error} onRetry={summary.reload} />
      {!s && !summary.error && <Busy />}
      {s && (
        <>
          <div className={styles.stats}>
            <StatCard title="Защищаемые устройства" value={formatNumber(s.endpoints)} hint={`${s.active} активны · ${s.offline} не в сети`} icon={<Desktop20Regular />} />
            <StatCard title="События за период" value={formatNumber(s.events)} hint="Все каналы контроля" icon={<Pulse20Regular />} />
            <StatCard title="Открытые инциденты" value={formatNumber(s.open_incidents)} hint="Требуют анализа, за всё время" icon={<ShieldError20Regular />} />
            <StatCard title="Критические инциденты" value={formatNumber(s.severity.critical)} hint="Зарегистрированы за период" icon={<Warning20Regular />} />
          </div>
          <div className={styles.two}>
            <Panel title="Динамика событий" description="События и новые инциденты по дням, UTC">
              <TrendChart trend={s.trend} />
            </Panel>
            <Panel title="Критичность инцидентов" description={`За период: ${formatNumber(s.incidents)}`}>
              <SeverityChart severity={s.severity} total={s.incidents} />
            </Panel>
          </div>
          {can('read') && (
            <Panel
              flush
              title="Последние инциденты"
              description="Срабатывания правил, требующие проверки"
              actions={<Button onClick={() => navigate('incidents')}>Все инциденты</Button>}
            >
              <DataTable
                label="Последние инциденты"
                columns={incidentColumns}
                rows={(incidents.data ?? []).slice(0, 5)}
                rowKey={(row) => row.id}
                onOpen={(row) => setOpen(row.id)}
                loading={incidents.loading}
                empty={<EmptyState title="Инцидентов пока нет" />}
              />
            </Panel>
          )}
          <div className={styles.halves}>
            <Panel title="Каналы контроля" description="События за период">
              <KeyValues items={['usb', 'file', 'web', 'email', 'print'].map((channel) => [channelLabel[channel], formatNumber(s.channels[channel])])} />
            </Panel>
            <Panel title="Состояние агентов" actions={can('read') ? <Button onClick={() => navigate('endpoints')}>Открыть реестр</Button> : undefined}>
              <div className={styles.list}>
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
            <Panel title="Часто срабатывающие политики" description="Число событий, совпавших с правилом">
              {can('read') ? <TopPolicies policies={s.policies} limit={5} /> : <Muted>Сведения о политиках доступны службе безопасности.</Muted>}
            </Panel>
            <Panel
              title="Последние административные действия"
              actions={can('audit') ? <Button onClick={() => navigate('audit')}>Журнал аудита</Button> : undefined}
            >
              {s.admin_actions.length ? (
                <div className={styles.list}>
                  {s.admin_actions.map((action: Row, index: number) => (
                    <div key={index} className={styles.row}>
                      <span>
                        <Text>{auditActionLabel[action.action] ?? action.action}</Text>
                        <div>
                          <Caption1>{action.actor}</Caption1>
                        </div>
                      </span>
                      <Caption1>{formatDateTime(action.created_at, true)}</Caption1>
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
