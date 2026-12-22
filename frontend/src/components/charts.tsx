/** Charts and layout grids shared by the overview and the reports. */
import type { CSSProperties } from 'react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { Row } from '../services/api';
import { formatNumber, severityLabel } from '../services/labels';
import { chartColors } from '../theme';
import { EmptyState, FilterSelect, Muted, ProgressBar, SeverityMark } from './ui';
import { tr } from '../services/i18n';

/** Class names of the page grids (see app.css). */
export const grid = { stats: 'dlp-stats', two: 'dlp-grid-two', halves: 'dlp-grid-halves', list: 'dlp-rows', row: 'dlp-row' };
export const useChartStyles = () => grid;

const isoDay = /^\d{4}-\d{2}-\d{2}/;
const shortDay = (value: string) => value.slice(8, 10) + '.' + value.slice(5, 7);
const axis = { axisLine: false, tickLine: false, fontSize: 12.5, tick: { fill: 'var(--dlp-text-3)' } } as const;

/** Hint over a chart, drawn with the theme colours. */
function ChartHint({ active, payload, label }: { active?: boolean; payload?: ReadonlyArray<{ name?: unknown; value?: unknown }>; label?: unknown }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="dlp-chart-hint">
      {typeof label === 'string' && isoDay.test(label) && <small>{shortDay(label)}</small>}
      {payload.map((item) => (
        <b key={String(item.name)}>
          {String(item.name)}: {formatNumber(Number(item.value))}
        </b>
      ))}
    </div>
  );
}

/**
 * Events and incidents per calendar day. Two charts with a common time axis, not two series on one scale:
 * there are dozens of events for every incident, and on a shared axis the incidents lie flat along zero.
 */
export function TrendChart({ trend }: { trend: Row[] }) {
  const total = (key: string) => trend.reduce((sum, day) => sum + (day[key] ?? 0), 0);
  return (
    <div className="dlp-trend">
      <div className="dlp-row">
        <b>{tr("События")}</b>
        <Muted>{tr("всего")} {formatNumber(total('events'))}</Muted>
      </div>
      <div className="dlp-chart" style={{ height: 170 }}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={trend} syncId="daily-trend" margin={{ top: 6, right: 4, left: 0, bottom: 6 }}>
            <CartesianGrid vertical={false} stroke={chartColors.grid} />
            <XAxis dataKey="date" hide />
            <YAxis width={36} allowDecimals={false} {...axis} />
            <Tooltip content={<ChartHint />} cursor={{ stroke: 'var(--dlp-border)' }} />
            <Area isAnimationActive={false} type="linear" name={tr("События")} dataKey="events" stroke={chartColors.line} strokeWidth={3} fill={chartColors.bars} fillOpacity={0.3} dot={false} activeDot={{ r: 4, fill: chartColors.line, strokeWidth: 0 }} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <div className="dlp-row">
        <b>{tr("Новые инциденты")}</b>
        <Muted>{tr("всего")} {formatNumber(total('incidents'))}</Muted>
      </div>
      <div className="dlp-chart" style={{ height: 104 }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={trend} syncId="daily-trend" margin={{ top: 4, right: 4, left: 0, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke={chartColors.grid} />
            <XAxis dataKey="date" tickFormatter={shortDay} minTickGap={16} {...axis} />
            <YAxis width={36} allowDecimals={false} {...axis} />
            <Tooltip content={<ChartHint />} cursor={{ fill: 'var(--dlp-surface-2)' }} />
            <Bar isAnimationActive={false} name={tr("Новые инциденты")} dataKey="incidents" fill={chartColors.line} maxBarSize={28} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

/** Incidents opened in the period, by severity: their shares in one bar, and what every part is. */
export function SeverityChart({ severity, total }: { severity: Record<string, number>; total: number }) {
  if (!total) return <EmptyState title={tr("Инцидентов за период нет")} />;
  const data = Object.keys(severityLabel).map((key) => ({ key, name: severityLabel[key], value: severity[key] ?? 0, look: { '--tone': chartColors.severity[key] } as CSSProperties }));
  return (
    <>
      <div className="dlp-severity-bar" aria-hidden>
        {data.map((entry) => entry.value > 0 && <i key={entry.key} className={entry.key === 'critical' || entry.key === 'high' ? undefined : 'is-hollow'} style={{ ...entry.look, flexGrow: entry.value }} />)}
      </div>
      <div>
        {data.map((entry) => (
          <div key={entry.key} className="dlp-legend" style={entry.look}>
            <SeverityMark value={entry.key} />
            <span>{entry.name}</span>
            <b>{formatNumber(entry.value)}</b>
          </div>
        ))}
      </div>
    </>
  );
}

/** A named share: label, number and a bar on the common scale of the list. */
function ShareRow({ label, value, top, onClick }: { label: string; value: number; top: number; onClick?: () => void }) {
  const content = (
    <>
      <div className="dlp-row">
        <span>{label}</span>
        <b>{formatNumber(value)}</b>
      </div>
      <ProgressBar value={top ? value / top : 0} aria-label={label} />
    </>
  );
  return onClick ? (
    <button type="button" className="dlp-share" onClick={onClick}>
      {content}
    </button>
  ) : (
    <div>{content}</div>
  );
}

export function TopPolicies({ policies, limit }: { policies: Row[]; limit: number }) {
  const matched = policies.filter((policy) => policy.matches > 0).slice(0, limit);
  if (!matched.length) return <Muted>{tr("За период срабатываний нет.")}</Muted>;
  return (
    <div className="dlp-rows">
      {matched.map((policy) => (
        <ShareRow key={policy.id} label={policy.name} value={policy.matches} top={matched[0].matches} />
      ))}
    </div>
  );
}

export function PeriodSelect({ days, onChange }: { days: number; onChange: (days: number) => void }) {
  return (
    <FilterSelect emphasize={false} aria-label={tr("Период")} value={String(days)} onChange={(_, data) => onChange(Number(data.value))}>
      <option value="1">{tr("Сегодня")}</option>
      <option value="7">{tr("Последние 7 дней")}</option>
      <option value="30">{tr("Последние 30 дней")}</option>
      <option value="90">{tr("Последние 90 дней")}</option>
    </FilterSelect>
  );
}
