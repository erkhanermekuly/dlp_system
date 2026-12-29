import { useId, useState } from 'react';
import { channelLabel, formatNumber } from '../services/labels';
import { locale, tr } from '../services/i18n';
import type { Row } from '../services/api';
import { Segments } from './ui';
import { Icon } from './icons';

const shortDate = (date: string) => date.slice(8, 10) + '.' + date.slice(5, 7);
const weekday = (date: string) => new Date(date + 'T12:00:00Z').toLocaleDateString(locale, { weekday: 'short', timeZone: 'UTC' });

export function ReportChart({ summary }: { summary: Row }) {
  const [mode, setMode] = useState('days');
  const channels = Object.entries((summary.channels ?? {}) as Record<string, number>)
    .filter(([, count]) => count > 0).sort((a, b) => b[1] - a[1])
    .map(([id, value]) => ({ id, value, name: channelLabel[id] ?? id }));
  const daily = (summary.trend as Row[]).map(({ date, incidents }) => ({
    id: date, name: summary.trend.length === 7 ? weekday(date) : shortDate(date), value: Number(incidents),
  }));
  const bars = mode === 'days' ? daily : channels;
  const max = Math.max(1, ...bars.map(bar => bar.value));
  const peakIndex = bars.findIndex(bar => bar.value === max);
  const step = mode === 'days' ? Math.max(1, Math.ceil(bars.length / 7)) : 1;
  return (
    <div className="report-glass">
      <section className="glass-plot">
        <Segments label={tr("Отчёты")} value={mode} onChange={setMode} options={[
          { value: 'days', label: tr("Новые инциденты") },
          { value: 'channels', label: tr("Каналы контроля") },
        ]} />
        <div className={"glass-bars mode-" + mode}>
          {bars.map(({ id, name, value }, index) => (
            <div className="glass-slot" key={id} aria-label={name + ' · ' + formatNumber(value)} role="img" title={id + ' · ' + name + ' · ' + formatNumber(value)}>
              <div className={'glass-column' + (value === max ? ' peak' : '')} style={{ height: (value / max * 100) + '%' }}>
                {value > 0 && <i />}
                {(bars.length <= 10 || (value === max && index === peakIndex)) && <strong>{formatNumber(value)}</strong>}
              </div>
              {index % step === 0 && <span>{name}</span>}
            </div>
          ))}
          {!bars.length && <span>0</span>}
        </div>
      </section>
      <section className="glass-shares">
        <div className="glass-total"><Icon name="warning" /><b>{formatNumber(summary.incidents)}</b>{tr("Инциденты за период")}</div>
        <h2>{mode === 'days' ? tr("События") : tr("Доля событий")}</h2>
        {channels.map(({ id, name, value }) => {
          const percent = summary.events ? 100 * value / summary.events : 0;
          return (
            <div className="glass-share" key={id}>
              <span>{name}</span>
              <div><i style={{ width: percent + '%' }} /></div>
              <b>{mode === 'days' ? formatNumber(value) : Math.round(percent) + '%'}</b>
            </div>
          );
        })}
        {!channels.length && <span>0</span>}
      </section>
    </div>
  );
}

export function ActivityWaves({ calendar, series }: { calendar: string[]; series: { label: string; values: number[] }[] }) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, '');
  const max = Math.max(1, ...series.flatMap(row => row.values));
  return (
    <div className="waves">
      {series.map(({ label, values }, index) => {
        const gradient = uid + index;
        const points = values.map((value, i) => [i * 100, 96 - value * 82 / max]);
        const line = points.map(([x, y], i) => i ? `C${x-50},${points[i-1][1]} ${x-50},${y} ${x},${y}` : `M${x},${y}`).join(' ');
        return (
          <div className="wave" key={label}>
            <b>{label}</b>
            <svg viewBox="0 0 600 110" preserveAspectRatio="none" role="img" aria-label={label + ' · ' + values.join(', ')}>
              <defs>
                <linearGradient id={gradient} x2="0" y2="1">
                  <stop stopColor="#8fffe0" /><stop offset="1" stopColor="#04de9c" stopOpacity=".08" />
                </linearGradient>
              </defs>
              <path d={line + ' L600,98 L0,98 Z'} fill={`url(#${gradient})`} />
              <path d={line} fill="none" stroke="#78ffcf" strokeWidth="2" />
              {points.map(([x,y], i) => (
                <circle key={i} cx={x} cy={y} r="5" fill={values[i] === max ? '#ffac39' : '#67ffd0'}>
                  <title>{calendar[i]} · {formatNumber(values[i])}</title>
                </circle>
              ))}
            </svg>
          </div>
        );
      })}
      <div className="wave-axis">{calendar.map(date => <span key={date} title={date}>{weekday(date)}</span>)}</div>
    </div>
  );
}
