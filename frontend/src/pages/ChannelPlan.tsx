import { useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import type { Row } from '../services/api';
import { channelLabel, formatNumber } from '../services/labels';
import { tr } from '../services/i18n';

/*
 * The plan of the overview. The building is the university seen by the system: every department with events is a room, its
 * area is the number of its events; every channel is a door with a place of its own, its width is the number of the events
 * of the channel, and an open door throws light outside. The new incidents of a channel lie in its light. The picture is
 * measured in pixels of the page, so its words keep their size at any width.
 */

const HEIGHT = 606;
const WALL = 9;
/** Below this width the doors and their names do not stand beside each other: the page shows a list instead. */
export const PLAN_WIDTH = 860;
const top = 146;
const bottom = 490;
const middle = (top + bottom) / 2;
/** Rooms of the plan at most; the smallest departments share the last one. */
const ROOMS = 7;

type Side = 'left' | 'right' | 'top' | 'bottom';
/** Where the door of a channel is: a channel keeps its place, so a reader comes back to it by habit. */
const doors: Array<{ channel: string; side: Side }> = [
  { channel: 'file', side: 'right' },
  { channel: 'usb', side: 'left' },
  { channel: 'web', side: 'top' },
  { channel: 'email', side: 'top' },
  { channel: 'download', side: 'bottom' },
  { channel: 'print', side: 'bottom' },
  { channel: 'app', side: 'bottom' },
  { channel: 'screen', side: 'bottom' },
  { channel: 'clipboard', side: 'bottom' },
];

const severities = ['critical', 'high', 'medium', 'low'];

interface Box {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface Room extends Box {
  name: string;
  events: number;
  incidents: number;
}

/** Splits a box between the values by area, rows of the shorter side first: the rooms stay close to squares. */
function split(values: number[], box: Box): Box[] {
  const total = values.reduce((sum, value) => sum + value, 0);
  const areas = values.map((value) => (value / total) * box.width * box.height);
  const out: Box[] = [];
  let rest = { ...box };
  for (let start = 0; start < areas.length; ) {
    const across = rest.width >= rest.height;
    const side = across ? rest.height : rest.width;
    const worst = (row: number[]) => {
      const depth = row.reduce((sum, area) => sum + area, 0) / side;
      return Math.max(...row.map((area) => Math.max(depth / (area / depth), area / depth / depth)));
    };
    let end = start + 1;
    while (end < areas.length && worst(areas.slice(start, end + 1)) <= worst(areas.slice(start, end))) end++;
    const row = areas.slice(start, end);
    const depth = row.reduce((sum, area) => sum + area, 0) / side;
    let along = 0;
    for (const area of row) {
      const length = area / depth;
      out.push(across ? { x: rest.x, y: rest.y + along, width: depth, height: length } : { x: rest.x + along, y: rest.y, width: length, height: depth });
      along += length;
    }
    rest = across ? { ...rest, x: rest.x + depth, width: rest.width - depth } : { ...rest, y: rest.y + depth, height: rest.height - depth };
    start = end;
  }
  return out;
}

function roomsOf(departments: Row[], box: Box): Room[] {
  const busy = departments.filter((item) => item.events > 0).sort((a, b) => b.events - a.events);
  if (!busy.length) return [];
  const own = busy.length > ROOMS ? busy.slice(0, ROOMS - 1) : busy;
  const others = busy.slice(own.length);
  const shown = own.map((item) => ({ name: String(item.name || tr("Без подразделения")), events: Number(item.events), incidents: Number(item.incidents ?? 0) }));
  if (others.length) {
    const sum = (key: string) => others.reduce((total, item) => total + Number(item[key] ?? 0), 0);
    shown.push({ name: tr("Остальные подразделения: {0}", others.length), events: sum('events'), incidents: sum('incidents') });
  }
  const boxes = split(shown.map((item) => item.events), box);
  return shown.map((item, index) => ({ ...item, ...boxes[index] }));
}

/** The width of the element, followed while the window changes; 0 until it is measured. */
export function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const measure = () => setWidth(Math.floor(element.clientWidth));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

const points = (list: number[][]) => list.map(([x, y]) => `${Math.round(x * 10) / 10},${Math.round(y * 10) / 10}`).join(' ');

/** The mark of an incident in the light of a door, about a point. */
function Mark({ severity, x, y }: { severity: string; x: number; y: number }) {
  const at = `translate(${x} ${y})`;
  if (severity === 'critical') return <path transform={at} d="M0-9l9 9-9 9-9-9z" fill="var(--dlp-door-critical)" />;
  if (severity === 'high') return <path transform={at} d="M-7-7h14v14h-14z" fill="var(--dlp-door-high)" />;
  if (severity === 'medium') return <path transform={at} d="M-5.500-5.500h11v11h-11z" fill="none" stroke="var(--dlp-door-medium)" strokeWidth="3" />;
  return <circle transform={at} r="5" fill="none" stroke="var(--dlp-door-low)" strokeWidth="2" />;
}

/** The incidents of a door: each one while they fit across it, otherwise one mark of a severity and their number. */
function marksOf(counts: Record<string, number>, width: number): Array<{ severity: string; count?: number }> {
  const present = severities.filter((severity) => counts[severity] > 0);
  const each = present.flatMap((severity) => Array.from({ length: Math.min(counts[severity], 99) }, () => ({ severity })));
  if (each.length <= Math.floor(width / 25)) return each;
  return present.length <= Math.floor(width / 25) ? present.map((severity) => ({ severity, count: counts[severity] })) : [];
}

export function ChannelPlan({
  width,
  channels,
  incidents,
  departments,
  events,
  onOpen,
}: {
  width: number;
  channels: Record<string, number>;
  incidents: Record<string, Record<string, number>>;
  departments: Row[];
  /** All the events of the period: the share of a channel is counted of them. */
  events: number;
  onOpen?: (channel: string) => void;
}) {
  const left = 232;
  const right = width - 318;
  const span = right - left;
  const slot = span / 5;
  // One scale for every door, so that their widths compare: the largest one that lets each door stay in its place.
  const room: Record<Side, number> = { right: 170, left: 170, top: Math.min(150, span / 2 - 190), bottom: slot * 0.6 };
  const scale = Math.min(...doors.map(({ channel, side }) => (channels[channel] > 0 ? room[side] / channels[channel] : Infinity)));
  let tops = 0;
  let bottoms = 0;
  const placed = doors.map(({ channel, side }) => {
    const count = channels[channel] ?? 0;
    const size = count > 0 ? Math.max(8, count * scale) : 0;
    const start =
      side === 'left' || side === 'right' ? middle - size / 2 : side === 'top' ? left + 44 + tops++ * (span / 2) : left + slot * (bottoms++ + 0.5) - size / 2;
    return { channel, side, count, size, start, end: start + size, found: incidents[channel] ?? {} };
  });
  const open = placed.filter((door) => door.count > 0);
  const inner = { x: left + 26, y: top + 26, width: span - 52, height: bottom - top - 52 };
  const rooms = roomsOf(departments, inner);

  /** The light of an open door in three steps: the farther from the door, the weaker. */
  const light = ({ channel, side, start, end }: (typeof placed)[number]) => {
    const [length, spread] = side === 'right' ? [128, 30] : side === 'left' ? [112, 26] : side === 'top' ? [82, 20] : [22, 6];
    return [1, 0.66, 0.34].map((part, step) => {
      const far = WALL + length * part;
      const wide = spread * part;
      const shape =
        side === 'right'
          ? [[right, start], [right + far, start - wide], [right + far, end + wide], [right, end]]
          : side === 'left'
            ? [[left, start], [left - far, start - wide], [left - far, end + wide], [left, end]]
            : side === 'top'
              ? [[start, top], [start - wide, top - far], [end + wide, top - far], [end, top]]
              : [[start, bottom], [start - wide, bottom + far], [end + wide, bottom + far], [end, bottom]];
      return <polygon key={channel + step} points={points(shape)} fill={`var(--dlp-glow-${3 - step})`} />;
    });
  };

  /** The outer walls with the open doors cut out of them. */
  const walls = (['top', 'bottom', 'left', 'right'] as Side[]).map((side) => {
    const flat = side === 'top' || side === 'bottom';
    const line = side === 'top' ? top - WALL / 2 : side === 'bottom' ? bottom + WALL / 2 : side === 'left' ? left - WALL / 2 : right + WALL / 2;
    const from = flat ? left - WALL : top;
    const to = flat ? right + WALL : bottom;
    const cuts = open.filter((door) => door.side === side).sort((a, b) => a.start - b.start);
    const ends = [from, ...cuts.flatMap((door) => [door.start, door.end]), to];
    let path = '';
    for (let index = 0; index < ends.length; index += 2) path += flat ? `M${ends[index]} ${line}H${ends[index + 1]}` : `M${line} ${ends[index]}V${ends[index + 1]}`;
    return <path key={side} d={path} stroke="var(--dlp-plan-wall)" strokeWidth={WALL} fill="none" />;
  });

  const marks = open.flatMap(({ channel, side, size, start, found }) => {
    if (side === 'bottom') return [];
    const list = marksOf(found, size);
    return list.map((mark, index) => {
      const along = start + (size / list.length) * (index + 0.5);
      const x = side === 'right' ? right + WALL + 20 : side === 'left' ? left - WALL - 20 : along;
      const y = side === 'top' ? top - WALL - 16 : along;
      return (
        <g key={channel + index}>
          <Mark severity={mark.severity} x={x} y={y} />
          {mark.count !== undefined && (
            <text x={side === 'left' ? x - 14 : side === 'top' ? x : x + 14} y={side === 'top' ? y - 14 : y + 5} textAnchor={side === 'left' ? 'end' : side === 'top' ? 'middle' : 'start'} className="dlp-plan-mark">
              {formatNumber(mark.count)}
            </text>
          )}
        </g>
      );
    });
  });

  const label = ({ channel, side, count, start, end, found }: (typeof placed)[number]) => {
    const name = channelLabel[channel] ?? channel;
    const total = severities.reduce((sum, severity) => sum + (found[severity] ?? 0), 0);
    const share = events > 0 ? (count / events) * 100 : 0;
    // Beside the light of an upper door, up to the light of the next one or to the edge of the page.
    const beside = count > 0 ? end + 34 : start;
    const place: CSSProperties =
      side === 'right'
        ? { left: right + WALL + 128 + 18, right: 0, top: middle, transform: 'translateY(-50%)' }
        : side === 'left'
          ? count > 0
            ? { left: 0, width: left - WALL - 14, bottom: HEIGHT - start + 34 }
            : { left: 0, width: left - WALL - 14, top: middle, transform: 'translateY(-50%)' }
          : side === 'top'
            ? { left: beside, width: (start < left + span / 2 ? left + span / 2 + 18 : width) - beside, bottom: HEIGHT - top + WALL + 8 }
            : { left: (start + end) / 2 - slot / 2, width: slot, top: bottom + WALL + 12 };
    const content: ReactNode = (
      <>
        <b>{formatNumber(count)}</b>
        <span>{name}</span>
        {count > 0 && side !== 'bottom' && <small>{share < 0.5 ? tr("меньше 1% событий") : tr("{0}% событий", Math.round(share))}</small>}
        {total > 0 && <small className="is-found">{tr("Инцидентов: {0}", formatNumber(total))}</small>}
        {found.critical > 0 && <small className="is-critical">{tr("критических: {0}", formatNumber(found.critical))}</small>}
      </>
    );
    const look = { className: ['dlp-door', 'is-' + side, count === 0 && 'is-closed'].filter(Boolean).join(' '), style: place };
    return onOpen ? (
      <button key={channel} type="button" {...look} onClick={() => onOpen(channel)}>
        {content}
      </button>
    ) : (
      <div key={channel} {...look}>
        {content}
      </div>
    );
  };

  return (
    <div className="dlp-plan" style={{ height: HEIGHT }}>
      <svg width={width} height={HEIGHT} viewBox={`0 0 ${width} ${HEIGHT}`} aria-hidden focusable="false">
        {open.flatMap(light)}
        <rect x={left} y={top} width={span} height={bottom - top} fill="var(--dlp-lit)" />
        {walls}
        {placed
          .filter((door) => door.count === 0)
          .map(({ channel, side, start }) => {
            const at = side === 'left' ? left - WALL / 2 : side === 'right' ? right + WALL / 2 : side === 'top' ? top - WALL / 2 : bottom + WALL / 2;
            // A closed door: the leaf stands in the wall, no light goes through.
            const leaf = side === 'left' || side === 'right' ? `M${at} ${middle - 26}v52` : `M${side === 'top' ? start : start - 26} ${at}h52`;
            return (
              <g key={channel} fill="none">
                <path d={leaf} stroke="var(--dlp-bg)" strokeWidth={WALL} />
                <path d={leaf} stroke="var(--dlp-lit)" strokeWidth="2" />
              </g>
            );
          })}
        {marks}
      </svg>
      {rooms.map((item) => (
        <div
          key={item.name}
          className={['dlp-room', (item.width < 118 || item.height < 92) && 'is-small', item.height < 58 && 'is-line'].filter(Boolean).join(' ')}
          style={{ left: item.x + 3, top: item.y + 3, width: item.width - 6, height: item.height - 6 }}
          title={tr("{0}: событий {1}, новых инцидентов {2}", item.name, formatNumber(item.events), formatNumber(item.incidents))}
        >
          <span>{item.name}</span>
          <b>{formatNumber(item.events)}</b>
          {item.incidents > 0 && <small>{tr("Инцидентов: {0}", formatNumber(item.incidents))}</small>}
        </div>
      ))}
      {!rooms.length && (
        <div className="dlp-room is-empty" style={{ left: inner.x, top: inner.y, width: inner.width, height: inner.height }}>
          <span>{tr("Событий за период нет.")}</span>
        </div>
      )}
      {placed.map(label)}
    </div>
  );
}
