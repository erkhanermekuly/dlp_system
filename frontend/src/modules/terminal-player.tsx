import { useEffect, useMemo, useRef, useState } from 'react';
import { CaretRightOutlined, PauseOutlined, ReloadOutlined, VerticalRightOutlined } from '@ant-design/icons';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { Button, Checkbox, Muted, Scrubber } from '../components/ui';
import { locale, tr } from '../services/i18n';

/** One event of a terminal recording: seconds from the start, "o" (output) or "r" (new size "COLSxROWS"), data. */
export type TerminalEvent = [number, string, string];

const clock = (seconds: number) => {
  const whole = Math.max(0, Math.floor(seconds));
  const h = Math.floor(whole / 3600);
  const m = Math.floor((whole % 3600) / 60);
  const s = whole % 60;
  return (h ? `${h}:${String(m).padStart(2, '0')}` : String(m)) + ':' + String(s).padStart(2, '0');
};

const sizeOf = (data: string): [number, number] | null => {
  const match = /^(\d+)x(\d+)$/.exec(data);
  return match ? [Number(match[1]), Number(match[2])] : null;
};

/**
 * Replays what an SSH session showed on the administrator's terminal: output with its original timing, at a
 * chosen speed, with long pauses shortened if wanted. Moving the position redraws the screen as it was then.
 * Nothing typed is in the recording; what the terminal echoed is.
 */
export function TerminalPlayer({ events, width, height, startedAt }: { events: TerminalEvent[]; width: number; height: number; startedAt: string }) {
  const host = useRef<HTMLDivElement>(null);
  const terminal = useRef<Terminal | null>(null);
  const [position, setPosition] = useState(0); // index of the next event to write
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [shorten, setShorten] = useState(true);
  const duration = events.length ? events[events.length - 1][0] : 0;
  const current = position > 0 ? events[position - 1][0] : 0;

  // Where each second of the recording begins, for the position slider.
  const marks = useMemo(() => events.map((event) => event[0]), [events]);

  useEffect(() => {
    const term = new Terminal({
      cols: Math.max(width, 20),
      rows: Math.max(height, 5),
      disableStdin: true,
      convertEol: false,
      cursorBlink: false,
      scrollback: 5000,
      fontFamily: 'Cascadia Mono, Consolas, "DejaVu Sans Mono", monospace',
      fontSize: 13,
      theme: { background: '#05070b', foreground: '#d7dce4', cursor: '#d7dce4' },
    });
    term.open(host.current!);
    terminal.current = term;
    return () => {
      term.dispose();
      terminal.current = null;
    };
  }, [width, height]);

  // Redraws the screen up to an event: the terminal is reset and the output before it is written at once.
  const seek = (target: number) => {
    const term = terminal.current;
    if (!term) return;
    term.reset();
    term.resize(Math.max(width, 20), Math.max(height, 5));
    let chunk = '';
    for (let i = 0; i < target; i++) {
      const [, code, data] = events[i];
      if (code === 'o') chunk += data;
      else if (code === 'r') {
        const size = sizeOf(data);
        if (size) {
          term.write(chunk);
          chunk = '';
          term.resize(size[0], size[1]);
        }
      }
    }
    term.write(chunk);
    setPosition(target);
  };

  // Playback writes the next event after the pause the administrator actually had, divided by the speed.
  useEffect(() => {
    if (!playing) return;
    if (position >= events.length) {
      setPlaying(false);
      return;
    }
    const previous = position > 0 ? events[position - 1][0] : 0;
    let pause = Math.max(0, events[position][0] - previous);
    if (shorten) pause = Math.min(pause, 1.5);
    const timer = window.setTimeout(() => {
      const term = terminal.current;
      const [, code, data] = events[position];
      if (term) {
        if (code === 'o') term.write(data);
        else if (code === 'r') {
          const size = sizeOf(data);
          if (size) term.resize(size[0], size[1]);
        }
      }
      setPosition(position + 1);
    }, (pause * 1000) / speed);
    return () => window.clearTimeout(timer);
  }, [playing, position, events, speed, shorten]);

  const indexAt = (seconds: number) => {
    let low = 0;
    let high = marks.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (marks[middle] <= seconds) low = middle + 1;
      else high = middle;
    }
    return low;
  };

  const startedLabel = new Date(startedAt).toLocaleString(locale);
  return (
    <div className="dlp-player">
      <div className="dlp-player-screen" ref={host} role="img" aria-label={tr("Запись терминала, начало {0}", startedLabel)} />
      <Scrubber
        label={tr("Положение в записи терминала")}
        value={Math.round(current * 10)}
        max={Math.ceil(duration * 10)}
        text={tr("{0} из {1}", clock(current), clock(duration))}
        onChange={(value) => {
          setPlaying(false);
          seek(indexAt(value / 10));
        }}
      />
      <div className="dlp-viewer-controls">
        <Button aria-label={tr("В начало")} icon={<VerticalRightOutlined />} onClick={() => seek(0)} />
        <Button
          appearance="primary"
          icon={playing ? <PauseOutlined /> : <CaretRightOutlined />}
          onClick={() => {
            if (!playing && position >= events.length) seek(0);
            setPlaying(!playing);
          }}
        >
          {playing ? tr("Пауза") : tr("Воспроизвести")}
        </Button>
        <Button title={tr("Сменить скорость воспроизведения")} onClick={() => setSpeed(speed >= 16 ? 1 : speed * 2)}>
          
          {tr("Скорость: ×")}{speed}
        </Button>
        <Button
          icon={<ReloadOutlined />}
          onClick={() => {
            setPlaying(false);
            seek(events.length);
          }}
        >
          
          {tr("Показать всё")}
        </Button>
        <Checkbox label={tr("Сокращать паузы")} checked={shorten} onChange={(_, data) => setShorten(data.checked)} />
        <Muted>
          {clock(current)} {tr("из")} {clock(duration)} {tr("· событий")} {events.length}
        </Muted>
      </div>
    </div>
  );
}
