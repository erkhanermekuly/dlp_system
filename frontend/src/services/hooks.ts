import { useCallback, useEffect, useRef, useState } from 'react';
import { downloadReport, inBackground } from './api';
import { tr } from './i18n';

export interface Loader<T> {
  data: T | undefined;
  error: string;
  loading: boolean;
  /** Fetch again; the previous data stays on screen until the new answer arrives. */
  reload: () => Promise<void>;
  loadedAt: Date | null;
}

/**
 * Loads data for a page and keeps it fresh.
 * A slower earlier answer never overwrites a later one; `interval` (seconds) re-fetches in the background, and those
 * requests are not activity of the person (see inBackground): opening the page and `reload` are.
 */
export function useLoader<T>(fetcher: (signal: AbortSignal) => Promise<T>, deps: unknown[], interval = 0): Loader<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [loadedAt, setLoadedAt] = useState<Date | null>(null);
  const active = useRef<AbortController | null>(null);
  const latest = useRef(fetcher);
  latest.current = fetcher;

  const reload = useCallback(async () => {
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    setLoading(true);
    try {
      const result = await latest.current(request.signal);
      if (request.signal.aborted) return;
      setData(result);
      setError('');
      setLoadedAt(new Date());
    } catch (problem) {
      if (!request.signal.aborted) setError((problem as Error).message);
    } finally {
      if (active.current === request) {
        active.current = null;
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void reload();
    const timer = interval ? window.setInterval(() => {
      if (!active.current) void inBackground(reload);
    }, interval * 1000) : undefined;
    return () => {
      if (timer !== undefined) window.clearInterval(timer);
      active.current?.abort();
      active.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, error, loading, reload, loadedAt };
}

export function useReportDownload() {
  const active = useRef(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const download = async (path: string) => {
    if (active.current) return;
    active.current = true;
    setPending(true);
    setError('');
    try {
      await downloadReport(path);
    } catch (problem) {
      setError(problem instanceof TypeError || (problem instanceof DOMException && problem.name === 'TimeoutError') ? tr("Не удалось скачать отчёт. Повторите попытку.") : (problem as Error).message);
    } finally {
      active.current = false;
      setPending(false);
    }
  };
  return { download, pending, error };
}

/**
 * Address-bar routing without a router library: "#/incidents" <-> "incidents".
 * A link may carry the starting state of the page ("incidents?severity=critical"); `visit` grows with every such link,
 * so that following one on the page already open starts that page over.
 */
export function useHashRoute(fallback: string): [string, (route: string) => void, number] {
  const read = () => window.location.hash.replace(/^#\/?/, '').split('?')[0] || fallback;
  const [state, setState] = useState(() => ({ route: read(), visit: 0 }));
  useEffect(() => {
    const onChange = () => {
      carried = paramsOfAddress();
      setState((now) => ({ route: read(), visit: now.visit + (window.location.hash.includes('?') ? 1 : 0) }));
    };
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const navigate = useCallback((next: string) => {
    if (window.location.hash !== '#/' + next) window.location.hash = '/' + next;
    else setState((now) => ({ ...now, route: next.split('?')[0] }));
  }, []);
  return [state.route, navigate, state.visit];
}

const paramsOfAddress = () => new URLSearchParams(window.location.hash.split('?')[1] ?? '');

// Kept apart from the address bar: a section is loaded on first use, and by the time its code arrives
// the address has already been cleaned (clearRouteParams).
let carried = paramsOfAddress();

/** Starting state carried by the link that opened the page. Read it in a useState initialiser. */
export function routeParams(): URLSearchParams {
  return carried;
}

/** Removes the starting state from the address bar once the page has taken it, without a navigation. */
export function clearRouteParams(): void {
  const [path, params] = window.location.hash.split('?');
  if (params !== undefined) window.history.replaceState(null, '', path);
}

/** Text that settles after the user stops typing, for search boxes that query the server. */
export function useDebounced<T>(value: T, delay = 250): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(value), delay);
    return () => window.clearTimeout(timer);
  }, [value, delay]);
  return settled;
}

/** Whether a CSS media query currently matches. */
export function useMediaQuery(media: string): boolean {
  const [matches, setMatches] = useState(() => window.matchMedia(media).matches);
  useEffect(() => {
    const list = window.matchMedia(media);
    const onChange = () => setMatches(list.matches);
    onChange();
    list.addEventListener('change', onChange);
    return () => list.removeEventListener('change', onChange);
  }, [media]);
  return matches;
}

/** Remembered preference in localStorage (theme, collapsed navigation). */
export function useStored(key: string, initial: string): [string, (value: string) => void] {
  const [value, setValue] = useState(() => {
    try {
      return window.localStorage.getItem(key) ?? initial;
    } catch {
      return initial;
    }
  });
  const update = useCallback(
    (next: string) => {
      setValue(next);
      try {
        window.localStorage.setItem(key, next);
      } catch {
        /* private mode: the preference lasts for this page only */
      }
    },
    [key],
  );
  return [value, update];
}
