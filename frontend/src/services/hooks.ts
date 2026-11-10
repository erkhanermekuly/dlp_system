import { useCallback, useEffect, useRef, useState } from 'react';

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
 * A slower earlier answer never overwrites a later one; `interval` (seconds) re-fetches in the background.
 */
export function useLoader<T>(fetcher: () => Promise<T>, deps: unknown[], interval = 0): Loader<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [loadedAt, setLoadedAt] = useState<Date | null>(null);
  const sequence = useRef(0);
  const latest = useRef(fetcher);
  latest.current = fetcher;

  const reload = useCallback(async () => {
    const mine = ++sequence.current;
    setLoading(true);
    try {
      const result = await latest.current();
      if (mine !== sequence.current) return;
      setData(result);
      setError('');
      setLoadedAt(new Date());
    } catch (problem) {
      if (mine === sequence.current) setError((problem as Error).message);
    } finally {
      if (mine === sequence.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
    if (!interval) return;
    const timer = window.setInterval(() => void reload(), interval * 1000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, error, loading, reload, loadedAt };
}

/** Address-bar routing without a router library: "#/incidents" <-> "incidents". */
export function useHashRoute(fallback: string): [string, (route: string) => void] {
  const read = () => window.location.hash.replace(/^#\/?/, '').split('?')[0] || fallback;
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const onChange = () => setRoute(read());
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const navigate = useCallback((next: string) => {
    if (window.location.hash !== '#/' + next) window.location.hash = '/' + next;
    else setRoute(next);
  }, []);
  return [route, navigate];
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
