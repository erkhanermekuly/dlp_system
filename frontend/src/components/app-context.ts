import { createContext, useContext } from 'react';
import type { Row } from '../services/api';

export type Intent = 'success' | 'error' | 'warning' | 'info';

export interface AppState {
  /** Signed-in user as returned by /auth/me. */
  me: Row;
  can: (permission: string) => boolean;
  /** Short confirmation or problem shown as a toast. */
  notify: (message: string, intent?: Intent) => void;
  navigate: (route: string) => void;
  /** Counters shown in the header and navigation. */
  counters: { openIncidents: number; unread: number };
  refreshCounters: () => void;
  /** Reload /auth/me after the account changed (MFA enabled, password changed). */
  refreshMe: () => Promise<void>;
  signOut: () => void;
}

export const AppContext = createContext<AppState | null>(null);

export function useApp(): AppState {
  const state = useContext(AppContext);
  if (!state) throw new Error('useApp is used outside the signed-in console');
  return state;
}
