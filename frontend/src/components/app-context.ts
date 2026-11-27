import { createContext, useContext } from 'react';
import type { Row } from '../services/api';
import { tr } from '../services/i18n';

export type Intent = 'success' | 'error' | 'warning' | 'info';

/** Why the sections are closed for this account: a temporary password, or MFA that is required and not set up yet. */
export type Lock = '' | 'password' | 'mfa';

export const lockMessage: Record<Exclude<Lock, ''>, string> = {
  password: tr("Разделы консоли откроются после смены временного пароля."),
  mfa: tr("Разделы консоли откроются после настройки двухфакторной аутентификации (MFA)."),
};

export interface AppState {
  /** Signed-in user as returned by /auth/me. */
  me: Row;
  /** Whether the account holds the permission; "a|b" asks for any of several. */
  can: (permission: string) => boolean;
  /** Short confirmation or problem shown as a toast. */
  notify: (message: string, intent?: Intent) => void;
  /** Opens a section. While the account is locked it explains why instead of silently staying on the profile. */
  navigate: (route: string) => void;
  /** Non-empty until the account is safe to use; only the profile page works, on the server side as well. */
  locked: Lock;
  /** Counters shown in the header and navigation. */
  counters: { openIncidents: number; unread: number; watch: number; sessions: number; media: number; mail: number; approvals: number };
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
