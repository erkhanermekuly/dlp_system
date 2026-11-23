import { tr } from './i18n';
/** Thin client for the DLP server API. Session cookies are same-origin; nothing is stored in the browser. */

// The API returns loosely shaped JSON documents; pages read the fields they need.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Row = Record<string, any>;

export class ApiError extends Error {
  status: number;
  /** The JSON body of the error answer; a sign-in refusal says there whether a code is needed. */
  payload: Row;

  constructor(message: string, status: number, payload: Row = {}) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

/** FastAPI reports validation problems as a list; show the first one in plain words. */
function describe(detail: unknown, status: number): string {
  // The server answers in Russian; a message the dictionaries know is shown in the language of the console.
  if (typeof detail === 'string') return tr(detail);
  if (Array.isArray(detail) && detail.length) {
    const first = detail[0] as Row;
    const field = Array.isArray(first.loc) ? first.loc.filter((part: unknown) => part !== 'body').join('.') : '';
    const message = tr(String(first.msg ?? '').replace(/^Value error, /, ''));
    return field && !message.includes(' ') ? `${field}: ${message}` : message || tr("Проверьте заполнение полей");
  }
  if (status === 403) return tr("Недостаточно полномочий");
  if (status === 404) return tr("Запись не найдена");
  if (status === 413) return tr("Файл или запрос слишком большой");
  return tr("Не удалось выполнить запрос");
}

/** Asks the person for the password again; set by the console (components/ConfirmPassword). */
type Confirmer = () => Promise<boolean>;
let confirmer: Confirmer | null = null;
export function setConfirmer(ask: Confirmer | null) {
  confirmer = ask;
}

/**
 * Before a download the browser makes by itself (evidence): when the password must be entered again, ask for it first.
 * False when the person declined.
 */
export async function ensureConfirmed(): Promise<boolean> {
  const state = await api<Row>('/auth/confirm');
  if (state.confirmed) return true;
  return confirmer ? confirmer() : false;
}

export interface RequestOptions {
  /**
   * The console makes the request by itself, not the person: a list refreshed on a timer, the counters of the top bar.
   * The server checks the session for it as for any other request but does not count it as activity, so a console left
   * open on an unattended computer still signs out after 30 minutes.
   */
  background?: boolean;
}

// Above zero while work started by the console itself runs (inBackground).
let backgroundWork = 0;

/**
 * Runs work the console starts by itself, such as a reload on a timer: the requests it sends at once are background
 * requests (RequestOptions.background) without each of them saying so.
 */
export function inBackground<T>(work: () => Promise<T>): Promise<T> {
  backgroundWork++;
  try {
    return work();
  } finally {
    backgroundWork--;
  }
}

export async function api<T = Row>(path: string, method = 'GET', body?: unknown, options: RequestOptions = {}, retried = false): Promise<T> {
  const form = body instanceof FormData;
  const background = options.background ?? backgroundWork > 0;
  const headers: Record<string, string> = {};
  if (body !== undefined && !form) headers['Content-Type'] = 'application/json';
  if (background) headers['X-DLP-Background'] = '1';
  const response = await fetch('/api/v1' + path, {
    method,
    credentials: 'same-origin',
    headers,
    body: form ? (body as FormData) : body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401 && path !== '/auth/login') window.dispatchEvent(new Event('dlp-session-expired'));
  if (!response.ok) {
    const payload = (await response.json().catch(() => ({}))) as Row;
    // A sensitive action needs the password again (OWASP ASVS 3.7.1): ask once, then repeat the request.
    if (response.status === 403 && payload.reauth_required && confirmer && !retried && (await confirmer())) return api<T>(path, method, body, { background }, true);
    throw new ApiError(describe(payload.detail, response.status), response.status, payload);
  }
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T);
}

/** Query string from an object, skipping empty values. */
export function query(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
  }
  const text = search.toString();
  return text ? '?' + text : '';
}

/** Address of a file download served by the API (CSV exports, evidence, signed reports). */
export const fileUrl = (path: string) => '/api/v1' + path;

/** Values of a submitted form as a plain object. */
export function formValues(form: HTMLFormElement): Record<string, string> {
  const values: Record<string, string> = {};
  new FormData(form).forEach((value, key) => {
    if (typeof value === 'string') values[key] = value;
  });
  return values;
}

/** datetime-local input value -> ISO 8601 in UTC, as the API expects. */
export const localToIso = (value: string) => (value ? new Date(value).toISOString() : '');

/** ISO 8601 -> value for a datetime-local input in the browser's time zone. */
export function isoToLocal(iso: string): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  return date.toISOString().slice(0, 16);
}
