import { useState } from 'react';

type Boundary = { date: string; exact: string };

function linkedBoundary(value: string | null): Boundary {
  const instant = new Date(value ?? '');
  if (!value || !/^\d{4}-\d{2}-\d{2}T/.test(value) || !Number.isFinite(instant.getTime())) return { date: '', exact: '' };
  const year = String(instant.getFullYear()).padStart(4, '0');
  const month = String(instant.getMonth() + 1).padStart(2, '0');
  const day = String(instant.getDate()).padStart(2, '0');
  return { date: `${year}-${month}-${day}`, exact: value };
}

function moment(boundary: Boundary, end = false): string {
  if (boundary.exact || !boundary.date) return boundary.exact;
  const midnight = new Date(boundary.date + 'T00:00:00');
  if (end) midnight.setDate(midnight.getDate() + 1);
  const edge = end ? new Date(midnight.getTime() - 1) : midnight;
  return edge.toISOString().replace('Z', end ? '999+00:00' : '000+00:00');
}

/** Links carry the exact report bounds; an operator editing a day selects the whole day in the browser time zone. */
export function useReportPeriod(params: URLSearchParams) {
  const [from, setFrom] = useState(() => linkedBoundary(params.get('since')));
  const [to, setTo] = useState(() => linkedBoundary(params.get('until')));
  const since = moment(from);
  const until = moment(to, true);
  return {
    from, to, since, until,
    invalid: Boolean(since && until && Date.parse(since) > Date.parse(until)),
    changeFrom: (date: string) => setFrom({ date, exact: '' }),
    changeTo: (date: string) => setTo({ date, exact: '' }),
  };
}
