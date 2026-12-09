import { useEffect, useState } from 'react';
import { useApp } from '../components/app-context';
import { Cell, DataTable, EmptyState, ErrorBar, Filters, Panel, QuickFilters, RefreshButton, Search, Stack, ToneBadge, type Column } from '../components/ui';
import { api, query } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { tr } from '../services/i18n';
import { formatBytes, formatDateTime, type Tone } from '../services/labels';

const PAGE = 50;
const stateDisplay = {
  ok: { label: tr("Достаточно места"), tone: 'success' },
  low: { label: tr("Мало места"), tone: 'warning' },
  high: { label: tr("Критически мало места"), tone: 'danger' },
  stale: { label: tr("Отчёт устарел"), tone: 'warning' },
  unknown: { label: tr("Нет данных"), tone: 'subtle' },
} satisfies Record<string, { label: string; tone: Tone }>;
const limitLabel = { quota: tr("Лимит карантина"), disk: tr("Место на диске") };

interface StorageRow {
  id: string;
  hostname: string;
  department: string;
  agent_version: string;
  state: keyof typeof stateDisplay;
  storage: null | {
    used_bytes: number;
    quota_bytes: number;
    available_bytes: number;
    limiting_resource: keyof typeof limitLabel;
    reported_at: string;
  };
}

interface StorageList {
  items: StorageRow[];
  counts: { all: number; attention: number; unknown: number };
  total: number;
}

const columns: Column<StorageRow>[] = [
  {
    key: 'computer', title: tr("Компьютер"),
    render: (item) => <Cell primary={item.hostname} secondary={[item.department, item.agent_version && tr("Агент {0}", item.agent_version)].filter(Boolean).join(' · ')} />,
  },
  {
    key: 'usage', title: tr("Занято / лимит карантина"),
    render: ({ storage }) => storage ? `${formatBytes(storage.used_bytes)} / ${formatBytes(storage.quota_bytes)}` : '—',
  },
  {
    key: 'available', title: tr("Свободно для карантина"),
    render: ({ storage }) => storage ? (
      <Cell plain primary={formatBytes(storage.available_bytes)} secondary={limitLabel[storage.limiting_resource]} />
    ) : '—',
  },
  {
    key: 'state', title: tr("Состояние"),
    render: ({ state, storage }) => {
      const { label, tone } = stateDisplay[state];
      return (
        <Cell
          plain
          primary={<ToneBadge tone={tone}>{label}</ToneBadge>}
          secondary={storage?.reported_at ? (
            <time dateTime={storage.reported_at}>{tr("Отчёт от {0}", formatDateTime(storage.reported_at))}</time>
          ) : '—'}
        />
      );
    },
  },
];

export function QuarantineStorage() {
  const { can, navigate } = useApp();
  const [view, setView] = useState('all');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const q = useDebounced(search.trim());
  useEffect(() => setOffset(0), [q, view]);
  const list = useLoader<StorageList>(
    (signal) => api('/quarantine/storage' + query({ view, q, limit: PAGE, offset }), 'GET', undefined, { signal }),
    [view, q, offset],
    60,
  );
  const total = list.data?.total;
  useEffect(() => {
    if (total !== undefined && offset > 0 && offset >= total) {
      setOffset(Math.floor(Math.max(0, total - 1) / PAGE) * PAGE);
    }
  }, [total, offset]);
  const counts = list.data?.counts;
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        lead={<QuickFilters label={tr("Состояние места")} value={view} onChange={setView} options={[
          { value: 'all', label: tr("Все"), count: counts?.all },
          { value: 'attention', label: tr("Требуют внимания"), count: counts?.attention },
          { value: 'unknown', label: tr("Нет данных"), count: counts?.unknown },
        ]} />}
        actions={(
          <Filters>
            <Search placeholder={tr("Компьютер или подразделение")} value={search} onChange={setSearch} />
            <RefreshButton onClick={list.reload} />
          </Filters>
        )}
      >
        <DataTable
          label={tr("Место на компьютерах")}
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(item) => item.id}
          onOpen={can('read') ? (item) => navigate('endpoints?open=' + encodeURIComponent(item.id)) : undefined}
          loading={list.loading}
          pageSize={PAGE}
          total={total}
          offset={offset}
          onOffset={setOffset}
          empty={<EmptyState title={tr("В этом виде компьютеров нет")} />}
        />
      </Panel>
    </Stack>
  );
}
