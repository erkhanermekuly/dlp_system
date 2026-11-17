import { useState } from 'react';
import { api, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { auditActionLabel, formatDateTime } from '../services/labels';
import { Cell, DataTable, EmptyState, ErrorBar, Filters, Json, KeyValues, Mono, Page, Panel, Search, SectionTitle, SideSheet, Stack, type Column, RefreshButton, Button } from '../components/ui';
import { tr } from '../services/i18n';

const columns: Column<Row>[] = [
  { key: 'time', title: tr("Время"), render: (a) => formatDateTime(a.created_at), sort: (a) => a.created_at, width: '170px' },
  { key: 'actor', title: tr("Кто"), render: (a) => a.actor, sort: (a) => a.actor },
  { key: 'action', title: tr("Действие"), render: (a) => <Cell primary={auditActionLabel[a.action] ?? a.action} secondary={<Mono>{a.action}</Mono>} />, sort: (a) => a.action },
  { key: 'target', title: tr("Объект"), render: (a) => (a.target ? <Mono>{a.target}</Mono> : '—') },
];

export function AuditPage() {
  const [search, setSearch] = useState('');
  const [open, setOpen] = useState<Row | null>(null);
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/audit-log' + query({ q })), [q], 60);
  return (
    <Page
      title={tr("Журнал аудита")}
      description={tr("Действия администраторов и пользователей системы. Записи подписаны цепочкой и не редактируются.")}
      actions={
        <RefreshButton onClick={list.reload} />
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title={tr("Последние записи")}
        description={tr("Показываются 500 самых новых записей")}
        actions={
          <Filters>
            <Search placeholder={tr("Пользователь или код действия")} value={search} onChange={setSearch} />
          </Filters>
        }
      >
        <DataTable label={tr("Журнал аудита")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} onOpen={setOpen} loading={list.loading} empty={<EmptyState title={tr("Записей нет")} />} />
      </Panel>
      {open && (
        <SideSheet title={auditActionLabel[open.action] ?? open.action} onClose={() => setOpen(null)}>
          <Stack>
            <KeyValues
              items={[
                [tr("Время"), formatDateTime(open.created_at)],
                [tr("Кто"), open.actor],
                [tr("Код действия"), <Mono key="action">{open.action}</Mono>],
                [tr("Объект"), open.target ? <Mono key="target">{open.target}</Mono> : ''],
                [tr("ID записи"), <Mono key="id">{open.id}</Mono>],
              ]}
            />
            <SectionTitle>{tr("Подробности")}</SectionTitle>
            <Json value={open.details ?? {}} />
          </Stack>
        </SideSheet>
      )}
    </Page>
  );
}
