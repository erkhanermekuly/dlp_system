import { useState } from 'react';
import { Button } from '@fluentui/react-components';
import { ArrowSync20Regular } from '@fluentui/react-icons';
import { api, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { auditActionLabel, formatDateTime } from '../services/labels';
import { Cell, DataTable, EmptyState, ErrorBar, Filters, Json, KeyValues, Mono, Page, Panel, Search, SectionTitle, SideSheet, Stack, type Column } from '../components/ui';

const columns: Column<Row>[] = [
  { key: 'time', title: 'Время', render: (a) => formatDateTime(a.created_at), sort: (a) => a.created_at, width: '170px' },
  { key: 'actor', title: 'Кто', render: (a) => a.actor, sort: (a) => a.actor },
  { key: 'action', title: 'Действие', render: (a) => <Cell primary={auditActionLabel[a.action] ?? a.action} secondary={<Mono>{a.action}</Mono>} />, sort: (a) => a.action },
  { key: 'target', title: 'Объект', render: (a) => (a.target ? <Mono>{a.target}</Mono> : '—') },
];

export function AuditPage() {
  const [search, setSearch] = useState('');
  const [open, setOpen] = useState<Row | null>(null);
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/audit-log' + query({ q })), [q], 60);
  return (
    <Page
      title="Журнал аудита"
      description="Действия администраторов и пользователей системы. Записи подписаны цепочкой и не редактируются."
      actions={
        <Button icon={<ArrowSync20Regular />} onClick={list.reload}>
          Обновить
        </Button>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title="Последние записи"
        description="Показываются 500 самых новых записей"
        actions={
          <Filters>
            <Search placeholder="Пользователь или код действия" value={search} onChange={setSearch} />
          </Filters>
        }
      >
        <DataTable label="Журнал аудита" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} onOpen={setOpen} loading={list.loading} empty={<EmptyState title="Записей нет" />} />
      </Panel>
      {open && (
        <SideSheet title={auditActionLabel[open.action] ?? open.action} onClose={() => setOpen(null)}>
          <Stack>
            <KeyValues
              items={[
                ['Время', formatDateTime(open.created_at)],
                ['Кто', open.actor],
                ['Код действия', <Mono key="action">{open.action}</Mono>],
                ['Объект', open.target ? <Mono key="target">{open.target}</Mono> : ''],
                ['ID записи', <Mono key="id">{open.id}</Mono>],
              ]}
            />
            <SectionTitle>Подробности</SectionTitle>
            <Json value={open.details ?? {}} />
          </Stack>
        </SideSheet>
      )}
    </Page>
  );
}
