import { useState } from 'react';
import { api, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, useReportDownload } from '../services/hooks';
import { auditActionLabel, formatDateTime } from '../services/labels';
import { Icon } from '../components/icons';
import { Button, Cell, DataTable, EmptyState, ErrorBar, Filters, Json, KeyValues, Mono, Page, Panel, Search, SectionTitle, SideSheet, Stack, Tab, TabList, ToneBadge, type Column, RefreshButton } from '../components/ui';
import { tr } from '../services/i18n';
import { AuditIntegrity, DatabaseAccess, EmergencyRecipients, PrivilegedRolesReport } from '../modules/audit-tools';

/** A record without a seal: one of the first releases, or one that breaks the integrity of the log. */
function Unsealed({ record }: { record: Row }) {
  if (record.sealed !== false) return null;
  return record.legacy ? <ToneBadge tone="subtle">{tr("Историческая, без подписи")}</ToneBadge> : <ToneBadge tone="danger">{tr("Без подписи")}</ToneBadge>;
}

const columns: Column<Row>[] = [
  { key: 'time', title: tr("Время"), render: (a) => formatDateTime(a.created_at), sort: (a) => a.created_at, width: '170px' },
  { key: 'actor', title: tr("Кто"), render: (a) => a.actor, sort: (a) => a.actor },
  {
    key: 'action',
    title: tr("Действие"),
    render: (a) => <Cell primary={auditActionLabel[a.action] ?? a.action} secondary={<><Mono>{a.action}</Mono> <Unsealed record={a} /></>} />,
    sort: (a) => a.action,
  },
  { key: 'target', title: tr("Объект"), render: (a) => (a.target ? <Mono>{a.target}</Mono> : '—') },
];

export function AuditPage() {
  const [search, setSearch] = useState('');
  const [open, setOpen] = useState<Row | null>(null);
  const [params] = useState(routeParams);
  const [tab, setTab] = useState(['integrity', 'privileged', 'database', 'emergency'].includes(params.get('tab') ?? '') ? String(params.get('tab')) : 'records');
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/audit-log' + query({ q })), [q], 60);
  const report = useReportDownload();
  return (
    <Page
      title={tr("Журнал аудита")}
      description={tr("Действия администраторов и пользователей системы. Записи подписаны цепочкой и не редактируются.")}
      actions={
        <RefreshButton onClick={list.reload} />
      }
    >
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="records">{tr("Записи")}</Tab>
        <Tab value="integrity">{tr("Целостность")}</Tab>
        <Tab value="privileged">{tr("Отчёт о привилегированных ролях")}</Tab>
        <Tab value="database">{tr("Обращения к базе")}</Tab>
        <Tab value="emergency">{tr("Аварийная учётная запись")}</Tab>
      </TabList>
      {tab === 'integrity' && <AuditIntegrity />}
      {tab === 'privileged' && <PrivilegedRolesReport />}
      {tab === 'database' && <DatabaseAccess />}
      {tab === 'emergency' && <EmergencyRecipients />}
      {tab === 'records' && <ErrorBar message={list.error} onRetry={list.reload} />}
      {tab === 'records' && <ErrorBar message={report.error} />}
      {tab === 'records' && (
      <Panel
        flush
        title={tr("Последние записи")}
        description={tr("Показываются 500 самых новых записей")}
        actions={
          <Filters>
            <Search placeholder={tr("Пользователь или код действия")} value={search} onChange={setSearch} />
            <Button disabled={report.pending} onClick={() => report.download('/reports/audit.pdf' + query({ q: search.trim() }))} icon={<Icon name="download" />}>
              {tr("Журнал (PDF)")}
            </Button>
          </Filters>
        }
      >
        <DataTable label={tr("Журнал аудита")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} onOpen={setOpen} loading={list.loading} empty={<EmptyState title={tr("Записей нет")} />} />
      </Panel>
      )}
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
                [tr("Подпись"), open.sealed === false ? <Unsealed key="seal" record={open} /> : open.sealed ? tr("Есть, запись в цепочке") : ''],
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
