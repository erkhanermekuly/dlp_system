import { useState } from 'react';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Cell, DataTable, EmptyState, ErrorBar, Page, Panel, SeverityBadge, ToneBadge, type Column, RefreshButton, Button } from '../components/ui';
import { IncidentSheet } from '../pages/IncidentsPage';
import { tr } from '../services/i18n';

/** Warnings about new incidents. Policies in Audit mode do not produce them. */
export function NotificationsPage() {
  const { notify, refreshCounters, navigate } = useApp();
  const [open, setOpen] = useState('');
  const list = useLoader<Row[]>(() => api('/notifications'), [], 15);

  const markRead = async (id: string) => {
    try {
      await api('/notifications/' + id + '/read', 'POST');
      await list.reload();
      refreshCounters();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };

  const columns: Column<Row>[] = [
    { key: 'title', title: tr("Предупреждение"), render: (n) => <Cell primary={n.title} secondary={formatDateTime(n.created_at)} />, sort: (n) => n.created_at },
    { key: 'severity', title: tr("Критичность"), render: (n) => <SeverityBadge value={n.severity} />, width: '150px' },
    {
      key: 'state',
      title: tr("Состояние"),
      render: (n) => <ToneBadge tone={n.read ? 'subtle' : 'danger'}>{n.kind === 'media_request' ? tr("Ждёт решения") : n.read ? tr("Прочитано") : tr("Новое")}</ToneBadge>,
      width: '140px',
    },
    {
      key: 'actions',
      title: '',
      width: '280px',
      render: (n) =>
        n.kind === 'media_request' ? (
          // A person waits at a computer: the decision is taken where the requests are.
          <Actions>
            <Button size="small" appearance="primary" onClick={() => navigate('media')}>
              
              {tr("Открыть запрос")}
            </Button>
          </Actions>
        ) : (
        <Actions>
          <Button size="small" onClick={() => setOpen(n.incident_id)}>
            
            {tr("Открыть инцидент")}
          </Button>
          {!n.read && (
            <Button size="small" appearance="subtle" onClick={() => markRead(n.id)}>
              
              {tr("Отметить прочитанным")}
            </Button>
          )}
        </Actions>
      ),
    },
  ];

  return (
    <Page
      title={tr("Уведомления")}
      description={tr("Запросы доступа к съёмным носителям и предупреждения о новых инцидентах. Политики в режиме Audit предупреждений не создают.")}
      actions={
        <RefreshButton onClick={list.reload} />
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel flush title={tr("Центр уведомлений")} count={(list.data ?? []).filter((n) => !n.read).length} description={tr("Счётчик показывает непрочитанные")}>
        <DataTable label={tr("Уведомления")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Уведомлений нет")} />} />
      </Panel>
      {open && <IncidentSheet incidentId={open} onClose={() => setOpen('')} />}
    </Page>
  );
}
