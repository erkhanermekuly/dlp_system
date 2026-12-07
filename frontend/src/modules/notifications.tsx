import { useState } from 'react';
import { Icon } from '../components/icons';
import { useApp } from '../components/app-context';
import { Button, EmptyState, ErrorBar, Page, RefreshButton, SeverityBadge } from '../components/ui';
import { IncidentSheet } from '../pages/IncidentsPage';
import { api } from '../services/api';
import { useLoader } from '../services/hooks';
import { tr } from '../services/i18n';
import { formatDateTime, formatNumber } from '../services/labels';
import './notifications.css';

interface Notice {
  id: string;
  kind: 'incident' | 'media_request';
  incident_id: string;
  title: string;
  severity: string;
  created_at: string;
  read: boolean;
}

type SortOrder = 'priority' | 'newest' | 'oldest';
const pageSize = 25;

export function NotificationsPage() {
  const { notify, refreshCounters, navigate } = useApp();
  const [open, setOpen] = useState('');
  const [onlyUnread, setOnlyUnread] = useState(false);
  const [order, setOrder] = useState<SortOrder>('priority');
  const [page, setPage] = useState(0);
  const [marking, setMarking] = useState<string[]>([]);
  const list = useLoader<Notice[]>((signal) => api('/notifications', 'GET', undefined, { signal }), [], 15);
  const notices = list.data ?? [];
  const unread = notices.filter((notice) => !notice.read);
  const filtered = onlyUnread ? unread : notices;
  // The server puts access requests awaiting a decision before incident warnings.
  const ordered = order === 'priority' ? filtered : [...filtered].sort((a, b) => {
    const byDate = a.created_at.localeCompare(b.created_at);
    return order === 'oldest' ? byDate : -byDate;
  });
  const currentPage = Math.min(page, Math.max(0, Math.ceil(ordered.length / pageSize) - 1));
  const start = currentPage * pageSize;
  const visible = ordered.slice(start, start + pageSize);
  const loading = list.loading && !list.data;
  const markReadLabel = tr('Отметить прочитанным');

  const markRead = async (id: string) => {
    setMarking((pending) => [...pending, id]);
    try {
      await api('/notifications/' + id + '/read', 'POST');
      await list.reload();
      refreshCounters();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setMarking((pending) => pending.filter((pendingId) => pendingId !== id));
    }
  };

  return (
    <Page
      title={tr('Уведомления')}
      description={tr('Предупреждения об инцидентах и запросы доступа к съёмным носителям.')}
      actions={<RefreshButton onClick={list.reload} />}
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <section className="dlp-inbox" aria-label={tr('Центр уведомлений')} aria-busy={loading}>
        <div className="dlp-inbox-toolbar">
          <div className="dlp-inbox-filters" role="group" aria-label={tr('Состояние')}>
            <button
              type="button"
              aria-pressed={!onlyUnread}
              onClick={() => { setOnlyUnread(false); setPage(0); }}
            >
              {tr('Все')} {list.data && <span>{formatNumber(notices.length)}</span>}
            </button>
            <button
              type="button"
              aria-pressed={onlyUnread}
              onClick={() => { setOnlyUnread(true); setPage(0); }}
            >
              {tr('Новые')} {list.data && <span>{formatNumber(unread.length)}</span>}
            </button>
          </div>
          <select
            className="dlp-inbox-sort"
            aria-label={tr('Порядок отображения')}
            value={order}
            onChange={(event) => { setOrder(event.target.value as SortOrder); setPage(0); }}
          >
            <option value="priority">{tr('Запросы вверху')}</option>
            <option value="newest">{tr('Сначала новые')}</option>
            <option value="oldest">{tr('Сначала старые')}</option>
          </select>
        </div>
        {loading && (
          <div className="dlp-inbox-loading" role="status">
            <Icon name="progress_activity" spin /> {tr('Загрузка…')}
          </div>
        )}
        {!loading && !ordered.length && (list.data || !list.error) && (
          <EmptyState title={onlyUnread ? tr('Непрочитанных уведомлений нет') : tr('Уведомлений нет')} icon={<Icon name="notifications" />} />
        )}
        {visible.length > 0 && (
          <ul className="dlp-inbox-list" role="list">
            {visible.map((notice) => {
              const isRequest = notice.kind === 'media_request';
              const state = isRequest ? tr('Ждёт решения') : notice.read ? tr('Прочитано') : tr('Новое');
              const titleId = 'notice-title-' + notice.id;
              return (
                <li className="dlp-inbox-row" key={notice.id} data-unread={!notice.read} data-request={isRequest}>
                  <div className="dlp-inbox-summary">
                    <span className="dlp-inbox-icon"><Icon name={isRequest ? 'usb' : 'shield'} /></span>
                    <div>
                      <p className="dlp-inbox-title" id={titleId}>{notice.title}</p>
                      <div className="dlp-inbox-meta">
                        <time dateTime={notice.created_at}>{formatDateTime(notice.created_at)}</time>
                        <span className="dlp-inbox-state">{state}</span>
                      </div>
                    </div>
                  </div>
                  <div className="dlp-inbox-severity"><SeverityBadge value={notice.severity} /></div>
                  <div className="dlp-inbox-actions" role="group" aria-labelledby={titleId}>
                    <Button
                      className="dlp-inbox-open"
                      appearance={isRequest ? 'primary' : 'subtle'}
                      onClick={() => isRequest ? navigate('media') : setOpen(notice.incident_id)}
                    >
                      {isRequest ? tr('Открыть запрос') : tr('Открыть инцидент')}
                      <Icon name="chevron_right" />
                    </Button>
                    {!isRequest && !notice.read && (
                      <Button
                        className="dlp-inbox-mark"
                        appearance="subtle"
                        aria-label={markReadLabel}
                        title={markReadLabel}
                        icon={<Icon name="check" />}
                        loading={marking.includes(notice.id)}
                        onClick={() => void markRead(notice.id)}
                      />
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
        {ordered.length > pageSize && (
          <div className="dlp-pager">
            <span>{tr('Показаны {0}–{1} из {2}', start + 1, start + visible.length, ordered.length)}</span>
            <Button size="small" appearance="subtle" aria-label={tr('Предыдущая страница')} icon={<Icon name="chevron_left" />} disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)} />
            <Button size="small" appearance="subtle" aria-label={tr('Следующая страница')} icon={<Icon name="chevron_right" />} disabled={start + visible.length === ordered.length} onClick={() => setPage(currentPage + 1)} />
          </div>
        )}
      </section>
      {open && <IncidentSheet incidentId={open} onClose={() => setOpen('')} />}
    </Page>
  );
}
