/** The bell of the top bar: the latest warnings in a flyout, so that reading one does not mean leaving the current page. */
import { useState } from 'react';
import { Button, Popover, Spin, Tooltip } from 'antd';
import { BellOutlined, CheckOutlined } from '@ant-design/icons';
import { api, type Row } from '../services/api';
import { relativeTime } from '../services/labels';
import { useApp } from './app-context';
import { SeverityBadge } from './ui';

export function NotificationBell() {
  const { counters, navigate, notify, refreshCounters } = useApp();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<Row[] | null>(null);
  const label = counters.unread ? `Непрочитанные уведомления: ${counters.unread}` : 'Уведомления';

  const load = () =>
    api<Row[]>('/notifications')
      .then((rows) => setItems([...rows].sort((a, b) => Number(a.read) - Number(b.read)).slice(0, 8)))
      .catch((problem) => {
        setItems([]);
        notify((problem as Error).message, 'error');
      });

  const markRead = async (id: string) => {
    try {
      await api('/notifications/' + id + '/read', 'POST');
      refreshCounters();
      await load();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };

  const flyout = (
    <div className="dlp-flyout" aria-label="Уведомления">
      <div className="dlp-flyout-head">
        Уведомления
        {counters.unread > 0 && <span className="dlp-muted">Новых: {counters.unread}</span>}
      </div>
      <div className="dlp-flyout-list">
        {items === null && (
          <div className="dlp-flyout-none">
            <Spin size="small" />
          </div>
        )}
        {items?.length === 0 && <div className="dlp-flyout-none">Уведомлений нет</div>}
        {items?.map((item) => (
          <div key={item.id} className="dlp-flyout-row">
            <button
              type="button"
              className={'dlp-row-link' + (item.read ? ' is-read' : '')}
              onClick={() => {
                setOpen(false);
                if (!item.read) void markRead(item.id);
                navigate('incidents?open=' + item.incident_id);
              }}
            >
              <b>{item.title}</b>
              <span>
                <SeverityBadge value={item.severity} />
                {relativeTime(item.created_at)}
              </span>
            </button>
            {!item.read && (
              <Tooltip title="Отметить прочитанным">
                <Button type="text" size="small" aria-label="Отметить прочитанным" icon={<CheckOutlined />} onClick={() => void markRead(item.id)} />
              </Tooltip>
            )}
          </div>
        ))}
      </div>
      <div className="dlp-flyout-foot">
        <Button
          type="link"
          size="small"
          onClick={() => {
            setOpen(false);
            navigate('notifications');
          }}
        >
          Все уведомления
        </Button>
      </div>
    </div>
  );

  return (
    <span className="dlp-bell">
      <Popover
        open={open}
        trigger="click"
        placement="bottomRight"
        arrow={false}
        content={flyout}
        onOpenChange={(next) => {
          setOpen(next);
          if (next) void load();
        }}
      >
        <Tooltip title={open ? '' : label}>
          <Button type="text" aria-label={label} aria-haspopup="dialog" aria-expanded={open} icon={<BellOutlined />} />
        </Tooltip>
      </Popover>
      {counters.unread > 0 && <span className="dlp-bell-count">{counters.unread > 99 ? '99+' : counters.unread}</span>}
    </span>
  );
}
