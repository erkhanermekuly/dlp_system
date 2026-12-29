import { useRef, useState } from 'react';
import { EventSheet } from '../pages/EventsPage';
import { api, query, type Row } from '../services/api';
import { routeParams, useLoader } from '../services/hooks';
import { tr } from '../services/i18n';
import { cloudProviderName, eventTypeName, formatDateTime } from '../services/labels';
import {
  Button, Cell, DataTable, EmptyState, ErrorBar, EventOutcomeBadge, Field, Input, Muted,
  Note, Page, Panel, RefreshButton, Stack, rowStep, type Column,
} from '../components/ui';

const PAGE = 50;
const digestShape = /^[a-f0-9]{64}$/i;
const words = (...values: unknown[]) => values.filter((value) => typeof value === 'string' && value.trim()).join(' · ');

function activity(event: Row): string {
  switch (event.event_type) {
    case 'web.upload':
      return event.details.how === 'clipboard' || event.details.how === 'clipboard_image'
        ? tr("Файл в буфере обмена") : tr("Попытка отправки через браузер");
    case 'app.file_transfer': return tr("Приложение открыло файл");
    case 'email.attachment': return tr("Проверка вложения письма");
    case 'usb.file_written': return tr("Запись на съёмный носитель");
    case 'file.quarantine_released': return tr("Попытка возврата из карантина");
    default: return eventTypeName(event.event_type);
  }
}

/** The observation may be a local file, the source of a download, or an intended destination. */
function place(event: Row) {
  const d = event.details;
  const path = words(d.path || d.document);
  const app = words(d.application_name || d.program);
  if (event.event_type === 'email.attachment') {
    const recipients = Array.isArray(d.recipients) ? d.recipients.filter((r: unknown) => typeof r === 'string') : [];
    const more = recipients.length > 3 || d.recipients_truncated;
    return <Cell primary={(recipients.slice(0, 3).join(', ') || '—') + (more ? ' …' : '')} secondary={words(d.sender, d.gateway)} />;
  }
  const removable = d.removable || event.event_type === 'file.removable_write' || event.event_type.startsWith('usb.file');
  const site = words(d.domain || d.site);
  const location = event.event_type === 'file.download' && site ? tr("Источник загрузки — {0}", site)
    : removable ? words(tr("Съёмный носитель"), d.model, d.serial)
    : words(cloudProviderName(d.cloud_provider), site, app, d.printer, d.destination);
  return <Cell primary={location || path || '—'} secondary={location ? path : ''} />;
}

const columns: Column<Row>[] = [
  { key: 'time', title: tr("Время"), render: (e) => formatDateTime(e.occurred_at), width: '154px' },
  {
    key: 'action', title: tr("Действие и файл"),
    render: (e) => <Cell primary={activity(e)} secondary={words(e.details.filename || e.details.name || String(e.details.path ?? '').split(/[\\/]/).pop())} />,
  },
  {
    key: 'actor', title: tr("Пользователь и устройство"),
    render: (e) => <Cell primary={e.username || '—'} secondary={words(e.hostname || e.endpoint_id, e.department)} />,
  },
  { key: 'place', title: tr("Место, источник или адресат"), render: place },
  { key: 'outcome', title: tr("Результат"), render: (e) => <EventOutcomeBadge event={e} />, width: '170px' },
];

function History({ hash }: { hash: string }) {
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<Row | null>(null);
  const order = useRef<Row[]>([]);
  const list = useLoader<Row>((signal) => api('/file-history' + query({ hash, offset, limit: PAGE }), 'GET', undefined, { signal }), [hash, offset]);
  const data = list.data;
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <div className="dlp-scene scene-history" aria-hidden />
      {data && data.items?.length > 0 && (
        <ol className="history-track" aria-label={tr("Хронология файла")}>
          {data.items.map((event: Row) => (
            <li key={event.id}>
              <time dateTime={event.occurred_at}>{formatDateTime(event.occurred_at)}</time>
              {activity(event)}
            </li>
          ))}
        </ol>
      )}
      <Note>{tr("Сначала показано самое раннее доступное событие. Совпадение SHA-256 связывает одинаковое содержимое. Открытие файла или попытка отправки сами по себе не подтверждают доставку.")}</Note>
      <Panel
        flush
        title={tr("Хронология файла")}
        count={data?.total}
        description={data && tr("Устройств — {0} · Учётных записей — {1}", data.devices, data.accounts)}
        actions={<RefreshButton onClick={list.reload} />}
      >
        <DataTable
          label={tr("Хронология файла")}
          columns={columns}
          rows={data?.items ?? []}
          rowKey={(row) => row.id}
          onOpen={setOpen}
          activeKey={open?.id}
          orderRef={order}
          loading={list.loading}
          pageSize={PAGE}
          total={data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={!list.error && <EmptyState title={tr("Событий с этим SHA-256 нет")} hint={tr("В истории учитываются доступные события, в которых источник передал полный хеш файла.")} />}
        />
      </Panel>
      {open && <EventSheet fromHistory event={open} onClose={() => setOpen(null)} step={() => rowStep(order.current, (row) => row.id === open.id, setOpen)} />}
    </Stack>
  );
}

export function FileHistoryPage() {
  const [text, setText] = useState(() => routeParams().get('hash')?.trim() ?? '');
  const [hash, setHash] = useState(() => digestShape.test(text) ? text.toLowerCase() : '');
  const [reading, setReading] = useState(false);
  const [error, setError] = useState('');
  const file = useRef<HTMLInputElement>(null);
  const valid = digestShape.test(text.trim());

  // Only the digest is queried. Web Crypto reads the entire file into memory.
  const findFile = async (selected: File) => {
    setError('');
    setText('');
    setHash('');
    if (selected.size > 64 * 1024 * 1024) {
      setError(tr("Файл больше 64 МиБ. Введите его SHA-256 вручную."));
      return;
    }
    setReading(true);
    try {
      const digest = await crypto.subtle.digest('SHA-256', await selected.arrayBuffer());
      const value = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
      setText(value);
      setHash(value);
    } catch {
      setError(tr("Не удалось прочитать файл. Введите его SHA-256 вручную."));
    } finally {
      setReading(false);
    }
  };

  return (
    <Page title={tr("История файла")} description={tr("Где встречался файл, кто с ним работал и куда его пытались передать.")}>
      <Panel>
        <Stack>
          <form
            className="dlp-actions"
            style={{ alignItems: 'end' }}
            onSubmit={(event) => {
              event.preventDefault();
              if (valid && !reading) setHash(text.trim().toLowerCase());
            }}
          >
            <div style={{ flex: '1 1 480px', minWidth: 0 }}>
              <Field label={tr("SHA-256 файла")}>
                <Input
                  autoComplete="off"
                  placeholder={tr("64 шестнадцатеричных знака")}
                  disabled={reading}
                  value={text}
                  onChange={(_, data) => { setText(data.value); setHash(''); setError(''); }}
                />
              </Field>
            </div>
            <Button type="submit" appearance="primary" disabled={!valid || reading}>{tr("Найти")}</Button>
            {window.crypto?.subtle && (
              <>
                <input
                  hidden
                  type="file"
                  ref={file}
                  onChange={(event) => {
                    const selected = event.target.files?.[0];
                    event.target.value = '';
                    if (selected) void findFile(selected);
                  }}
                />
                <Button loading={reading} onClick={() => file.current?.click()}>{tr("Выбрать файл")}</Button>
              </>
            )}
          </form>
          <ErrorBar message={error || (text.trim() && !valid ? tr("Укажите полный SHA-256 файла из 64 шестнадцатеричных знаков") : '')} />
          <Muted>{tr("Историю можно открыть из карточки события с хешем файла.")} {window.crypto?.subtle && tr("Для файла до 64 МиБ браузер вычислит SHA-256 на компьютере. На сервер уйдёт только хеш.")}</Muted>
        </Stack>
      </Panel>
      {!hash && <div className="dlp-scene scene-history" aria-hidden />}
      {hash && <History key={hash} hash={hash} />}
    </Page>
  );
}
