import { useEffect, useState } from 'react';
import { Button, Select } from '@fluentui/react-components';
import { ArrowDownload20Regular, ArrowSync20Regular } from '@fluentui/react-icons';
import { api, fileUrl, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { channelLabel, eventSubject, eventTypeName, formatDateTime, outcomeLabel, outcomeTone, severityLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  Filters,
  Json,
  KeyValues,
  Mono,
  Muted,
  Page,
  Panel,
  Search,
  SectionTitle,
  SeverityBadge,
  SideSheet,
  Stack,
  StatusBadge,
  type Column,
} from '../components/ui';

const PAGE = 50;

const columns: Column<Row>[] = [
  { key: 'time', title: 'Время', render: (e) => formatDateTime(e.occurred_at, true), width: '130px' },
  { key: 'event', title: 'Событие', render: (e) => <Cell primary={eventTypeName(e.event_type)} secondary={eventSubject(e.details)} /> },
  { key: 'device', title: 'Устройство', render: (e) => <Cell primary={e.hostname} secondary={e.username || e.department} /> },
  { key: 'severity', title: 'Критичность', render: (e) => <SeverityBadge value={e.severity} />, width: '130px' },
  { key: 'outcome', title: 'Результат', render: (e) => <StatusBadge value={e.outcome} labels={outcomeLabel} tones={outcomeTone} />, width: '230px' },
];

function EventSheet({ event, onClose }: { event: Row; onClose: () => void }) {
  return (
    <SideSheet title={eventTypeName(event.event_type)} onClose={onClose}>
      <Stack>
        <div>
          <StatusBadge value={event.outcome} labels={outcomeLabel} tones={outcomeTone} />
        </div>
        <KeyValues
          items={[
            ['Тип события', <Mono key="type">{event.event_type}</Mono>],
            ['Время', formatDateTime(event.occurred_at)],
            ['Получено сервером', formatDateTime(event.received_at)],
            ['Устройство', event.hostname],
            ['Подразделение', event.department],
            ['Пользователь сеанса', event.username],
            ['ID события', <Mono key="id">{event.id}</Mono>],
          ]}
        />
        <SectionTitle>Сработавшие политики</SectionTitle>
        {event.matches.length ? (
          <KeyValues items={event.matches.map((match: Row) => [match.name, `версия ${match.version} · ${String(match.mode).toUpperCase()}`])} />
        ) : (
          <Muted>Совпадений с опубликованными политиками нет.</Muted>
        )}
        <SectionTitle>Метаданные</SectionTitle>
        <Muted>Текст документов на сервер не передаётся: только путь, классификаторы и число совпадений.</Muted>
        <Json value={event.details} />
      </Stack>
    </SideSheet>
  );
}

export function EventsPage() {
  const { can } = useApp();
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [channel, setChannel] = useState('');
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<Row | null>(null);
  const q = useDebounced(search);
  useEffect(() => setOffset(0), [q, severity, channel]);
  const list = useLoader<Row>(() => api('/events' + query({ q, severity, channel, offset, limit: PAGE })), [q, severity, channel, offset], 60);
  return (
    <Page
      title="События"
      description="Наблюдаемые действия и результаты проверки политик."
      actions={
        <>
          {can('export') && (
            <Button as="a" href={fileUrl('/reports/events.csv' + query({ q, severity, channel }))} icon={<ArrowDownload20Regular />}>
              Экспорт CSV
            </Button>
          )}
          <Button icon={<ArrowSync20Regular />} onClick={list.reload}>
            Обновить
          </Button>
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title="Журнал событий"
        count={list.data?.total}
        actions={
          <Filters>
            <Search placeholder="Компьютер, пользователь или тип" value={search} onChange={setSearch} />
            <Select aria-label="Критичность" value={severity} onChange={(_, data) => setSeverity(data.value)}>
              <option value="">Любая критичность</option>
              {Object.entries(severityLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
            <Select aria-label="Канал" value={channel} onChange={(_, data) => setChannel(data.value)}>
              <option value="">Все каналы</option>
              {Object.entries(channelLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </Filters>
        }
      >
        <DataTable
          label="События"
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row.id}
          onOpen={setOpen}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={<EmptyState title="Событий нет" hint="События появятся после подключения агентов и публикации политик." />}
        />
      </Panel>
      {open && <EventSheet event={open} onClose={() => setOpen(null)} />}
    </Page>
  );
}
