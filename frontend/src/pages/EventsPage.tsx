import { useEffect, useRef, useState } from 'react';
import { DownloadOutlined } from '@ant-design/icons';
import { api, fileUrl, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader } from '../services/hooks';
import { eventFacts, eventSubject, eventTypeName, formatDateTime, inspectionSummary, outcomeLabel, outcomeTone, severityLabel } from '../services/labels';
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
  QuickFilters,
  Search,
  SectionTitle,
  SeverityBadge,
  SideSheet,
  Stack,
  StatusBadge,
  rowStep,
  type Column,
  type SheetStepper,
  FilterSelect,
  RefreshButton,
  Button,
  Input,
} from '../components/ui';
import { tr } from '../services/i18n';

const PAGE = 50;
const channelFilters = [
  { value: 'usb', label: 'USB' },
  { value: 'file', label: tr("Файлы") },
  { value: 'web', label: tr("Веб") },
  { value: 'email', label: tr("Почта") },
  { value: 'print', label: tr("Печать") },
  { value: 'app', label: tr("Программы") },
  { value: 'screen', label: tr("Снимки экрана") },
];

const columns: Column<Row>[] = [
  { key: 'time', title: tr("Время"), render: (e) => formatDateTime(e.occurred_at, true), width: '130px' },
  { key: 'event', title: tr("Событие"), render: (e) => <Cell primary={eventTypeName(e.event_type)} secondary={eventSubject(e.details)} /> },
  { key: 'device', title: tr("Устройство"), render: (e) => <Cell primary={e.hostname} secondary={e.username || e.department} />, width: '190px' },
  { key: 'severity', title: tr("Критичность"), render: (e) => <SeverityBadge value={e.severity} />, width: '130px' },
  { key: 'outcome', title: tr("Результат"), render: (e) => <StatusBadge value={e.outcome} labels={outcomeLabel} tones={outcomeTone} />, width: '230px' },
];

function EventSheet({ event, onClose, step }: { event: Row; onClose: () => void; step?: SheetStepper }) {
  const facts = eventFacts(event.event_type, event.details);
  return (
    <SideSheet title={eventTypeName(event.event_type)} onClose={onClose} step={step}>
      <Stack>
        <div>
          <StatusBadge value={event.outcome} labels={outcomeLabel} tones={outcomeTone} />
        </div>
        <KeyValues
          items={[
            [tr("Тип события"), <Mono key="type">{event.event_type}</Mono>],
            [tr("Время"), formatDateTime(event.occurred_at)],
            [tr("Получено сервером"), formatDateTime(event.received_at)],
            [tr("Устройство"), event.hostname],
            [tr("Подразделение"), event.department],
            [tr("Пользователь сеанса"), event.username],
            [tr("ID события"), <Mono key="id">{event.id}</Mono>],
          ]}
        />
        <SectionTitle>{tr("Сработавшие политики")}</SectionTitle>
        {event.matches.length ? (
          <KeyValues items={event.matches.map((match: Row) => [match.name, tr("версия {0} · {1}", match.version, String(match.mode).toUpperCase())])} />
        ) : (
          <Muted>{tr("Совпадений с опубликованными политиками нет.")}</Muted>
        )}
        {facts.length > 0 && (
          <>
            <SectionTitle>{event.event_type.startsWith('app.') ? tr("Программа") : tr("Остановка агента")}</SectionTitle>
            <KeyValues items={facts} />
          </>
        )}
        {inspectionSummary(event.details).length > 0 && (
          <>
            <SectionTitle>{tr("Проверка содержимого")}</SectionTitle>
            <KeyValues items={inspectionSummary(event.details)} />
          </>
        )}
        <SectionTitle>{tr("Метаданные")}</SectionTitle>
        <Muted>{tr("Текст документов на сервер не передаётся: только путь, классификаторы и число совпадений.")}</Muted>
        <Json value={event.details} />
      </Stack>
    </SideSheet>
  );
}

/** A moment in the form the server stores it (UTC, microseconds): the bounds are compared with stored moments as text. */
const stamp = (moment: Date) => moment.toISOString().replace('Z', '000+00:00');
/** Midnight at the start of a day of a date field, in the time zone of the browser — the one the list shows times in. */
const midnight = (day: string, after = 0) => {
  const moment = new Date(day + 'T00:00:00');
  moment.setDate(moment.getDate() + after);
  return moment;
};
/** A day of a date field as the bounds of the stored moments: from its first to its last microsecond, local time. */
const dayStart = (day: string) => (day ? stamp(midnight(day)) : '');
const dayEnd = (day: string) => (day ? stamp(new Date(midnight(day, 1).getTime() - 1)).replace(/\.\d{6}\+/, '.999999+') : '');
const hashShape = /^[0-9a-fA-F]{8,64}$/;

export function EventsPage() {
  const { can } = useApp();
  const [search, setSearch] = useState('');
  const [params] = useState(routeParams);
  const [severity, setSeverity] = useState(params.get('severity') ?? '');
  const [channel, setChannel] = useState(params.get('channel') ?? '');
  const [person, setPerson] = useState(params.get('username') ?? '');
  const [hashText, setHashText] = useState(params.get('hash') ?? '');
  const [policy, setPolicy] = useState(params.get('policy_id') ?? '');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<Row | null>(null);
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  const username = useDebounced(person);
  const typedHash = useDebounced(hashText.trim());
  // A hash is sent once it has the shape the server accepts; a shorter one waits for more characters.
  const hash = hashShape.test(typedHash) ? typedHash : '';
  const policies = useLoader<Row[]>(() => api('/policies'), [], 0);
  const filter = { q, severity, channel, username, hash, policy_id: policy, since: dayStart(from), until: dayEnd(to) };
  useEffect(() => setOffset(0), [q, severity, channel, username, hash, policy, from, to]);
  const list = useLoader<Row>(() => api('/events' + query({ ...filter, offset, limit: PAGE })), [q, severity, channel, username, hash, policy, from, to, offset], 60);
  return (
    <Page
      title={tr("События")}
      description={tr("Наблюдаемые действия и результаты проверки политик.")}
      actions={
        <>
          {can('export') && (
            <Button as="a" href={fileUrl('/reports/events.csv' + query(filter))} icon={<DownloadOutlined />}>
              
              {tr("Экспорт CSV")}
            </Button>
          )}
          {can('export') && (
            <Button as="a" href={fileUrl('/reports/events.pdf' + query(filter))} icon={<DownloadOutlined />}>
              {tr("Экспорт PDF")}
            </Button>
          )}
          <RefreshButton onClick={list.reload} />
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        lead={<QuickFilters label={tr("Канал")} value={channel} onChange={setChannel} options={[{ value: '', label: tr("Все"), count: channel ? undefined : list.data?.total }, ...channelFilters]} />}
        actions={
          <Filters>
            <Search placeholder={tr("Компьютер, пользователь, тип или номер DLP-…")} value={search} onChange={setSearch} />
            <Search label={tr("Пользователь")} placeholder={tr("Пользователь (учётная запись)")} value={person} onChange={setPerson} />
            <Search label={tr("Хеш файла")} placeholder={tr("Хеш файла SHA-256")} value={hashText} onChange={setHashText} />
            <FilterSelect aria-label={tr("Политика")} value={policy} onChange={(_, data) => setPolicy(data.value)}>
              <option value="">{tr("Любая политика")}</option>
              {(policies.data ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </FilterSelect>
            <Input type="date" aria-label={tr("Период с")} value={from} onChange={(_, data) => setFrom(data.value)} />
            <Input type="date" aria-label={tr("Период по")} value={to} onChange={(_, data) => setTo(data.value)} />
            <FilterSelect aria-label={tr("Критичность")} value={severity} onChange={(_, data) => setSeverity(data.value)}>
              <option value="">{tr("Любая критичность")}</option>
              {Object.entries(severityLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </FilterSelect>
          </Filters>
        }
      >
        <DataTable
          label={tr("События")}
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row.id}
          onOpen={setOpen}
          activeKey={open?.id}
          orderRef={order}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={<EmptyState title={tr("Событий нет")} hint={tr("События появятся после подключения агентов и публикации политик.")} />}
        />
      </Panel>
      {open && <EventSheet event={open} onClose={() => setOpen(null)} step={() => rowStep(order.current, (row) => row.id === open.id, setOpen)} />}
    </Page>
  );
}
