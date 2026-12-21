import { useEffect, useRef, useState } from 'react';
import { Icon } from '../components/icons';
import { api, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, useReportDownload } from '../services/hooks';
import { useReportPeriod } from '../services/report-period';
import { channelLabel, eventFacts, eventSubject, eventTypeName, formatDateTime, inspectionSummary, isSecurityEvidenceEvent, severityLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Button,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  EventOutcomeBadge,
  Filters,
  Json,
  KeyValues,
  MenuButton,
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
  rowStep,
  type Column,
  type SheetStepper,
  FilterSelect,
  RefreshButton,
  Input,
} from '../components/ui';
import { tr } from '../services/i18n';

const PAGE = 50;
const channelFilters = [
  { value: 'usb', label: 'USB' },
  { value: 'file', label: tr("Файлы") },
  { value: 'web', label: tr("Веб") },
  { value: 'download', label: channelLabel.download },
  { value: 'email', label: tr("Почта") },
  { value: 'print', label: tr("Печать") },
  { value: 'app', label: tr("Программы") },
  { value: 'screen', label: tr("Снимки экрана") },
  { value: 'clipboard', label: tr("Буфер обмена") },
  { value: 'defender', label: channelLabel.defender },
  { value: 'ransomware', label: channelLabel.ransomware },
];

const columns: Column<Row>[] = [
  { key: 'time', title: tr("Время"), render: (e) => formatDateTime(e.occurred_at, true), width: '130px' },
  { key: 'event', title: tr("Событие"), render: (e) => <Cell primary={eventTypeName(e.event_type)} secondary={eventSubject(e.details, e.event_type)} /> },
  { key: 'device', title: tr("Устройство"), render: (e) => <Cell primary={e.hostname} secondary={e.username || e.department} />, width: '190px' },
  { key: 'severity', title: tr("Критичность"), render: (e) => <SeverityBadge value={e.severity} />, width: '168px' },
  { key: 'outcome', title: tr("Результат"), render: (e) => <EventOutcomeBadge event={e} />, width: '230px' },
];

// A text approval has a digest too. Only file observations belong in file history.
function historyHash(event: Row): string {
  const hash = event.details?.sha256;
  if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/i.test(hash)) return '';
  const type = event.event_type;
  const file = type.startsWith('file.') || type.startsWith('usb.file') ||
    ['web.upload', 'app.file_transfer', 'email.attachment', 'screen.capture', 'print.document'].includes(type) ||
    (type === 'web.approval_requested' && event.details.kind === 'file');
  return file ? hash.toLowerCase() : '';
}

export function EventSheet({ event, onClose, step, fromHistory }: { event: Row; onClose: () => void; step?: SheetStepper; fromHistory?: boolean }) {
  const hash = !fromHistory && historyHash(event);
  const facts = eventFacts(event.event_type, event.details);
  const securityEvidence = isSecurityEvidenceEvent(event.event_type);
  const suspiciousChanges = event.event_type === 'ransomware.suspected';
  const clipboard = event.event_type === 'clipboard.copy';
  const download = event.event_type === 'file.download';
  const factsTitle = suspiciousChanges ? tr("Наблюдаемые изменения")
    : event.event_type === 'defender.threat' ? tr("Сведения об угрозе")
    : event.event_type === 'defender.folder_access' ? tr("Сведения о попытке записи")
    : download ? tr("Сведения о загрузке")
    : clipboard ? tr("Буфер обмена")
    : event.event_type.startsWith('app.') ? tr("Программа") : tr("Остановка агента");
  return (
    <SideSheet title={eventTypeName(event.event_type)} onClose={onClose} step={step}>
      <Stack>
        <div className="dlp-actions">
          <EventOutcomeBadge event={event} />
          {hash && <Button as="a" href={'#/file-history?hash=' + hash}>{tr("Открыть историю файла")}</Button>}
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
        {!securityEvidence && (
          <>
            <SectionTitle>{tr("Сработавшие политики")}</SectionTitle>
            {event.matches.length ? (
              <KeyValues items={event.matches.map((match: Row) => [match.name, tr("версия {0} · {1}", match.version, String(match.mode).toUpperCase())])} />
            ) : (
              <Muted>{tr("Совпадений с опубликованными политиками нет.")}</Muted>
            )}
          </>
        )}
        {facts.length > 0 && (
          <>
            <SectionTitle>{factsTitle}</SectionTitle>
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
        {!securityEvidence && <Muted>{clipboard ? tr("На сервер передаются типы обнаруженных данных и число совпадений.") : tr("Текст документов на сервер не передаётся: только путь, классификаторы и число совпадений.")}</Muted>}
        <Json value={event.details} />
      </Stack>
    </SideSheet>
  );
}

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
  const period = useReportPeriod(params);
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<Row | null>(null);
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  const username = useDebounced(person);
  const typedHash = useDebounced(hashText.trim());
  // A hash is sent once it has the shape the server accepts; a shorter one waits for more characters.
  const hash = hashShape.test(typedHash) ? typedHash : '';
  const policies = useLoader<Row[]>(() => api('/policies'), [], 0);
  const filter = { q, severity, channel, username, hash, policy_id: policy, since: period.since, until: period.until };
  const files = useReportDownload();
  const fileHash = hashText.trim();
  const exportQuery = query({ ...filter, q: search.trim(), username: person.trim(), hash: fileHash });
  useEffect(() => setOffset(0), [q, severity, channel, username, hash, policy, period.since, period.until]);
  const list = useLoader<Row>(
    (signal) => period.invalid ? Promise.resolve({ items: [], total: 0 }) : api('/events' + query({ ...filter, offset, limit: PAGE }), 'GET', undefined, { signal }),
    [q, severity, channel, username, hash, policy, period.since, period.until, offset],
    60,
  );
  return (
    <Page
      title={tr("События")}
      description={tr("Наблюдаемые действия и результаты проверки политик.")}
      actions={
        <>
          <RefreshButton onClick={list.reload} />
          {can('export') && (
            <MenuButton
              label={tr("Экспорт")}
              icon={<Icon name="download" />}
              disabled={period.invalid || Boolean(fileHash && !hashShape.test(fileHash))}
              loading={files.pending}
              items={[
                { key: 'csv', label: tr("Таблица CSV"), onClick: () => files.download('/reports/events.csv' + exportQuery) },
                { key: 'pdf', label: tr("Документ PDF"), onClick: () => files.download('/reports/events.pdf' + exportQuery) },
              ]}
            />
          )}
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <ErrorBar message={period.invalid ? tr("Дата окончания периода не может быть раньше даты начала") : ''} />
      <ErrorBar message={files.error} />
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
            <Input type="date" aria-label={tr("Период с")} title={period.from.exact ? formatDateTime(period.since) : undefined} value={period.from.date} onChange={(_, data) => period.changeFrom(data.value)} />
            <Input type="date" aria-label={tr("Период по")} title={period.to.exact ? formatDateTime(period.until) : undefined} value={period.to.date} onChange={(_, data) => period.changeTo(data.value)} />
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
