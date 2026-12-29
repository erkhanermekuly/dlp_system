import { useEffect, useRef, useState } from 'react';
import { Icon } from '../components/icons';
import { api, ensureConfirmed, fileUrl, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, useReportDownload } from '../services/hooks';
import { useReportPeriod } from '../services/report-period';
import {
  eventFacts,
  eventSubject,
  eventTypeName,
  formatBytes,
  formatDateTime,
  formatMoment,
  formatNumber,
  incidentStatusLabel,
  incidentStatusTone,
  isSecurityEvidenceEvent,
  severityLabel,
  severityOrder,
} from '../services/labels';
import { useApp } from '../components/app-context';
import { PlaceWatchDialog } from '../modules/watch-place';
import { BreachNotice } from '../modules/breach';
import { IncidentActs, JournalLine } from '../modules/acts';
import {
  Actions,
  Busy,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  EventOutcomeBadge,
  FileField,
  Filters,
  KeyValues,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  MenuButton,
  ViewCards,
  Search,
  SectionTitle,
  SeverityBadge,
  SideSheet,
  Stack,
  StatusBadge,
  Timeline,
  rowStep,
  useFormStyles,
  type Column,
  type SheetStepper,
  FilterSelect,
  RefreshButton,
  Button,
  Caption1,
  Checkbox,
  Field,
  Input,
  Modal,
  Select,
  Text,
  Textarea,
} from '../components/ui';
import { tr } from '../services/i18n';

const statuses = ['new', 'assigned', 'investigating', 'waiting', 'confirmed', 'false_positive', 'closed'];
const isActive = (incident: Row) => !['closed', 'false_positive'].includes(incident.status);
/** Incidents on one page of the list; the server counts the rest. */
const PAGE = 50;

/** Takes incidents into work: the person asking becomes the assignee, a new incident becomes assigned. */
async function takeIncidents(incidents: Row[], name: string) {
  for (const incident of incidents) {
    await api('/incidents/' + incident.id + '/actions', 'POST', { status: incident.status === 'new' ? 'assigned' : incident.status, assignee: name, comment: tr("Взято в работу") });
  }
}

/** The assignee of an incident, or «Взять себе» for an open one nobody has taken. */
function Assignee({ incident, onChanged }: { incident: Row; onChanged?: () => void }) {
  const { can, me, notify, refreshCounters } = useApp();
  const [busy, setBusy] = useState(false);
  if (incident.assignee) return <>{incident.assignee}</>;
  if (!can('investigate') || !isActive(incident)) return <Muted>{tr("Не назначен")}</Muted>;
  return (
    <span className="dlp-take" onClick={(event) => event.stopPropagation()} onKeyDown={(event) => event.stopPropagation()}>
      <Button
        appearance="transparent"
        size="small"
        icon={<Icon name="person_add" />}
        loading={busy}
        aria-label={tr("Взять себе: {0}", incident.number)}
        onClick={async () => {
          setBusy(true);
          try {
            await takeIncidents([incident], me.name);
            notify(tr("Инцидент назначен на вас"), 'success');
            refreshCounters();
            onChanged?.();
          } catch (problem) {
            notify((problem as Error).message, 'error');
          } finally {
            setBusy(false);
          }
        }}
      >
        {tr("Взять себе")}
      </Button>
    </span>
  );
}

/** The columns of a list of incidents; `onChanged` reloads the list after an incident is taken from it. */
function incidentColumns(onChanged?: () => void): Column<Row>[] {
  return [
    { key: 'title', title: tr("Инцидент"), render: (i) => <Cell primary={i.title} secondary={<Mono>{i.number}</Mono>} />, sort: (i) => i.title },
    { key: 'device', title: tr("Устройство"), render: (i) => <Cell primary={i.hostname} secondary={i.department} />, sort: (i) => i.hostname, width: '17%' },
    { key: 'severity', title: tr("Критичность"), render: (i) => <SeverityBadge value={i.severity} />, sort: (i) => severityOrder[i.severity] ?? 9, width: '168px' },
    {
      key: 'status',
      title: tr("Статус"),
      render: (i) => <StatusBadge value={i.status} labels={incidentStatusLabel} tones={incidentStatusTone} />,
      sort: (i) => statuses.indexOf(i.status),
      width: '196px',
    },
    { key: 'assignee', title: tr("Ответственный"), render: (i) => <Assignee incident={i} onChanged={onChanged} />, sort: (i) => i.assignee || '', width: '15%' },
    {
      key: 'created',
      title: tr("Обнаружен"),
      render: (i) => {
        const moment = formatMoment(i.created_at);
        return <Cell plain primary={moment.time} secondary={moment.day} />;
      },
      sort: (i) => i.created_at,
      width: '130px',
    },
  ];
}

/** AC-04: a piece of evidence opens only with a reason, which the audit log keeps with the download. */
function EvidenceReason({ item, onClose }: { item: Row; onClose: () => void }) {
  const [reason, setReason] = useState('');
  const ready = reason.trim().length >= 3;
  return (
    <Modal
      title={tr("Основание просмотра доказательства")}
      onClose={onClose}
      onSubmit={async () => {
        if (!ready) return;
        // Evidence is among the most sensitive: the password entered within the last minutes (ASVS 3.7.1).
        if (!(await ensureConfirmed())) return;
        // The file comes as an attachment: the console stays where it is.
        const link = document.createElement('a');
        link.href = fileUrl('/evidence/' + item.id + '/download' + query({ reason: reason.trim() }));
        link.rel = 'noopener';
        document.body.appendChild(link);
        link.click();
        link.remove();
        onClose();
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={!ready} icon={<Icon name="download" />}>
          {tr("Скачать")}
        </Button>
      }
    >
      <Stack>
        <Muted>{tr("Файл «{0}». Основание записывается в журнал аудита вместе со скачиванием.", item.filename)}</Muted>
        <Field label={tr("Основание")} required hint={tr("Например: расследование инцидента, запрос руководителя ИБ")}>
          <Textarea name="reason" required minLength={3} maxLength={500} value={reason} onChange={(_, data) => setReason(data.value)} />
        </Field>
      </Stack>
    </Modal>
  );
}

/** Encrypted attachments of an incident: list, upload, download and the keep-beyond-retention switch. */
function Evidence({ incidentId }: { incidentId: string }) {
  const form = useFormStyles();
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/incidents/' + incidentId + '/evidence'), [incidentId]);
  const [held, setHeld] = useState<Record<string, boolean>>({});
  const [opening, setOpening] = useState<Row | null>(null);
  return (
    <Stack>
      {opening && <EvidenceReason item={opening} onClose={() => setOpening(null)} />}
      <ErrorBar message={list.error} onRetry={list.reload} />
      {(list.data ?? []).map((item) => (
        <div key={item.id}>
          <Text weight="semibold">{item.filename}</Text>
          <div>
            <Muted>
              {formatBytes(item.size)} · {item.author} · {formatDateTime(item.created_at)}
            </Muted>
          </div>
          <div>
            <Mono>ID {item.id}</Mono>
          </div>
          <div>
            <Mono>SHA-256 {item.sha256}</Mono>
          </div>
          <Actions>
            <Button size="small" icon={<Icon name="download" />} onClick={() => setOpening(item)}>
              {tr("Скачать…")}
            </Button>
            <Checkbox
              label={tr("Запрет автоудаления")}
              checked={held[item.id] ?? item.legal_hold}
              onChange={async (_, data) => {
                const hold = Boolean(data.checked);
                // Show the choice at once; the server answer confirms it or puts the box back.
                setHeld((now) => ({ ...now, [item.id]: hold }));
                try {
                  await api('/evidence/' + item.id + '/hold', 'PATCH', {
                    legal_hold: hold,
                    reason: hold ? tr("Сохранить на период расследования") : tr("Расследование не требует дополнительного удержания"),
                  });
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                }
                await list.reload();
                setHeld(({ [item.id]: _settled, ...rest }) => rest);
              }}
            />
          </Actions>
        </div>
      ))}
      {list.data && !list.data.length && <Muted>{tr("Доказательств пока нет.")}</Muted>}
      <form
        className={form}
        onSubmit={async (event) => {
          event.preventDefault();
          const target = event.currentTarget;
          try {
            await api('/incidents/' + incidentId + '/evidence', 'POST', new FormData(target));
            target.reset();
            await list.reload();
            notify(tr("Доказательство добавлено и зашифровано"), 'success');
          } catch (problem) {
            notify((problem as Error).message, 'error');
          }
        }}
      >
        <FileField label={tr("Файл доказательства")} name="file" required hint={tr("До 1 МиБ. Загрузка и каждое скачивание записываются в аудит.")} />
        <div>
          <Button type="submit" icon={<Icon name="upload" />}>
            
            {tr("Добавить доказательство")}
          </Button>
        </div>
      </form>
    </Stack>
  );
}

/** What a false positive is usually spared by: the file, the site, the printer or the medium of its first event. */
function suggestedException(events: Row[] | undefined): string {
  for (const event of events ?? []) {
    const details = (event.details ?? {}) as Row;
    for (const key of ['filename', 'domain', 'printer', 'serial']) if (details[key]) return String(details[key]);
  }
  return '';
}

/** Incident card: what happened on the left, the next action and the evidence on the right. */
export function IncidentSheet({ incidentId, onClose, onChanged, step }: { incidentId: string; onClose: () => void; onChanged?: () => void; step?: SheetStepper }) {
  const form = useFormStyles();
  const { can, me, navigate, notify, refreshCounters } = useApp();
  const incident = useLoader<Row>(() => api('/incidents/' + incidentId), [incidentId]);
  const [busy, setBusy] = useState(false);
  const [watch, setWatch] = useState(false);
  const [breach, setBreach] = useState(false);
  const [acts, setActs] = useState(false);
  // IN-06: a false positive offers an exception in the rule that opened the incident.
  const [exception, setException] = useState(false);
  // While moving between records the previous answer must not stay on screen: the form below acts on what it shows.
  const data = incident.data?.id === incidentId ? incident.data : undefined;
  const securityIncident = data && data.events.length > 0 && data.events.every((event: Row) => isSecurityEvidenceEvent(event.event_type));

  const act = async (payload: Row, done: string) => {
    setBusy(true);
    try {
      await api('/incidents/' + incidentId + '/actions', 'POST', payload);
      await incident.reload();
      onChanged?.();
      refreshCounters();
      notify(done, 'success');
      if (payload.status === 'false_positive' && can('policies') && !securityIncident) setException(true);
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <SideSheet title={data ? `${data.number} · ${data.title}` : tr("Инцидент")} size="large" onClose={onClose} step={step}>
      <ErrorBar message={incident.error} onRetry={incident.reload} />
      {!data && !incident.error && <Busy />}
      {data && (
        <Stack>
          <div className="dlp-sheet-head">
            <Actions>
              <SeverityBadge value={data.severity} />
              <StatusBadge value={data.status} labels={incidentStatusLabel} tones={incidentStatusTone} />
            </Actions>
            <Actions>
              {can('read') && (
                <Button icon={<Icon name="find_in_page" />} onClick={() => navigate('assistant' + query({ incident: incidentId, number: data.number }))}>
                  {tr("Разобрать с ассистентом")}
                </Button>
              )}
              <Button onClick={() => setActs(true)}>{tr("Акт об инциденте…")}</Button>
              {can('investigate') && <Button onClick={() => setBreach(true)}>{tr("Сведения для уполномоченного органа…")}</Button>}
              {can('watch') && isActive(data) && <Button onClick={() => setWatch(true)}>{tr("Особый контроль…")}</Button>}
              {can('investigate') && isActive(data) && data.assignee !== me.name && (
                <Button
                  appearance="primary"
                  icon={<Icon name="assignment_ind" />}
                  disabled={busy}
                  onClick={() =>
                    void act({ status: data.status === 'new' ? 'assigned' : data.status, assignee: me.name, comment: tr("Взято в работу"), resolution: data.resolution }, tr("Инцидент назначен на вас"))
                  }
                >
                  
                  {tr("Взять в работу")}
                </Button>
              )}
            </Actions>
          </div>
          {!securityIncident && <Note>{tr("Срабатывание правила требует проверки и не подтверждает утечку.")}</Note>}
          <div className="scene-detail">
            {data.events.some((event: Row) => event.event_type?.startsWith('usb.') || event.event_type === 'file.removable_write') && (
              <div className="dlp-scene scene-incident" aria-hidden />
            )}
            <KeyValues
              items={[
                [tr("Пользователь"), data.username || tr("не определён")],
                [tr("Устройство"), data.hostname],
                [tr("Подразделение"), data.department],
                [tr("Обнаружен"), formatDateTime(data.created_at)],
                [tr("Обновлён"), formatDateTime(data.updated_at)],
                [tr("Ответственный"), data.assignee || tr("Не назначен")],
                [tr("Итог расследования"), data.resolution],
              ]}
            />
          </div>
          <div className="dlp-sheet-columns">
            <Stack>
              <SectionTitle>{tr("Связанные события (")}{formatNumber(data.events_total ?? data.events.length)})</SectionTitle>
              {data.events_total > data.events.length && (
                <Muted>{tr("Показаны последние {0} событий из {1}.", formatNumber(data.events.length), formatNumber(data.events_total))}</Muted>
              )}
              <Timeline
                items={data.events.map((event: Row) => {
                  // What a program did and what the agent did about it, for the events that say so.
                  const facts = eventFacts(event.event_type, event.details);
                  return {
                    key: event.id,
                    title: eventTypeName(event.event_type),
                    meta: `${formatDateTime(event.occurred_at)} · ${event.username || tr("пользователь не определён")}`,
                    body: (
                      <>
                        <Actions>
                          <Caption1>{eventSubject(event.details, event.event_type)}</Caption1>
                          <EventOutcomeBadge event={event} />
                        </Actions>
                        {facts.length > 0 && <Muted>{facts.map(([label, value]) => `${label}: ${value}`).join(' · ')}</Muted>}
                      </>
                    ),
                  };
                })}
              />
              <SectionTitle>{tr("История расследования")}</SectionTitle>
              <Timeline
                items={data.history.map((entry: Row, index: number) => ({
                  key: String(index),
                  title: incidentStatusLabel[entry.status] ?? entry.status,
                  meta: `${formatDateTime(entry.at)} · ${entry.actor}${entry.assignee ? tr(" · ответственный: ") + entry.assignee : ''}`,
                  body: (
                    <>
                      <Caption1>{entry.comment}</Caption1>
                      {entry.resolution && <Caption1>{tr("Итог:")} {entry.resolution}</Caption1>}
                    </>
                  ),
                }))}
              />
            </Stack>
            <div className="dlp-stack">
              {!securityIncident && data.status === 'false_positive' && can('policies') && data.policy_id && (
                <Note
                  title={tr("Ложное срабатывание")}
                  actions={
                    <Actions>
                      <Button onClick={() => setException(true)}>{tr("Добавить исключение…")}</Button>
                      <Button onClick={() => navigate('policies?open=' + data.policy_id)}>{tr("Изменить правило")}</Button>
                    </Actions>
                  }
                >
                  {tr("Чтобы правило «{0}» не срабатывало так снова, добавьте в него исключение или измените условие.", data.title)}
                </Note>
              )}
              {can('investigate') && (
                <>
                  <SectionTitle>{tr("Ход расследования: новая запись")}</SectionTitle>
                  <Muted>{tr("Выберите статус, напишите, что проверено, и нажмите «Сохранить запись». Она появится в истории инцидента ниже.")}</Muted>
                  <form
                    className={form}
                    key={data.updated_at}
                    onSubmit={(event) => {
                      event.preventDefault();
                      void act(formValues(event.currentTarget), tr("Действие записано"));
                    }}
                  >
                    <Field label={tr("Статус")}>
                      <Select name="status" defaultValue={data.status === 'new' ? 'assigned' : data.status}>
                        {statuses
                          .filter((status) => status !== 'new')
                          .map((status) => (
                            <option key={status} value={status}>
                              {incidentStatusLabel[status]}
                            </option>
                          ))}
                      </Select>
                    </Field>
                    <Field label={tr("Ответственный")}>
                      <Input name="assignee" defaultValue={data.assignee || me.name} />
                    </Field>
                    <Field label={tr("Комментарий")} required>
                      <Textarea name="comment" required resize="vertical" placeholder={tr("Что проверено и какие меры приняты")} />
                    </Field>
                    <Field label={tr("Итог расследования")} hint={tr("Обязателен для закрытия инцидента.")}>
                      <Input name="resolution" defaultValue={data.resolution} />
                    </Field>
                    <div>
                      <Button appearance="primary" type="submit" disabled={busy}>
                        
                        {tr("Сохранить запись")}
                      </Button>
                    </div>
                  </form>
                </>
              )}
              <SectionTitle>{tr("Журнал учёта: итог рассмотрения")}</SectionTitle>
              <JournalLine incidentId={data.id} status={data.status} />
              {can('evidence') && (
                <>
                  <SectionTitle>{tr("Защищённые доказательства")}</SectionTitle>
                  <Evidence incidentId={data.id} />
                </>
              )}
            </div>
          </div>
        </Stack>
      )}
      {data && breach && <BreachNotice incidentId={data.id} onClose={() => setBreach(false)} />}
      {data && acts && <IncidentActs incidentId={data.id} onClose={() => setActs(false)} />}
      {data && watch && (
        <PlaceWatchDialog
          preset={{
            incidentId: data.id,
            endpointId: data.endpoint_id,
            username: String((data.events as Row[]).find((event) => event.username)?.username ?? '').replace(/^.*\\/, ''),
          }}
          onClose={() => setWatch(false)}
        />
      )}
      {data && !securityIncident && exception && (
        <Modal
          title={tr("Исключение в правило «{0}»", data.title)}
          onClose={() => setException(false)}
          onSubmit={async (target) => {
            setBusy(true);
            try {
              const made = await api<Row>('/incidents/' + data.id + '/exception', 'POST', { exception: formValues(target).exception });
              setException(false);
              await incident.reload();
              notify(tr("Создан черновик v{0} правила с исключением: проверьте и опубликуйте его в «Политиках»", made.version), 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {tr("Создать черновик правила")}
            </Button>
          }
        >
          <Stack>
            <Muted>{tr("Исключение — часть пути, имени файла, сайта, принтера или серийного номера носителя: событие, где она встречается, правило пропускает. Изменение становится черновиком новой версии и действует только после публикации.")}</Muted>
            <Field label={tr("Исключение")} required>
              <Input name="exception" required minLength={2} maxLength={300} defaultValue={suggestedException(data.events as Row[])} />
            </Field>
          </Stack>
        </Modal>
      )}
    </SideSheet>
  );
}

export function IncidentsPage() {
  const { can, me, navigate, notify, refreshCounters } = useApp();
  // A link from the overview, the search or a notification may say what to show first.
  const [params] = useState(routeParams);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState(params.get('severity') ?? '');
  const [status, setStatus] = useState(params.get('status') ?? '');
  const [device, setDevice] = useState(params.get('endpoint_id') ?? '');
  const period = useReportPeriod(params);
  const [view, setView] = useState(params.get('view') ?? (params.get('open') ? 'all' : 'open'));
  const [open, setOpen] = useState(params.get('open') ?? '');
  const [offset, setOffset] = useState(0);
  const [picked, setPicked] = useState<string[]>([]);
  const [taking, setTaking] = useState(false);
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  const filter = { severity, status, endpoint_id: device, view, since: period.since, until: period.until };
  useEffect(() => setOffset(0), [q, severity, status, device, view, period.since, period.until]);
  // The boxes belong to the rows on screen: another page, view or filter starts with none picked.
  useEffect(() => setPicked([]), [q, severity, status, device, view, period.since, period.until, offset]);
  // The server pages the list and counts every view itself: an open incident older than any page is still counted
  // and found, however many incidents there are.
  const list = useLoader<Row>(
    (signal) => period.invalid ? Promise.resolve({ items: [], total: 0 }) : api('/incidents' + query({ q, ...filter, offset, limit: PAGE }), 'GET', undefined, { signal }),
    [q, severity, status, device, view, period.since, period.until, offset],
    60,
  );
  const devices = useLoader<Row[]>(() => api('/endpoints'), []);
  const counts: Row = list.data?.counts ?? {};
  const rows: Row[] = list.data?.items ?? [];
  // Only an open incident nobody has taken can be taken; the box of any other row is left out.
  const takeable = (incident: Row) => can('investigate') && isActive(incident) && !incident.assignee;
  const columns = incidentColumns(list.reload);
  const files = useReportDownload();
  const exportQuery = query({ q: search.trim(), ...filter });
  return (
    <Page
      title={tr("Инциденты")}
      description={tr("Срабатывания правил, требующие проверки, и ход расследований.")}
      actions={
        <>
          <RefreshButton onClick={list.reload} />
          <Button icon={<Icon name="find_in_page" />} onClick={() => navigate('assistant')}>
            {tr("ИИ-ассистент")}
          </Button>
          {can('export') && (
            <MenuButton
              label={tr("Экспорт")}
              icon={<Icon name="download" />}
              disabled={period.invalid}
              loading={files.pending}
              items={[
                { key: 'csv', label: tr("Таблица CSV"), onClick: () => files.download('/reports/incidents.csv' + exportQuery) },
                { key: 'pdf', label: tr("Документ PDF"), onClick: () => files.download('/reports/incidents.pdf' + exportQuery) },
              ]}
            />
          )}
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <ErrorBar message={period.invalid ? tr("Дата окончания периода не может быть раньше даты начала") : ''} />
      <ErrorBar message={files.error} />
      <div className="scene-summary">
        <div className="dlp-scene scene-incident" aria-hidden />
        <ViewCards
          label={tr("Вид списка")}
          value={view}
          onChange={(next) => {
            setView(next);
            setStatus('');
          }}
          options={[
            { value: 'open', icon: 'bolt', label: tr("Открытые"), count: counts.open, hint: tr("Требуют проверки") },
            { value: 'unassigned', icon: 'warning', label: tr("Без ответственного"), count: counts.unassigned, hint: tr("Ждут назначения") },
            { value: 'mine', icon: 'person', label: tr("Мои"), count: counts.mine, hint: tr("Назначены вам") },
            { value: 'all', icon: 'task', label: tr("Все"), count: counts.all, hint: tr("Включая закрытые") },
          ]}
        />
      </div>
      <Panel
        flush
        lead={
          picked.length > 0 ? (
            <div className="dlp-bulk" role="status">
              <b>{tr("Выбрано: {0}", picked.length)}</b>
              <Button
                appearance="primary"
                icon={<Icon name="person_add" />}
                loading={taking}
                onClick={async () => {
                  setTaking(true);
                  try {
                    await takeIncidents(
                      rows.filter((row) => picked.includes(row.id)),
                      me.name,
                    );
                    notify(tr("Назначено на вас: {0}", picked.length), 'success');
                  } catch (problem) {
                    notify((problem as Error).message, 'error');
                  } finally {
                    setTaking(false);
                    setPicked([]);
                    refreshCounters();
                    await list.reload();
                  }
                }}
              >
                {tr("Взять себе")}
              </Button>
              <Button appearance="subtle" onClick={() => setPicked([])}>
                {tr("Снять выбор")}
              </Button>
            </div>
          ) : (
            <Filters>
              <Search placeholder={tr("Номер или название")} value={search} onChange={setSearch} />
              <Input type="date" aria-label={tr("Период с")} title={period.from.exact ? formatDateTime(period.since) : undefined} value={period.from.date} onChange={(_, data) => period.changeFrom(data.value)} />
              <Input type="date" aria-label={tr("Период по")} title={period.to.exact ? formatDateTime(period.until) : undefined} value={period.to.date} onChange={(_, data) => period.changeTo(data.value)} />
              <FilterSelect aria-label={tr("Критичность")} prefix={tr("Критичность")} idle={tr("Критичность: любая")} value={severity} onChange={(_, data) => setSeverity(data.value)}>
                <option value="">{tr("Любая критичность")}</option>
                {Object.entries(severityLabel).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </FilterSelect>
              <FilterSelect
                aria-label={tr("Статус")}
                prefix={tr("Статус")}
                idle={tr("Статус: все")}
                value={status}
                onChange={(_, data) => {
                  setStatus(data.value);
                  // A chosen status may be a closed one: the view must not hide it.
                  if (data.value) setView('all');
                }}
              >
                <option value="">{tr("Все статусы")}</option>
                {statuses.map((value) => (
                  <option key={value} value={value}>
                    {incidentStatusLabel[value]}
                  </option>
                ))}
              </FilterSelect>
              <FilterSelect aria-label={tr("Устройство")} prefix={tr("Устройство")} searchable value={device} onChange={(_, data) => setDevice(data.value)}>
                <option value="">{tr("Все устройства")}</option>
                {[...(devices.data ?? [])]
                  .sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)))
                  .map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.hostname}
                    </option>
                  ))}
              </FilterSelect>
            </Filters>
          )
        }
      >
        <DataTable
          label={tr("Инциденты")}
          columns={columns}
          rows={rows}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          initialSort={{ key: 'created', descending: true }}
          selection={rows.some(takeable) ? { keys: picked, onChange: setPicked, selectable: takeable } : undefined}
          empty={<EmptyState title={counts.all ? tr("В этом виде инцидентов нет") : tr("Инцидентов нет")} hint={counts.all ? tr("Выберите другой вид или измените фильтры.") : tr("Они появятся, когда событие совпадёт с опубликованной политикой.")} />}
        />
      </Panel>
      {open && (
        <IncidentSheet
          incidentId={open}
          onClose={() => setOpen('')}
          onChanged={list.reload}
          step={() => rowStep(order.current, (row) => row.id === open, (row) => setOpen(row.id))}
        />
      )}
    </Page>
  );
}
