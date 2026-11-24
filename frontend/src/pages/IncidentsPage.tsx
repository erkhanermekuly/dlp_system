import { useEffect, useRef, useState } from 'react';
import { DownloadOutlined, UploadOutlined, UserSwitchOutlined } from '@ant-design/icons';
import { api, ensureConfirmed, fileUrl, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader } from '../services/hooks';
import {
  eventFacts,
  eventSubject,
  eventTypeName,
  formatBytes,
  formatDateTime,
  formatNumber,
  incidentStatusLabel,
  incidentStatusTone,
  outcomeLabel,
  outcomeTone,
  severityLabel,
  severityOrder,
} from '../services/labels';
import { useApp } from '../components/app-context';
import { PlaceWatchDialog } from '../modules/watch-place';
import { BreachNotice } from '../modules/breach';
import { IncidentActs } from '../modules/acts';
import {
  Actions,
  Busy,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  FileField,
  Filters,
  FormGrid,
  KeyValues,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  QuickFilters,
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
  Tooltip,
} from '../components/ui';
import { tr } from '../services/i18n';

const statuses = ['new', 'assigned', 'investigating', 'waiting', 'confirmed', 'false_positive', 'closed'];
const isActive = (incident: Row) => !['closed', 'false_positive'].includes(incident.status);
/** Incidents on one page of the list; the server counts the rest. */
const PAGE = 50;

export const incidentColumns: Column<Row>[] = [
  { key: 'title', title: tr("Инцидент"), render: (i) => <Cell primary={i.title} secondary={<Mono>{i.number}</Mono>} />, sort: (i) => i.title },
  { key: 'device', title: tr("Устройство"), render: (i) => <Cell primary={i.hostname} secondary={i.department} />, sort: (i) => i.hostname, width: '18%' },
  { key: 'severity', title: tr("Критичность"), render: (i) => <SeverityBadge value={i.severity} />, sort: (i) => severityOrder[i.severity] ?? 9, width: '130px' },
  {
    key: 'status',
    title: tr("Статус"),
    render: (i) => <StatusBadge value={i.status} labels={incidentStatusLabel} tones={incidentStatusTone} />,
    sort: (i) => statuses.indexOf(i.status),
    width: '190px',
  },
  { key: 'assignee', title: tr("Ответственный"), render: (i) => i.assignee || '—', sort: (i) => i.assignee || '', width: '16%' },
  { key: 'created', title: tr("Обнаружен"), render: (i) => formatDateTime(i.created_at, true), sort: (i) => i.created_at, width: '130px' },
];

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
        <Button appearance="primary" type="submit" disabled={!ready} icon={<DownloadOutlined />}>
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
            <Button size="small" icon={<DownloadOutlined />} onClick={() => setOpening(item)}>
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
          <Button type="submit" icon={<UploadOutlined />}>
            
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

  const act = async (payload: Row, done: string) => {
    setBusy(true);
    try {
      await api('/incidents/' + incidentId + '/actions', 'POST', payload);
      await incident.reload();
      onChanged?.();
      refreshCounters();
      notify(done, 'success');
      if (payload.status === 'false_positive' && can('policies')) setException(true);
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
              <Button onClick={() => setActs(true)}>{tr("Акт об инциденте…")}</Button>
              {can('investigate') && <Button onClick={() => setBreach(true)}>{tr("Сведения для уполномоченного органа…")}</Button>}
              {can('watch') && isActive(data) && <Button onClick={() => setWatch(true)}>{tr("Особый контроль…")}</Button>}
              {can('investigate') && isActive(data) && data.assignee !== me.name && (
                <Button
                  appearance="primary"
                  icon={<UserSwitchOutlined />}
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
          <Note>{tr("Срабатывание правила требует проверки и не подтверждает утечку.")}</Note>
          <div className="dlp-sheet-columns">
            <Stack>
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
                          <Caption1>{eventSubject(event.details)}</Caption1>
                          <StatusBadge value={event.outcome} labels={outcomeLabel} tones={outcomeTone} />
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
              {data.status === 'false_positive' && can('policies') && data.policy_id && (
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
      {data && exception && (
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
  const { can } = useApp();
  // A link from the overview, the search or a notification may say what to show first.
  const [params] = useState(routeParams);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState(params.get('severity') ?? '');
  const [status, setStatus] = useState(params.get('status') ?? '');
  const [view, setView] = useState(params.get('view') ?? (params.get('open') ? 'all' : 'open'));
  const [open, setOpen] = useState(params.get('open') ?? '');
  const [offset, setOffset] = useState(0);
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  useEffect(() => setOffset(0), [q, severity, status, view]);
  // The server pages the list and counts every view itself: an open incident older than any page is still counted
  // and found, however many incidents there are.
  const list = useLoader<Row>(() => api('/incidents' + query({ q, severity, status, view, offset, limit: PAGE })), [q, severity, status, view, offset], 60);
  const counts: Row = list.data?.counts ?? {};
  const rows: Row[] = list.data?.items ?? [];
  return (
    <Page
      title={tr("Инциденты")}
      description={tr("Срабатывания правил, требующие проверки, и ход расследований.")}
      actions={
        <>
          {can('export') && (
            <Tooltip content={tr("Все инциденты с учётом фильтров критичности и статуса")} relationship="description">
              <Button as="a" href={fileUrl('/reports/incidents.csv' + query({ severity, status }))} icon={<DownloadOutlined />}>
                
                {tr("Экспорт CSV")}
              </Button>
            </Tooltip>
          )}
          {can('export') && (
            <Button as="a" href={fileUrl('/reports/incidents.pdf' + query({ severity, status }))} icon={<DownloadOutlined />}>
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
        lead={
          <QuickFilters
            label={tr("Вид списка")}
            value={view}
            onChange={(next) => {
              setView(next);
              setStatus('');
            }}
            options={[
              { value: 'open', label: tr("Открытые"), count: counts.open },
              { value: 'unassigned', label: tr("Без ответственного"), count: counts.unassigned },
              { value: 'mine', label: tr("Мои"), count: counts.mine },
              { value: 'all', label: tr("Все"), count: counts.all },
            ]}
          />
        }
        actions={
          <Filters>
            <Search placeholder={tr("Номер или название")} value={search} onChange={setSearch} />
            <FilterSelect aria-label={tr("Критичность")} value={severity} onChange={(_, data) => setSeverity(data.value)}>
              <option value="">{tr("Любая критичность")}</option>
              {Object.entries(severityLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect aria-label={tr("Статус")} value={status}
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
          </Filters>
        }
      >
        <DataTable
          label={tr("Инциденты")}
          columns={incidentColumns}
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
