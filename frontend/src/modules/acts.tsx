// Official documents of the system. The journal of acts about incidents (registration number, incident, to whom the act
// was mailed): every new incident gets its act, mailed to the information security officer through the mail service
// connected in «Почтовые сервисы». The journal of issued documents: every report, extract of a journal and list the
// system handed out as a file, by its registration number. The check of a file against both journals by its SHA-256.
// And the requisites printed on every document: the organisation, the unit, the place, who signs. The journal of events
// and incidents on the form of the university is downloaded here by its year; the code of the review of an incident
// (Л, Н, И) is set in the card of the incident (JournalLine).
import { useEffect, useState } from 'react';
import { Icon } from '../components/icons';
import { api, fileUrl, formValues, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, useReportDownload } from '../services/hooks';
import { formatBytes, formatDateTime, severityLabel, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Busy,
  Button,
  Cell,
  Checkbox,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  FileField,
  FormGrid,
  Input,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  RefreshButton,
  Search,
  Select,
  SeverityBadge,
  Stack,
  Tab,
  TabList,
  ToneBadge,
  Tooltip,
  type Column,
} from '../components/ui';
import { IncidentSheet } from '../pages/IncidentsPage';
import { tr } from '../services/i18n';

const mailStatusLabel: Record<string, string> = {
  queued: tr("Отправляется"),
  sent: tr("Отправлен"),
  failed: tr("Не отправлен"),
  not_configured: tr("Почта не настроена"),
  off: tr("Не отправлялся"),
};
const mailStatusTone: Record<string, Tone> = { queued: 'informative', sent: 'success', failed: 'danger', not_configured: 'warning', off: 'subtle' };

function MailBadge({ act }: { act: Row }) {
  return <ToneBadge tone={mailStatusTone[act.mail_status] ?? 'subtle'}>{mailStatusLabel[act.mail_status] ?? act.mail_status}</ToneBadge>;
}

/** Checks a file against the journals by its SHA-256: an act, or a report, an extract, a list the system issued. */
function VerifyDialog({ onClose }: { onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<Row | null>(null);
  const [error, setError] = useState('');
  return (
    <Modal
      title={tr("Проверить подлинность документа")}
      onClose={onClose}
      onSubmit={async (form) => {
        setBusy(true);
        setError('');
        try {
          setAnswer(await api<Row>('/incident-documents/verify', 'POST', new FormData(form)));
        } catch (problem) {
          setError((problem as Error).message);
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          {tr("Проверить")}
        </Button>
      }
    >
      <Stack>
        <Muted>{tr("Выберите PDF документа — акта, отчёта, выписки из журнала, — полученный по почте или скачанный из системы. Его контрольная сумма сравнивается с журналами: изменённый, пересохранённый или чужой файл не будет найден.")}</Muted>
        <FileField label={tr("Файл документа")} name="file" accept=".pdf,application/pdf" required onSelect={() => setAnswer(null)} />
        <ErrorBar message={error} />
        {answer?.document && (
          <Note intent="success" title={tr("Акт подлинный")}>
            {tr("Акт № {0} по инциденту {1} от {2}, сформировал: {3}.", answer.document.number, answer.document.incident_number, formatDateTime(answer.document.created_at), answer.document.created_by === 'system' ? tr("система") : answer.document.created_by)}
          </Note>
        )}
        {answer?.issued && (
          <Note intent="success" title={tr("Документ подлинный")}>
            {tr("{0} № {1} от {2}, сформировал: {3}.", answer.issued.title, answer.issued.number, formatDateTime(answer.issued.created_at), answer.issued.created_by)}
          </Note>
        )}
        {answer && !answer.found && (
          <Note intent="warning" title={tr("Документ не найден в журналах")}>
            {tr("Файл изменён, пересохранён или выдан не этой системой.")}
          </Note>
        )}
      </Stack>
    </Modal>
  );
}

function Journal({ onSetup }: { onSetup: () => void }) {
  const { can, notify } = useApp();
  const [search, setSearch] = useState('');
  const q = useDebounced(search);
  const list = useLoader<Row>(() => api('/incident-documents' + query({ q })), [q], 30);
  const reports = useReportDownload();
  const [verifying, setVerifying] = useState(false);
  const [open, setOpen] = useState('');
  // The journal of events and incidents is kept by the year: this year's, or one of the two before.
  const thisYear = new Date().getFullYear();
  const [year, setYear] = useState(String(thisYear));
  const rows = (list.data?.items ?? []) as Row[];
  const mail = (list.data?.mail ?? {}) as Row;
  const settings = (list.data?.settings ?? {}) as Row;
  const resend = async (act: Row) => {
    try {
      await api('/incident-documents/' + act.id + '/send', 'POST');
      notify(tr("Акт {0} поставлен в очередь на отправку", act.number), 'success');
      await list.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };
  // A journal that is handed over is read line by line: the number in one piece, who made the act under it, the
  // incident by its number and name, what became of the letter. The checksum stays in the server's journal (the check
  // of a file uses it) and is not a column: nobody reads it.
  const columns: Column<Row>[] = [
    {
      key: 'number',
      title: tr("Акт"),
      render: (act) => <Cell nowrap primary={'№ ' + act.number} secondary={`${formatDateTime(act.created_at)} · ${act.created_by === 'system' ? tr("система") : act.created_by}`} />,
      sort: (act) => act.created_at,
      width: '250px',
    },
    {
      key: 'incident',
      title: tr("Инцидент"),
      render: (act) => (
        <button type="button" className="dlp-row-link" title={tr("Открыть инцидент")} onClick={() => setOpen(act.incident_id)}>
          <b>{act.incident_number || '—'}</b>
          <small>{act.incident_title}</small>
        </button>
      ),
    },
    { key: 'severity', title: tr("Критичность"), render: (act) => (act.severity ? <SeverityBadge value={act.severity} /> : '—'), width: '168px' },
    {
      key: 'mail',
      title: tr("Отправка"),
      render: (act) => <Cell primary={<MailBadge act={act} />} secondary={(act.mailed_to ?? []).join(', ') || act.mail_error || undefined} truncate />,
      width: '240px',
    },
    {
      key: 'actions',
      title: '',
      width: '112px',
      render: (act) =>
        can('investigate') && (
          <Actions>
            <Tooltip content={tr("Скачать акт (PDF)")} relationship="label">
              <Button appearance="subtle" as="a" href={fileUrl('/incident-documents/' + act.id + '/file')} icon={<Icon name="download" />} />
            </Tooltip>
            <Tooltip content={tr("Отправить акт на почту")} relationship="label">
              <Button appearance="subtle" icon={<Icon name="mail" />} onClick={() => void resend(act)} />
            </Tooltip>
          </Actions>
        ),
    },
  ];
  return (
    <Stack>
      {list.data && !mail.enabled && (
        <Note title={tr("Почта не настроена")}>
          <Stack>
            <span>{tr("Акты формируются и хранятся в журнале, но на почту не уходят. Подключите почтовый сервис — и акты будут приходить специалисту ИБ.")}</span>
            {can('settings') && (
              <div>
                <Button appearance="primary" icon={<Icon name="mail" />} onClick={onSetup}>
                  {tr("Подключить почту")}
                </Button>
              </div>
            )}
          </Stack>
        </Note>
      )}
      {settings.enabled === false && <Note title={tr("Акты выключены")}>{tr("Новые инциденты акта не получают: включите акты во вкладке «Реквизиты документов».")}</Note>}
      <ErrorBar message={list.error} onRetry={list.reload} />
      <ErrorBar message={reports.error} />
      <Panel
        flush
        title={tr("Журнал актов")}
        count={rows.length}
        actions={
          <Actions>
            <Search value={search} onChange={setSearch} placeholder={tr("Номер акта, инцидента или правило")} />
            {can('export') && (
              <Button disabled={reports.pending} onClick={() => reports.download('/incident-documents/journal.pdf' + query({ q: search.trim() }))} icon={<Icon name="download" />}>
                {tr("Журнал (PDF)")}
              </Button>
            )}
            {can('export') && (
              <Select value={year} onChange={(_, data) => setYear(data.value)} style={{ width: 120 }} aria-label={tr("Год журнала учёта")}>
                {[0, 1, 2].map((back) => (
                  <option key={back} value={String(thisYear - back)}>
                    {tr("{0} год", thisYear - back)}
                  </option>
                ))}
              </Select>
            )}
            {can('export') && (
              <Tooltip content={tr("Журнал учёта событий и инцидентов DLP-системы за {0} год по форме университета: запись о каждом инциденте, код итога, акт, уведомление", year)} relationship="description">
                <Button disabled={reports.pending} onClick={() => reports.download('/incident-journal.pdf' + query({ year }))} icon={<Icon name="download" />}>
                  {tr("Журнал учёта (PDF)")}
                </Button>
              </Tooltip>
            )}
            <Button icon={<Icon name="verified_user" />} onClick={() => setVerifying(true)}>
              {tr("Проверить подлинность")}
            </Button>
            <RefreshButton onClick={list.reload} />
          </Actions>
        }
      >
        <DataTable
          label={tr("Журнал актов")}
          columns={columns}
          rows={rows}
          rowKey={(act) => act.id}
          loading={list.loading && !list.data}
          empty={<EmptyState icon={<Icon name="task" />} title={tr("Актов пока нет")} hint={tr("Акт появляется сам при каждом новом инциденте.")} />}
        />
      </Panel>
      {verifying && <VerifyDialog onClose={() => setVerifying(false)} />}
      {open && <IncidentSheet incidentId={open} onClose={() => setOpen('')} />}
    </Stack>
  );
}

/**
 * The journal of issued documents: the reports, the extracts of journals and the lists the system handed out as files.
 * A file itself is not kept — its number, who asked for it and its checksum are, and a file is checked against them.
 */
function Issued() {
  const [search, setSearch] = useState('');
  const q = useDebounced(search);
  const list = useLoader<Row>(() => api('/issued-documents' + query({ q })), [q], 30);
  const [verifying, setVerifying] = useState(false);
  const rows = (list.data?.items ?? []) as Row[];
  const columns: Column<Row>[] = [
    { key: 'number', title: tr("Номер"), render: (d) => <Cell nowrap primary={'№ ' + d.number} />, sort: (d) => d.created_at, width: '230px' },
    { key: 'title', title: tr("Документ"), render: (d) => d.title },
    { key: 'made', title: tr("Сформирован"), render: (d) => <Cell primary={formatDateTime(d.created_at)} secondary={d.created_by} />, sort: (d) => d.created_at, width: '210px' },
    { key: 'size', title: tr("Размер"), render: (d) => formatBytes(d.size), width: '120px' },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title={tr("Выданные документы")}
        description={tr("Отчёты, выписки и перечни, выданные файлом; хранится их контрольная сумма.")}
        count={list.data ? rows.length : undefined}
        actions={
          <Actions>
            <Search value={search} onChange={setSearch} placeholder={tr("Номер, документ или кто сформировал")} />
            <Button icon={<Icon name="verified_user" />} onClick={() => setVerifying(true)}>
              {tr("Проверить подлинность")}
            </Button>
            <RefreshButton onClick={list.reload} />
          </Actions>
        }
      >
        {(!list.error || list.data) && <DataTable
          label={tr("Выданные документы")}
          columns={columns}
          rows={rows}
          rowKey={(d) => d.id}
          loading={list.loading && !list.data}
          empty={<EmptyState icon={<Icon name="task" />} title={tr("Документов пока нет")} hint={tr("Документ появляется здесь, когда его выгружают в PDF: отчёт, журнал событий, инцидентов, аудита или актов, перечень компьютеров.")} />}
        />}
      </Panel>
      {verifying && <VerifyDialog onClose={() => setVerifying(false)} />}
    </Stack>
  );
}

function ActSettings() {
  const { notify, can } = useApp();
  const saved = useLoader<Row>(() => api('/settings/incident-documents'), []);
  const [form, setForm] = useState<Row | null>(null);
  useEffect(() => {
    if (saved.data) setForm(saved.data);
  }, [saved.data]);
  if (!form) return saved.error ? <ErrorBar message={saved.error} onRetry={saved.reload} /> : <Busy />;
  const set = (key: string) => (_: unknown, data: { value: string }) => setForm((now) => ({ ...now, [key]: data.value }));
  return (
    <Panel
      title={tr("Реквизиты документов")}
      description={tr("Что печатается в шапке и в строках подписей каждого документа системы: акта, отчёта, выписки из журнала. Акт о выявлении и рассмотрении события DLP-системы формируется сразу при регистрации инцидента и уходит на почту специалиста ИБ вложением (PDF).")}
      actions={
        can('settings') && (
          <Button
            appearance="primary"
            onClick={async () => {
              try {
                // The acts go to the security officers of the mail above: no list of their own.
                const body = { ...form, recipients: [], utc_offset_hours: Number(form.utc_offset_hours) };
                setForm(await api<Row>('/settings/incident-documents', 'PUT', body));
                notify(tr("Настройки актов сохранены"), 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              }
            }}
          >
            {tr("Сохранить")}
          </Button>
        )
      }
    >
      <Stack>
        <Checkbox
          label={tr("Формировать акт при каждом новом инциденте и отправлять его на почту")}
          checked={Boolean(form.enabled)}
          onChange={(_, data) => setForm((now) => ({ ...now, enabled: data.checked }))}
        />
        <FormGrid>
          <Field label={tr("Для инцидентов критичности от")}>
            <Select value={form.minimum_severity} onChange={set('minimum_severity')}>
              {['low', 'medium', 'high', 'critical'].map((value) => (
                <option key={value} value={value}>
                  {severityLabel[value] ?? value}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={tr("Часовой пояс в документах, часов от UTC")} hint={tr("Казахстан — +5")}>
            <Input type="number" min={-12} max={14} value={String(form.utc_offset_hours)} onChange={set('utc_offset_hours')} />
          </Field>
          <Field label={tr("Организация")}>
            <Input value={form.organization} maxLength={300} onChange={set('organization')} />
          </Field>
          <Field label={tr("Подразделение, которое выдаёт документы")}>
            <Input value={form.unit} maxLength={300} onChange={set('unit')} />
          </Field>
          <Field label={tr("Город")}>
            <Input value={form.city} maxLength={100} onChange={set('city')} />
          </Field>
          <Field label={tr("Специалист по ИБ")} hint={tr("Фамилия и инициалы в строке подписи")}>
            <Input value={form.specialist ?? ''} maxLength={200} onChange={set('specialist')} />
          </Field>
          <Field label={tr("Директор ЦИТ")} hint={tr("Фамилия и инициалы в строке подписи")}>
            <Input value={form.head} maxLength={200} onChange={set('head')} />
          </Field>
          <Field label={tr("Приказ Ректора о Положении о применении DLP-системы: номер")} hint={tr("Пишется в основании акта; пустое поле в акте заполняют от руки")}>
            <Input value={form.regulation_number ?? ''} maxLength={50} onChange={set('regulation_number')} />
          </Field>
          <Field label={tr("Дата этого приказа")} hint={tr("Как пишется в документах: 12.09.2026 г.")}>
            <Input value={form.regulation_date ?? ''} maxLength={50} onChange={set('regulation_date')} />
          </Field>
          <Field label={tr("Журнал учёта событий и инцидентов: индекс дела по номенклатуре")}>
            <Input value={form.journal_index ?? ''} maxLength={100} onChange={set('journal_index')} />
          </Field>
          <Field label={tr("Срок хранения журнала учёта")} hint={tr("Например: 5 лет")}>
            <Input value={form.journal_retention ?? ''} maxLength={100} onChange={set('journal_retention')} />
          </Field>
        </FormGrid>
      </Stack>
    </Panel>
  );
}

/**
 * The line of an incident in the journal of events and incidents: its number within the year and the code of its
 * review. «Л», a false positive, follows from the state of the incident. The officer records «Н» or «И» and any
 * notification sent to the authorised body.
 */
export function JournalLine({ incidentId, status }: { incidentId: string; status: string }) {
  const { notify, can } = useApp();
  const line = useLoader<Row>(() => api('/incidents/' + incidentId + '/journal'), [incidentId, status]);
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState('');
  useEffect(() => {
    if (line.data) setCode(line.data.code === 'false_positive' ? '' : String(line.data.code ?? ''));
  }, [line.data]);
  const data = line.data?.incident_id === incidentId ? line.data : undefined;
  if (!data) return <ErrorBar message={line.error} onRetry={line.reload} />;
  const codeLabel: Record<string, string> = {
    '': tr("Не рассмотрен"),
    violation: tr("Н — нарушение без передачи третьим лицам"),
    incident: tr("И — инцидент: информация передана третьим лицам"),
  };
  const mayRecordNotice = code === 'violation' || code === 'incident';
  return (
    <form
      className="dlp-form"
      onSubmit={async (event) => {
        event.preventDefault();
        const values = formValues(event.currentTarget);
        setBusy(true);
        try {
          await api('/incidents/' + incidentId + '/journal', 'PUT', {
            code,
            notice_date: mayRecordNotice ? values.notice_date : '',
            notice_number: mayRecordNotice ? values.notice_number : '',
          });
          await line.reload();
          notify(tr("Код итога записан в журнал"), 'success');
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
    >
      <Muted>{tr("Запись № {0} журнала учёта событий и инцидентов за {1} год.", data.number, data.year)}</Muted>
      {data.code === 'false_positive' ? (
        <Note>{tr("Код итога — «Л», ложное срабатывание: он следует из статуса инцидента. Акт по такому событию не составляется.")}</Note>
      ) : can('investigate') ? (
        <>
          <Field label={tr("Код итога рассмотрения")} hint={tr("Акт составляется по событиям с кодом «Н» или «И».")}>
            <Select value={code} onChange={(_, chosen) => setCode(chosen.value)}>
              {Object.entries(codeLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
          {mayRecordNotice && (
            <>
              <Field label={tr("Уведомление уполномоченного органа: дата")} hint={tr("При нарушении безопасности персональных данных срок уведомления составляет один рабочий день с момента обнаружения.")}>
                <Input type="date" name="notice_date" defaultValue={data.notice_date} />
              </Field>
              <Field label={tr("Исходящий номер уведомления")}>
                <Input name="notice_number" defaultValue={data.notice_number} maxLength={100} />
              </Field>
            </>
          )}
          <div>
            <Button type="submit" disabled={busy}>
              {tr("Записать в журнал")}
            </Button>
          </div>
        </>
      ) : (
        <Muted>{tr("Код итога рассмотрения: {0}", codeLabel[String(data.code ?? '')] ?? data.code)}</Muted>
      )}
    </form>
  );
}

/** The acts of one incident, in its card: download, make a new one after the investigation, mail it. */
export function IncidentActs({ incidentId, onClose }: { incidentId: string; onClose: () => void }) {
  const { notify, can } = useApp();
  const list = useLoader<Row>(() => api('/incident-documents' + query({ incident_id: incidentId })), [incidentId]);
  const [busy, setBusy] = useState(false);
  const [send, setSend] = useState(true);
  const rows = (list.data?.items ?? []) as Row[];
  return (
    <Modal title={tr("Акт об инциденте")} onClose={onClose}>
      <Stack>
        <Muted>{tr("Акт сформирован системой при регистрации инцидента. После проверки можно сформировать новый акт: в нём будет текущее состояние инцидента.")}</Muted>
        <ErrorBar message={list.error} onRetry={list.reload} />
        {rows.length === 0 && !list.loading && <Muted>{tr("Актов по этому инциденту ещё нет.")}</Muted>}
        {rows.map((act) => (
          <Actions key={act.id}>
            <Cell nowrap primary={'№ ' + act.number} secondary={formatDateTime(act.created_at)} />
            <MailBadge act={act} />
            {can('investigate') && (
              <Button size="small" as="a" href={fileUrl('/incident-documents/' + act.id + '/file')} icon={<Icon name="download" />}>
                {tr("PDF")}
              </Button>
            )}
          </Actions>
        ))}
        {can('investigate') && (
          <>
            <Checkbox label={tr("Сразу отправить на почту специалистам ИБ")} checked={send} onChange={(_, data) => setSend(data.checked)} />
            <div>
              <Button
                appearance="primary"
                icon={<Icon name="task" />}
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const act = await api<Row>('/incidents/' + incidentId + '/documents', 'POST', { send });
                    notify(tr("Сформирован акт № {0}", act.number), 'success');
                    await list.reload();
                  } catch (problem) {
                    notify((problem as Error).message, 'error');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                {tr("Сформировать новый акт")}
              </Button>
            </div>
          </>
        )}
      </Stack>
    </Modal>
  );
}

export function ActsPage() {
  const { can, navigate } = useApp();
  const [params] = useState(routeParams);
  const tabs = ['journal', 'issued', ...(can('settings') ? ['settings'] : [])];
  const [tab, setTab] = useState(tabs.includes(params.get('tab') ?? '') ? String(params.get('tab')) : 'journal');
  return (
    <Page title={tr("Акты об инцидентах")} description={tr("Официальные документы системы: акт о каждом инциденте, журнал выданных отчётов и выписок, проверка подлинности, реквизиты.")}>
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="journal">{tr("Журнал актов")}</Tab>
        <Tab value="issued">{tr("Выданные документы")}</Tab>
        {can('settings') && <Tab value="settings">{tr("Реквизиты документов")}</Tab>}
      </TabList>
      {tab === 'journal' && <Journal onSetup={() => navigate('mailservices')} />}
      {tab === 'issued' && <Issued />}
      {tab === 'settings' && (
        <Stack>
          <Note actions={<Button onClick={() => navigate('mailservices')}>{tr("Почтовые сервисы")}</Button>}>
            {tr("Почта, через которую уходят акты, и их получатели задаются в разделе «Почтовые сервисы».")}
          </Note>
          <ActSettings />
        </Stack>
      )}
    </Page>
  );
}
