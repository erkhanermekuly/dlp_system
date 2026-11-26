// Official acts about incidents: the journal of acts (registration number, incident, to whom it was mailed),
// the check of a file against the journal, and the settings — the requisites printed on the acts and the mail server
// they go out through. Every new incident gets its act and the act is mailed to the information security officer.
import { useEffect, useState } from 'react';
import { Icon } from '../components/icons';
import { api, fileUrl, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader } from '../services/hooks';
import { formatDateTime, severityLabel, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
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
  KeyValues,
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
  Textarea,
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

const lines = (value: string) =>
  value
    .split(/[\n,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);

function MailBadge({ act }: { act: Row }) {
  return <ToneBadge tone={mailStatusTone[act.mail_status] ?? 'subtle'}>{mailStatusLabel[act.mail_status] ?? act.mail_status}</ToneBadge>;
}

/** Checks a file of an act against the journal by its SHA-256. */
function VerifyDialog({ onClose }: { onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<Row | null>(null);
  const [error, setError] = useState('');
  return (
    <Modal
      title={tr("Проверить подлинность акта")}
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
        <Muted>{tr("Выберите PDF акта, полученный по почте или скачанный из системы. Его контрольная сумма сравнивается с журналом: изменённый, пересохранённый или чужой файл не будет найден.")}</Muted>
        <FileField label={tr("Файл акта")} name="file" accept=".pdf,application/pdf" required onSelect={() => setAnswer(null)} />
        <ErrorBar message={error} />
        {answer &&
          (answer.found ? (
            <Note title={tr("Акт подлинный")}>
              {tr("Акт № {0} по инциденту {1} от {2}, сформировал: {3}.", answer.document.number, answer.document.incident_number, formatDateTime(answer.document.created_at), answer.document.created_by === 'system' ? tr("система") : answer.document.created_by)}
            </Note>
          ) : (
            <Note title={tr("Акт не найден в журнале")}>{tr("Файл изменён, пересохранён или выдан не этой системой.")}</Note>
          ))}
      </Stack>
    </Modal>
  );
}

function Journal({ onSetup }: { onSetup: () => void }) {
  const { can, notify } = useApp();
  const [search, setSearch] = useState('');
  const q = useDebounced(search);
  const list = useLoader<Row>(() => api('/incident-documents' + query({ q })), [q], 30);
  const [verifying, setVerifying] = useState(false);
  const [open, setOpen] = useState('');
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
      {!mail.enabled && (
        <Note title={tr("Почта не настроена")}>
          <Stack>
            <span>{tr("Акты формируются и хранятся в журнале, но на почту не уходят. Специалист ИБ указывает свою почту — и акты будут приходить ему.")}</span>
            {can('settings') && (
              <div>
                <Button appearance="primary" icon={<Icon name="mail" />} onClick={onSetup}>
                  {tr("Настроить почту")}
                </Button>
              </div>
            )}
          </Stack>
        </Note>
      )}
      {settings.enabled === false && <Note title={tr("Акты выключены")}>{tr("Новые инциденты акта не получают: включите акты во вкладке «Почта и реквизиты».")}</Note>}
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title={tr("Журнал актов")}
        count={rows.length}
        actions={
          <Actions>
            <Search value={search} onChange={setSearch} placeholder={tr("Номер акта, инцидента или правило")} />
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

function ActSettings() {
  const { notify, can } = useApp();
  const saved = useLoader<Row>(() => api('/settings/incident-documents'), []);
  const [form, setForm] = useState<Row | null>(null);
  useEffect(() => {
    if (saved.data) setForm(saved.data);
  }, [saved.data]);
  if (!form) return <ErrorBar message={saved.error} onRetry={saved.reload} />;
  const set = (key: string) => (_: unknown, data: { value: string }) => setForm((now) => ({ ...now, [key]: data.value }));
  return (
    <Panel
      title={tr("Акт: реквизиты")}
      description={tr("Что печатается в акте. Акт рассмотрения события DLP-системы (форма ДЦРИТ-Ф-16) формируется сразу при регистрации инцидента, получает регистрационный номер и уходит на почту специалиста ИБ вложением (PDF). Строки, которые система знает сама, заполнены; остальные заполняются от руки.")}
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
          <Field label={tr("Часовой пояс в акте, часов от UTC")} hint={tr("Казахстан — +5")}>
            <Input type="number" min={-12} max={14} value={String(form.utc_offset_hours)} onChange={set('utc_offset_hours')} />
          </Field>
          <Field label={tr("Организация")}>
            <Input value={form.organization} maxLength={300} onChange={set('organization')} />
          </Field>
          <Field label={tr("Подразделение, которое рассматривает акт")}>
            <Input value={form.unit} maxLength={300} onChange={set('unit')} />
          </Field>
          <Field label={tr("Город")}>
            <Input value={form.city} maxLength={100} onChange={set('city')} />
          </Field>
          <Field label={tr("Специалист по ИБ")} hint={tr("Фамилия и инициалы в строке подписи акта")}>
            <Input value={form.specialist ?? ''} maxLength={200} onChange={set('specialist')} />
          </Field>
          <Field label={tr("Директор ЦИТ")} hint={tr("Фамилия и инициалы в строке подписи акта")}>
            <Input value={form.head} maxLength={200} onChange={set('head')} />
          </Field>
        </FormGrid>
      </Stack>
    </Panel>
  );
}

/** The mail server of an address, as the university and the common services take letters to send (submission). */
export function serverOf(address: string): { host: string; port: number; starttls: boolean } {
  const domain = (address.split('@')[1] ?? '').trim().toLowerCase();
  const tls465 = (host: string) => ({ host, port: 465, starttls: false });
  const known: Record<string, { host: string; port: number; starttls: boolean }> = {
    'gmail.com': { host: 'smtp.gmail.com', port: 587, starttls: true },
    'googlemail.com': { host: 'smtp.gmail.com', port: 587, starttls: true },
    'outlook.com': { host: 'smtp-mail.outlook.com', port: 587, starttls: true },
    'hotmail.com': { host: 'smtp-mail.outlook.com', port: 587, starttls: true },
    'yandex.ru': tls465('smtp.yandex.ru'),
    'yandex.kz': tls465('smtp.yandex.ru'),
    'ya.ru': tls465('smtp.yandex.ru'),
    'mail.ru': tls465('smtp.mail.ru'),
    'inbox.ru': tls465('smtp.mail.ru'),
    'list.ru': tls465('smtp.mail.ru'),
    'bk.ru': tls465('smtp.mail.ru'),
  };
  return known[domain] ?? { host: domain ? 'mail.' + domain : '', port: 587, starttls: true };
}

/**
 * The mail of the information security officer: their own address and its password. Letters about incidents and the
 * acts are sent from this mailbox to it (and to colleagues of the security service named below) — to nobody else.
 */
function OfficerMail() {
  const { notify } = useApp();
  const saved = useLoader<Row>(() => api('/settings/mail-server'), []);
  const [form, setForm] = useState<Row | null>(null);
  const [details, setDetails] = useState(false);
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState<Row | null>(null);
  useEffect(() => {
    if (!saved.data) return;
    const own = String(saved.data.from || saved.data.username || '');
    const others = ((saved.data.recipients ?? []) as string[]).filter((address) => address.toLowerCase() !== own.toLowerCase());
    // An address kept without a server (an earlier save, or the address only) gets the server of its domain at once.
    const server = !String(saved.data.host ?? '').trim() && own ? serverOf(own) : null;
    setForm({
      ...saved.data,
      ...(server ?? {}),
      address: own,
      login: saved.data.username && saved.data.username !== own ? saved.data.username : '',
      others: others.join('\n'),
      password: '',
    });
  }, [saved.data]);
  if (!form) return <ErrorBar message={saved.error} onRetry={saved.reload} />;
  const status = (form.status ?? {}) as Row;
  const set = (key: string) => (_: unknown, data: { value: string }) => setForm((now) => ({ ...now, [key]: data.value, ...(['host', 'port'].includes(key) ? { custom: true } : {}) }));
  // The server follows the address until it is set by hand.
  const changeAddress = (_: unknown, data: { value: string }) =>
    setForm((now) => {
      const server = serverOf(data.value);
      return { ...now, address: data.value, ...(now?.custom ? {} : { host: server.host, port: server.port, starttls: server.starttls }) };
    });
  const save = async () => {
    const address = String(form.address ?? '').trim();
    // The address decides the server unless one was set by hand: a mailbox is never saved without its server.
    const host = String(form.host ?? '').trim() || serverOf(address).host;
    const body = {
      host,
      port: Number(form.port) || 587,
      from: address,
      username: String(form.login ?? '').trim() || address,
      password: form.password,
      starttls: Boolean(form.starttls),
      recipients: address ? [address, ...lines(String(form.others ?? ''))] : [],
      minimum_severity: form.minimum_severity || 'high',
    };
    const answer = await api<Row>('/settings/mail-server', 'PUT', body);
    setForm((now) => ({ ...now, ...answer, password: '' }));
    return address;
  };
  return (
    <Panel
      title={tr("Почта специалиста ИБ")}
      description={tr("Укажите свою рабочую почту и пароль от неё: акты и письма об инцидентах будут приходить на неё — только специалистам ИБ, указанным здесь. Сотрудник видит лишь окно о запрете на своём компьютере.")}
    >
      <Stack>
        {form.environment && (
          <Note title={tr("Почта задана при развёртывании")}>{tr("Сервер настроен переменными DLP_SMTP_* на самом сервере DLP: настройки ниже не используются, пока они заданы.")}</Note>
        )}
        <FormGrid>
          <Field label={tr("Ваша почта")} required>
            <Input type="email" value={form.address} placeholder="ib.specialist@kaztbu.edu.kz" autoComplete="email" onChange={changeAddress} />
          </Field>
          <Field label={tr("Пароль от почты")} hint={form.password_set ? tr("Задан. Оставьте пустым, чтобы не менять") : tr("Хранится зашифрованным и не показывается")}>
            <Input type="password" value={form.password} autoComplete="new-password" onChange={set('password')} />
          </Field>
        </FormGrid>
        <Muted>
          {form.host
            ? tr("Почтовый сервер: {0}, порт {1}", String(form.host), String(form.port)) + (Number(form.port) === 465 ? ' (SSL)' : form.starttls ? ' (STARTTLS)' : '')
            : tr("Почтовый сервер определится по адресу")}{' '}
          <Button appearance="transparent" size="small" onClick={() => setDetails((now) => !now)}>
            {details ? tr("Скрыть") : tr("Изменить сервер")}
          </Button>
        </Muted>
        {details && (
          <FormGrid>
            <Field label={tr("Сервер (SMTP)")}>
              <Input value={form.host} placeholder="mail.kaztbu.edu.kz" onChange={set('host')} />
            </Field>
            <Field label={tr("Порт")} hint={tr("587 — STARTTLS, 465 — SSL, 25 — внутренний без шифрования")}>
              <Input type="number" min={1} max={65535} value={String(form.port)} onChange={set('port')} />
            </Field>
            <Field label={tr("Логин")} hint={tr("Если отличается от адреса почты")}>
              <Input value={form.login} autoComplete="off" onChange={set('login')} />
            </Field>
            <Checkbox label={tr("Шифровать соединение (STARTTLS)")} checked={Boolean(form.starttls)} onChange={(_, data) => setForm((now) => ({ ...now, starttls: data.checked, custom: true }))} />
          </FormGrid>
        )}
        <Field label={tr("Коллеги по службе ИБ (необязательно)")} hint={tr("Им тоже будут приходить акты. По адресу в строке.")}>
          <Textarea value={form.others} rows={2} onChange={set('others')} placeholder="ib.head@kaztbu.edu.kz" />
        </Field>
        <Actions>
          <Button
            appearance="primary"
            disabled={busy || Boolean(form.environment)}
            onClick={async () => {
              setBusy(true);
              try {
                await save();
                notify(tr("Почта сохранена"), 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            }}
          >
            {tr("Сохранить")}
          </Button>
          <Button
            icon={<Icon name="mail" />}
            disabled={busy || !String(form.address ?? '').trim() || Boolean(form.environment)}
            onClick={async () => {
              setBusy(true);
              setChecked(null);
              try {
                const address = await save();
                setChecked(await api<Row>('/settings/mail-server/test', 'POST', { to: address }));
                void saved.reload();
              } catch (problem) {
                setChecked({ sent: false, error: (problem as Error).message });
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? tr("Отправляется…") : tr("Сохранить и отправить проверочное письмо себе")}
          </Button>
        </Actions>
        {checked &&
          (checked.sent ? (
            <Note title={tr("Письмо принято почтовым сервером")}>{tr("Проверьте свой ящик: акты об инцидентах будут приходить туда же.")}</Note>
          ) : (
            <Note title={tr("Письмо не отправлено")}>{checked.error}</Note>
          ))}
        <KeyValues
          items={[
            [tr("Почта"), status.enabled ? tr("настроена") : tr("не настроена")],
            [tr("Отправлено писем"), String(status.sent ?? 0)],
            [tr("Ошибок отправки"), String(status.failed ?? 0)],
            [tr("Последняя ошибка"), status.last_error || '—'],
          ]}
        />
      </Stack>
    </Panel>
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
  const { can } = useApp();
  const [params] = useState(routeParams);
  const tabs = ['journal', ...(can('settings') ? ['settings'] : [])];
  const [tab, setTab] = useState(tabs.includes(params.get('tab') ?? '') ? String(params.get('tab')) : 'journal');
  return (
    <Page title={tr("Акты об инцидентах")} description={tr("Официальный акт о каждом инциденте: регистрационный номер, отправка специалисту ИБ, проверка подлинности.")}>
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="journal">{tr("Журнал актов")}</Tab>
        {can('settings') && <Tab value="settings">{tr("Почта и реквизиты")}</Tab>}
      </TabList>
      {tab === 'journal' && <Journal onSetup={() => setTab('settings')} />}
      {tab === 'settings' && (
        <Stack>
          <OfficerMail />
          <ActSettings />
        </Stack>
      )}
    </Page>
  );
}
