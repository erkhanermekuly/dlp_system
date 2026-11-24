// The DLP of the mail server (ТЗ 2.1, EM-01 … EM-03, PL-04): the mail server of the university asks the DLP server
// about every letter its users send. Here the security officer decides about held letters, sees the checked ones,
// connects mail servers and finds the rules for mail.
import { useState } from 'react';
import { MailOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { api, formValues, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { classifierLabel, formatBytes, formatDateTime, formatNumber, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Button,
  Cell,
  Checkbox,
  CopyButton,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  FilterSelect,
  Filters,
  FormGrid,
  Input,
  KeyValues,
  Modal,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  RefreshButton,
  Secret,
  SideSheet,
  Stack,
  Tab,
  TabList,
  Textarea,
  ToneBadge,
  type Column,
} from '../components/ui';
import { tr } from '../services/i18n';

const heldStatusLabel: Record<string, string> = {
  held: tr("Ждёт решения"),
  released: tr("Выпущено"),
  refused: tr("Отклонено"),
  expired: tr("Срок ожидания истёк"),
};
const heldStatusTone: Record<string, Tone> = { held: 'warning', released: 'success', refused: 'danger', expired: 'subtle' };

const deliveryLabel: Record<string, string> = {
  pending: tr("Ждёт отправки"),
  sending: tr("Отправляется"),
  sent: tr("Отправлено получателям"),
  passed: tr("Отправлено получателям"),
  failed: tr("Не отправлено, повтор"),
  no_relay: tr("Не отправлено: не задан почтовый сервер для отправки"),
};

const decisionLabel: Record<string, string> = { accept: tr("Отправлено"), reject: tr("Отклонено"), hold: tr("Задержано") };
const decisionTone: Record<string, Tone> = { accept: 'success', reject: 'danger', hold: 'warning' };

/** «kz_iin:2» as the console says it. */
function finding(option: string): string {
  const [id, count] = option.split(':');
  const name = classifierLabel[id] ?? id;
  return count && count !== '1' ? `${name} × ${count}` : name;
}

function Findings({ options }: { options: string[] }) {
  if (!options?.length) return <Muted>—</Muted>;
  return <>{options.map(finding).join('; ')}</>;
}

function recipientsOf(row: Row): string {
  const shown: string[] = row.recipients ?? [];
  const rest = (row.recipients_count ?? shown.length) - shown.length;
  return shown.slice(0, 2).join(', ') + (shown.length > 2 || rest > 0 ? tr(" и ещё {0}", (row.recipients_count ?? shown.length) - Math.min(2, shown.length)) : '');
}

/** The decision about a held letter: let it go or refuse it, with the reason. */
function DecisionDialog({ letter, decision, onClose, onDone }: { letter: Row; decision: 'release' | 'refuse'; onClose: () => void; onDone: () => void }) {
  const { notify } = useApp();
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={decision === 'release' ? tr("Выпустить письмо {0}", letter.number) : tr("Отклонить письмо {0}", letter.number)}
      onClose={onClose}
      onSubmit={async (form) => {
        const values = formValues(form);
        setBusy(true);
        try {
          await api('/mail/held/' + letter.id + '/decision', 'POST', { decision, reason: values.reason });
          notify(decision === 'release' ? tr("Письмо выпущено: оно уходит получателям") : tr("Письмо отклонено"), 'success');
          onDone();
          onClose();
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          {decision === 'release' ? tr("Выпустить") : tr("Отклонить")}
        </Button>
      }
    >
      <Stack>
        {decision === 'release' ? (
          <Note intent="warning">{tr("Письмо с защищаемыми сведениями уйдёт получателям. Решение и его основание записываются в журнал аудита; отправитель получит уведомление.")}</Note>
        ) : (
          <Note>{tr("Письмо не уйдёт получателям. Отправитель получит уведомление с причиной.")}</Note>
        )}
        <Field label={decision === 'release' ? tr("Основание для отправки") : tr("Причина отказа")} required>
          <Textarea name="reason" required minLength={3} maxLength={1000} resize="vertical" />
        </Field>
      </Stack>
    </Modal>
  );
}

/** The content of a held letter, opened with a stated reason (as evidence is). */
function OpenLetter({ letter, onClose }: { letter: Row; onClose: () => void }) {
  const { notify } = useApp();
  const [content, setContent] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  if (content) {
    return (
      <Modal title={tr("Письмо {0}", letter.number)} onClose={onClose}>
        <Stack>
          {content.note && <Note intent="warning">{content.note}</Note>}
          <KeyValues
            items={[
              [tr("Отправитель"), content.from || content.sender],
              [tr("Получатели"), (content.all_recipients ?? content.recipients ?? []).join(', ')],
              [tr("Тема"), content.subject || '—'],
            ]}
          />
          {content.text !== undefined && (
            <pre className="dlp-letter-text" style={{ whiteSpace: 'pre-wrap', maxHeight: 360, overflow: 'auto', margin: 0, fontFamily: 'inherit' }}>
              {content.text || tr("(текста нет)")}
            </pre>
          )}
          {content.text_cut && <Muted>{tr("Показано начало текста.")}</Muted>}
          {(content.files ?? []).length > 0 && (
            <KeyValues items={(content.files as Row[]).map((file) => [file.name, `${formatBytes(file.size)} · ${file.content_type}${file.inline ? tr(" · в тексте") : ''}`])} />
          )}
        </Stack>
      </Modal>
    );
  }
  return (
    <Modal
      title={tr("Открыть письмо {0}", letter.number)}
      onClose={onClose}
      onSubmit={async (form) => {
        const values = formValues(form);
        setBusy(true);
        try {
          setContent(await api<Row>('/mail/held/' + letter.id + query({ reason: values.reason })));
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          {tr("Открыть")}
        </Button>
      }
    >
      <Stack>
        <Note>{tr("Просмотр письма записывается в журнал аудита вместе с основанием.")}</Note>
        <Field label={tr("Основание просмотра")} required>
          <Input name="reason" required minLength={3} maxLength={500} defaultValue={tr("Решение по задержанному письму")} />
        </Field>
      </Stack>
    </Modal>
  );
}

function HeldLetters() {
  const { can } = useApp();
  const [status, setStatus] = useState('held');
  const list = useLoader<Row[]>(() => api('/mail/held' + query({ status, limit: 200 })), [status], 30);
  const [selected, setSelected] = useState<Row | null>(null);
  const [decide, setDecide] = useState<{ letter: Row; decision: 'release' | 'refuse' } | null>(null);
  const [open, setOpen] = useState<Row | null>(null);
  const columns: Column<Row>[] = [
    { key: 'subject', title: tr("Письмо"), render: (h) => <Cell primary={h.subject || tr("(без темы)")} secondary={<Mono>{h.number}</Mono>} />, sort: (h) => h.subject },
    { key: 'sender', title: tr("Отправитель"), render: (h) => h.sender, sort: (h) => h.sender },
    { key: 'recipients', title: tr("Получатели"), render: (h) => recipientsOf(h) },
    { key: 'why', title: tr("Почему задержано"), render: (h) => <Cell primary={(h.policies ?? []).join('; ')} secondary={<Findings options={h.findings} />} /> },
    {
      key: 'when',
      title: tr("Задержано"),
      render: (h) => <Cell primary={formatDateTime(h.held_at, true)} secondary={h.status === 'held' ? tr("решение до {0}", formatDateTime(h.expires_at, true)) : ''} />,
      sort: (h) => h.held_at,
      width: '160px',
    },
    {
      key: 'status',
      title: tr("Состояние"),
      render: (h) => (
        <Cell
          primary={<ToneBadge tone={heldStatusTone[h.status] ?? 'subtle'}>{heldStatusLabel[h.status] ?? h.status}</ToneBadge>}
          secondary={h.status === 'released' ? deliveryLabel[h.delivery] ?? h.delivery : ''}
        />
      ),
      width: '200px',
    },
    {
      key: 'actions',
      title: '',
      width: '230px',
      render: (h) =>
        h.status === 'held' &&
        can('investigate') && (
          <Actions>
            <Button size="small" appearance="primary" onClick={() => setDecide({ letter: h, decision: 'release' })}>
              {tr("Выпустить")}
            </Button>
            <Button size="small" onClick={() => setDecide({ letter: h, decision: 'refuse' })}>
              {tr("Отклонить")}
            </Button>
          </Actions>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>
        {tr("Письмо задерживается политикой канала «Электронная почта» в режиме Approval: почтовый сервер не отправляет его, отправитель получает объяснение. Выпущенное письмо DLP-сервер отправляет получателям сам; отклонённое и не решённое в срок не уходит. Отправителю приходит уведомление о решении.")}
      </Note>
      <Panel
        flush
        title={tr("Задержанные письма")}
        count={list.data?.length}
        actions={
          <Filters>
            <FilterSelect aria-label={tr("Состояние")} value={status} onChange={(_, data) => setStatus(data.value)}>
              <option value="held">{tr("Ждут решения")}</option>
              <option value="released">{tr("Выпущенные")}</option>
              <option value="refused">{tr("Отклонённые")}</option>
              <option value="expired">{tr("Срок истёк")}</option>
              <option value="">{tr("Все")}</option>
            </FilterSelect>
            <RefreshButton onClick={list.reload} />
          </Filters>
        }
      >
        <DataTable
          label={tr("Задержанные письма")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          onOpen={setSelected}
          activeKey={selected?.id}
          empty={<EmptyState icon={<MailOutlined />} title={status === 'held' ? tr("Писем, ждущих решения, нет") : tr("Писем нет")} />}
        />
      </Panel>
      {selected && (
        <SideSheet
          title={selected.subject || selected.number}
          onClose={() => setSelected(null)}
          footer={
            <Actions>
              {can('evidence') && selected.content_kept && <Button onClick={() => setOpen(selected)}>{tr("Открыть письмо")}</Button>}
              {selected.status === 'held' && can('investigate') && (
                <>
                  <Button appearance="primary" onClick={() => setDecide({ letter: selected, decision: 'release' })}>
                    {tr("Выпустить")}
                  </Button>
                  <Button onClick={() => setDecide({ letter: selected, decision: 'refuse' })}>{tr("Отклонить")}</Button>
                </>
              )}
            </Actions>
          }
        >
          <KeyValues
            items={[
              [tr("Номер"), <Mono key="n">{selected.number}</Mono>],
              [tr("Состояние"), <ToneBadge key="s" tone={heldStatusTone[selected.status] ?? 'subtle'}>{heldStatusLabel[selected.status] ?? selected.status}</ToneBadge>],
              [tr("Отправитель"), selected.sender],
              [tr("Получатели"), `${(selected.recipients ?? []).join(', ')}${selected.recipients_count > (selected.recipients ?? []).length ? tr(" и ещё {0}", selected.recipients_count - selected.recipients.length) : ''}`],
              [tr("Размер"), `${formatBytes(selected.size)}${selected.attachments ? tr(" · вложений: {0}", selected.attachments) : ''}`],
              [tr("Политики"), (selected.policies ?? []).join('; ')],
              [tr("Найдено"), <Findings key="f" options={selected.findings} />],
              [tr("Задержано"), formatDateTime(selected.held_at)],
              ...(selected.status === 'held' ? [[tr("Решение нужно до"), formatDateTime(selected.expires_at)] as [string, string]] : []),
              ...(selected.decided_at ? [[tr("Решение"), `${selected.decided_by} · ${formatDateTime(selected.decided_at)}${selected.decision_reason ? ': ' + selected.decision_reason : ''}`] as [string, string]] : []),
              ...(selected.status === 'released' ? [[tr("Отправка"), `${deliveryLabel[selected.delivery] ?? selected.delivery}${selected.delivery_error ? ' — ' + selected.delivery_error : ''}`] as [string, string]] : []),
            ]}
          />
          {!selected.content_kept && <Note>{tr("Содержимое письма удалено по сроку хранения: остались сведения о нём и решение.")}</Note>}
        </SideSheet>
      )}
      {decide && (
        <DecisionDialog
          letter={decide.letter}
          decision={decide.decision}
          onClose={() => setDecide(null)}
          onDone={() => {
            setSelected(null);
            void list.reload();
          }}
        />
      )}
      {open && <OpenLetter letter={open} onClose={() => setOpen(null)} />}
    </Stack>
  );
}

function CheckedLetters() {
  const { navigate } = useApp();
  const list = useLoader<Row>(() => api('/events' + query({ channel: 'email', limit: 200 })), [], 60);
  const letters = ((list.data?.items ?? []) as Row[]).filter((event) => event.event_type === 'email.message');
  const attachments = ((list.data?.items ?? []) as Row[]).filter((event) => event.event_type === 'email.attachment');
  const columns: Column<Row>[] = [
    { key: 'when', title: tr("Время"), render: (e) => formatDateTime(e.occurred_at, true), sort: (e) => e.occurred_at, width: '140px' },
    { key: 'sender', title: tr("Отправитель"), render: (e) => e.details?.sender || e.username, sort: (e) => e.details?.sender },
    { key: 'recipients', title: tr("Получатели"), render: (e) => <Cell primary={recipientsOf(e.details ?? {})} secondary={e.details?.external_recipients ? tr("внешних: {0}", e.details.external_recipients) : tr("только внутри")} /> },
    { key: 'subject', title: tr("Тема"), render: (e) => <Cell primary={e.details?.subject || tr("(без темы)")} secondary={e.details?.attachments ? tr("вложений: {0}", e.details.attachments) : ''} /> },
    {
      key: 'found',
      title: tr("Найдено"),
      render: (e) => {
        const own = ((e.details?.classifications ?? []) as Row[]).map((item) => `${item.id}:${item.count}`);
        const inFiles = attachments.filter((a) => a.details?.message_id && a.details.message_id === e.details?.message_id && a.details?.sender === e.details?.sender)
          .flatMap((a) => ((a.details?.classifications ?? []) as Row[]).map((item) => `${item.id}:${item.count}`));
        return <Findings options={[...own, ...inFiles]} />;
      },
    },
    {
      key: 'decision',
      title: tr("Решение"),
      render: (e) => {
        const decision = String(e.details?.letter_decision ?? 'accept');
        return (
          <Cell
            primary={<ToneBadge tone={decisionTone[decision] ?? 'subtle'}>{decisionLabel[decision] ?? decision}</ToneBadge>}
            secondary={e.details?.would ? tr("в режиме наблюдения: было бы «{0}»", decisionLabel[e.details.would] ?? e.details.would) : ''}
          />
        );
      },
      width: '220px',
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title={tr("Проверенные письма")}
        description={tr("Последние письма, о которых почтовый сервер спросил DLP-сервер. Текст писем не хранится: только отправитель, получатели, тема, найденные сведения и решение.")}
        count={letters.length}
        actions={
          <Actions>
            <Button onClick={() => navigate('events')}>{tr("Все события почты")}</Button>
            <RefreshButton onClick={list.reload} />
          </Actions>
        }
      >
        <DataTable
          label={tr("Проверенные письма")}
          columns={columns}
          rows={letters}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState icon={<MailOutlined />} title={tr("Писем пока не было")} hint={tr("Письма появятся, когда почтовый сервер начнёт спрашивать DLP-сервер (вкладка «Почтовые серверы»).")} />}
        />
      </Panel>
    </Stack>
  );
}

function GatewayDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (answer: Row) => void }) {
  const { notify } = useApp();
  const [enforce, setEnforce] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={tr("Подключить почтовый сервер")}
      onClose={onClose}
      onSubmit={async (form) => {
        const values = formValues(form);
        setBusy(true);
        try {
          onSaved(await api<Row>('/mail-gateways', 'POST', { name: values.name, enforce, hold_hours: Number(values.hold_hours || 72) }));
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          {tr("Подключить")}
        </Button>
      }
    >
      <Stack>
        <FormGrid>
          <Field label={tr("Почтовый сервер")} required hint={tr("Например: mail.kaztbu.edu.kz")}>
            <Input name="name" required minLength={3} maxLength={200} />
          </Field>
          <Field label={tr("Сколько ждать решения, часов")} hint={tr("Задержанное письмо без решения после этого не уходит")}>
            <Input name="hold_hours" type="number" min={1} max={336} defaultValue="72" />
          </Field>
        </FormGrid>
        <Checkbox label={tr("Блокировать и задерживать письма сразу")} checked={enforce} onChange={(_, value) => setEnforce(Boolean(value.checked))} />
        <Muted>{tr("Без отметки сервер работает в режиме наблюдения: все письма уходят, а в событиях видно, что было бы отклонено или задержано. Режим меняется в любой момент.")}</Muted>
      </Stack>
    </Modal>
  );
}

function Gateways() {
  const { can, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/mail-gateways'), [], 60);
  const status = useLoader<Row>(() => api('/mail/status'), [], 60);
  const [adding, setAdding] = useState(false);
  const [issued, setIssued] = useState<Row | null>(null);
  const change = async (gateway: Row, values: Row, done: string) => {
    try {
      await api('/mail-gateways/' + gateway.id, 'PATCH', values);
      notify(done, 'success');
      await list.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };
  const columns: Column<Row>[] = [
    { key: 'name', title: tr("Почтовый сервер"), render: (g) => <Cell primary={g.name} secondary={g.last_version ? tr("модуль: {0}", g.last_version) : tr("ещё не обращался")} />, sort: (g) => g.name },
    {
      key: 'mode',
      title: tr("Режим"),
      render: (g) => (
        <ToneBadge tone={!g.enabled ? 'subtle' : g.enforce ? 'success' : 'informative'}>{!g.enabled ? tr("Отключён") : g.enforce ? tr("Блокирует и задерживает") : tr("Наблюдение")}</ToneBadge>
      ),
      width: '200px',
    },
    { key: 'seen', title: tr("Последнее обращение"), render: (g) => (g.last_seen && g.last_version ? formatDateTime(g.last_seen, true) : '—'), sort: (g) => g.last_seen, width: '170px' },
    {
      key: 'counts',
      title: tr("Писем"),
      render: (g) => <Cell primary={tr("проверено {0}", formatNumber(g.checked))} secondary={tr("отклонено {0} · задержано {1} · ждут {2}", formatNumber(g.refused), formatNumber(g.held), formatNumber(g.waiting))} />,
    },
    {
      key: 'actions',
      title: '',
      width: '330px',
      render: (g) =>
        can('settings') && (
          <Actions>
            {g.enabled && (
              <Button size="small" onClick={() => void change(g, { enforce: !g.enforce }, g.enforce ? tr("Режим наблюдения: письма уходят") : tr("Почтовый сервер блокирует и задерживает письма"))}>
                {g.enforce ? tr("Только наблюдать") : tr("Блокировать")}
              </Button>
            )}
            <Button size="small" onClick={() => void change(g, { enabled: !g.enabled }, g.enabled ? tr("Почтовый сервер отключён") : tr("Почтовый сервер включён"))}>
              {g.enabled ? tr("Отключить") : tr("Включить")}
            </Button>
            <Button
              size="small"
              icon={<ReloadOutlined />}
              onClick={async () => {
                try {
                  setIssued({ ...g, ...(await api<Row>('/mail-gateways/' + g.id + '/token', 'POST')) });
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                }
              }}
            >
              {tr("Новый токен")}
            </Button>
          </Actions>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error || status.error} onRetry={() => void (list.reload(), status.reload())} />
      <Panel
        flush
        title={tr("Почтовые серверы")}
        description={tr("Почтовый сервер университета спрашивает DLP-сервер о каждом исходящем письме — модуль rspamd (deploy/mail/rspamd) или любой фильтр, который умеет HTTP-запрос. Текст и вложения письма читаются на DLP-сервере: документы, архивы, сканы, ключи ЭЦП.")}
        count={list.data?.length}
        actions={
          can('settings') && (
            <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setAdding(true)}>
              {tr("Подключить почтовый сервер")}
            </Button>
          )
        }
      >
        <DataTable
          label={tr("Почтовые серверы")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState icon={<MailOutlined />} title={tr("Почтовый сервер не подключён")} hint={tr("Подключите его: консоль выдаст токен для модуля почтового сервера.")} />}
        />
      </Panel>
      {status.data && (
        <Note intent={status.data.relay ? 'info' : 'warning'} title={tr("Отправка выпущенных писем")}>
          {status.data.relay
            ? tr("Выпущенные письма уходят через {0}:{1}.", status.data.relay_host, status.data.relay_port)
            : tr("Не задан почтовый сервер, через который DLP-сервер отправляет выпущенные письма (DLP_MAIL_RELAY_HOST, DLP_MAIL_RELAY_USERNAME, DLP_MAIL_RELAY_PASSWORD). Пока он не задан, выпущенные письма ждут.")}
          {status.data.undelivered > 0 && ' ' + tr("Не отправлено писем: {0}.", status.data.undelivered)}
        </Note>
      )}
      {adding && !issued && (
        <GatewayDialog
          onClose={() => setAdding(false)}
          onSaved={(answer) => {
            setIssued(answer);
            void list.reload();
          }}
        />
      )}
      {issued && (
        <Modal
          title={tr("Токен почтового сервера {0}", issued.name)}
          onClose={() => {
            setIssued(null);
            setAdding(false);
          }}
        >
          <Stack>
            <Note intent="warning">{tr("Токен показывается один раз. Запишите его в файл токена модуля на почтовом сервере (по умолчанию /etc/rspamd/local.d/university-dlp.token, права 600) и перезапустите rspamd.")}</Note>
            <Secret>
              <Mono>{issued.token}</Mono>
            </Secret>
            <CopyButton value={issued.token} />
            <Muted>{tr("Адрес проверки для модуля: {0}/api/v1/mail-gateway/check", window.location.origin)}</Muted>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

function MailRules() {
  const { can, navigate, notify } = useApp();
  const policies = useLoader<Row[]>(() => api('/policies'), []);
  const templates = useLoader<Row[]>(() => api('/policy-templates'), []);
  const [busy, setBusy] = useState(false);
  const mine = (policies.data ?? []).filter((p) => p.channel === 'email');
  const offered = (templates.data ?? []).filter((t) => t.policy?.channel === 'email');
  const modeText: Record<string, string> = { block: tr("отклоняет"), approval: tr("задерживает до решения"), alert: tr("предупреждает"), audit: tr("регистрирует") };
  return (
    <Stack>
      <ErrorBar message={policies.error || templates.error} onRetry={() => void (policies.reload(), templates.reload())} />
      <Note>
        {tr("Что защищается в письмах, задают политики канала «Электронная почта» в разделе «Политики»: Block отклоняет письмо, Approval задерживает его до решения специалиста ИБ, Alert и Audit регистрируют. Исключение вида «@kaztbu.edu.kz» щадит письма только внутрь университета.")}
      </Note>
      <Panel
        flush
        title={tr("Политики почты")}
        count={mine.length}
        actions={<Button onClick={() => navigate('policies')}>{tr("Открыть «Политики»")}</Button>}
      >
        <DataTable
          label={tr("Политики почты")}
          columns={[
            { key: 'name', title: tr("Политика"), render: (p) => <Cell primary={p.name} secondary={p.description} />, sort: (p) => p.name },
            { key: 'mode', title: tr("Что делает"), render: (p) => modeText[p.mode] ?? p.mode, width: '200px' },
            { key: 'status', title: tr("Состояние"), render: (p) => <ToneBadge tone={p.status === 'active' ? 'success' : 'subtle'}>{p.status === 'active' ? tr("Действует") : p.status === 'draft' ? tr("Черновик") : p.status}</ToneBadge>, width: '140px' },
          ]}
          rows={mine}
          rowKey={(row) => row.id}
          loading={policies.loading}
          empty={<EmptyState title={tr("Политик почты нет")} hint={tr("Добавьте готовые ниже или создайте свою в разделе «Политики».")} />}
        />
      </Panel>
      <Panel
        flush
        title={tr("Готовые политики почты")}
        description={tr("Добавляются черновиками: проверьте их и опубликуйте в разделе «Политики».")}
        actions={
          can('publish') && (
            <Button
              disabled={busy || offered.every((t) => t.state !== 'absent')}
              onClick={async () => {
                setBusy(true);
                try {
                  await api('/policy-templates/apply', 'POST', { keys: offered.filter((t) => t.state === 'absent').map((t) => t.key) });
                  notify(tr("Черновики политик почты добавлены"), 'success');
                  await Promise.all([policies.reload(), templates.reload()]);
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                } finally {
                  setBusy(false);
                }
              }}
            >
              {tr("Добавить черновиками")}
            </Button>
          )
        }
      >
        <DataTable
          label={tr("Готовые политики почты")}
          columns={[
            { key: 'name', title: tr("Политика"), render: (t) => <Cell primary={t.policy?.name} secondary={t.why} /> },
            { key: 'mode', title: tr("Что делает"), render: (t) => modeText[t.policy?.mode] ?? t.policy?.mode, width: '200px' },
            { key: 'state', title: tr("На этой установке"), render: (t) => (t.state === 'absent' ? tr("не добавлена") : t.state === 'active' ? tr("действует") : t.state === 'draft' ? tr("черновик") : t.state), width: '160px' },
          ]}
          rows={offered}
          rowKey={(row) => row.key}
          loading={templates.loading}
          empty={<EmptyState title={tr("Готовых политик почты нет")} />}
        />
      </Panel>
    </Stack>
  );
}

export function MailPage() {
  const { can } = useApp();
  const [tab, setTab] = useState('held');
  return (
    <Page title={tr("Почта")} description={tr("Письма, которые почтовый сервер университета проверяет у DLP-сервера: задержанные до решения, проверенные, подключённые почтовые серверы и правила.")}>
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="held">{tr("Задержанные письма")}</Tab>
        <Tab value="checked">{tr("Проверенные письма")}</Tab>
        {can('settings') && <Tab value="gateways">{tr("Почтовые серверы")}</Tab>}
        <Tab value="rules">{tr("Правила почты")}</Tab>
      </TabList>
      {tab === 'held' && <HeldLetters />}
      {tab === 'checked' && <CheckedLetters />}
      {tab === 'gateways' && can('settings') && <Gateways />}
      {tab === 'rules' && <MailRules />}
    </Page>
  );
}
