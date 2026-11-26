// Mail services: every connection of the system to mail, in one place.
//
// «Отправка писем» — the mail service the system sends its own letters through (the acts about incidents, the warnings,
// the answers to the senders of held letters): the mail server of the organisation or a service of the Internet, each
// with what has to be done on its side first.
// «Проверка писем» — the mail servers that ask the DLP server about the letters of their users (EM-01 … EM-03), the
// server the letters let go leave through, and how the letters of each kind of mail are checked.
import { useState } from 'react';
import { Icon, type IconName } from '../components/icons';
import { api, formValues, type Row } from '../services/api';
import { routeParams, useLoader } from '../services/hooks';
import { formatDateTime, formatNumber, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Button,
  Cell,
  Checkbox,
  Confirm,
  CopyButton,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  FormGrid,
  Input,
  KeyValues,
  Modal,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  Secret,
  SectionTitle,
  Select,
  SideSheet,
  Stack,
  Tab,
  TabList,
  Textarea,
  ToneBadge,
  Tooltip,
  type Column,
} from '../components/ui';
import { tr } from '../services/i18n';

type Security = 'starttls' | 'tls' | 'none';

const securityLabel: Record<Security, string> = { starttls: 'STARTTLS', tls: 'SSL/TLS', none: tr("без шифрования") };
const securityPort: Record<Security, number> = { starttls: 587, tls: 465, none: 25 };

interface Service {
  id: string;
  name: string;
  /** What stands in the tile of the card: letters or a picture of the console, never the logo of another company. */
  mark: string;
  icon?: IconName;
  about: string;
  host: string;
  port: number;
  security: Security;
  /** A server saved before the services had names is recognised by its address. */
  hosts?: RegExp;
  password: string;
  /** What has to be done in the service before it takes letters from a program. */
  steps: string[];
}

const services: Service[] = [
  {
    id: 'own',
    name: tr("Свой почтовый сервер"),
    mark: '',
    icon: 'dns',
    about: tr("Почта организации на своём сервере: Stalwart, Postfix, Exim, Exchange, Zimbra."),
    host: '',
    port: 587,
    security: 'starttls',
    password: tr("Пароль ящика или пароль для программ"),
    steps: [
      tr("Узнайте у администратора почты адрес сервера отправки (SMTP) и порт: обычно 587 со STARTTLS или 465 с SSL/TLS."),
      tr("Попросите для системы отдельный ящик и пароль для программ. Пароль от веб-почты серверу отправки может не подойти: тогда он отвечает 535."),
      tr("Если сервер принимает письма от сервера DLP без входа, по его адресу в сети, выберите «Без входа»."),
    ],
  },
  {
    id: 'google',
    name: tr("Gmail и Google Workspace"),
    mark: 'G',
    about: tr("Ящик Gmail или почта организации в Google Workspace."),
    host: 'smtp.gmail.com',
    port: 587,
    security: 'starttls',
    hosts: /(^|\.)(gmail|googlemail|google)\.com$/i,
    password: tr("Пароль приложения"),
    steps: [
      tr("Включите в аккаунте Google двухэтапную аутентификацию: без неё пароль приложения не создать."),
      tr("Создайте пароль приложения на странице myaccount.google.com/apppasswords: 16 букв."),
      tr("Введите адрес ящика и этот пароль. Обычный пароль аккаунта Google не принимает: ответ 534 или 535."),
      tr("В Google Workspace двухэтапную аутентификацию разрешает администратор домена."),
    ],
  },
  {
    id: 'microsoft',
    name: tr("Microsoft 365"),
    mark: '365',
    about: tr("Почта организации в Exchange Online (Outlook)."),
    host: 'smtp.office365.com',
    port: 587,
    security: 'starttls',
    hosts: /(^|\.)(office365\.com|outlook\.com)$/i,
    password: tr("Пароль ящика"),
    steps: [
      tr("Администратор Microsoft 365 включает для ящика «Проверенный SMTP»: центр администрирования → Пользователи → ящик → Почта → Управление почтовыми приложениями."),
      tr("Введите адрес ящика и его пароль. Параметры безопасности по умолчанию и условный доступ вход по паролю запрещают: ответ 535 5.7.139."),
      tr("Если вход по паролю выключен, письма принимает соединитель Exchange по адресу сервера DLP: выберите «Без входа», сервер вида ваш-домен.mail.protection.outlook.com, порт 25."),
      tr("Личные ящики Outlook.com и Hotmail по паролю не подключаются."),
    ],
  },
  {
    id: 'yandex',
    name: tr("Яндекс 360 и Яндекс Почта"),
    mark: 'Я',
    about: tr("Ящик Яндекс Почты или почта организации в Яндекс 360."),
    host: 'smtp.yandex.ru',
    port: 465,
    security: 'tls',
    hosts: /(^|\.)(yandex\.(ru|com|kz|net)|ya\.ru)$/i,
    password: tr("Пароль приложения"),
    steps: [
      tr("В Яндекс Почте откройте «Все настройки → Почтовые программы» и разрешите доступ по протоколу IMAP и способ входа «Пароли приложений и OAuth-токены»."),
      tr("В Яндекс ID («Безопасность → Пароли приложений») создайте пароль приложения для Почты."),
      tr("Введите адрес ящика и этот пароль. В Яндекс 360 для бизнеса адрес — на домене организации."),
    ],
  },
  {
    id: 'mailru',
    name: tr("Mail.ru и VK WorkSpace"),
    mark: '@',
    about: tr("Ящик Mail.ru или почта организации в VK WorkSpace."),
    host: 'smtp.mail.ru',
    port: 465,
    security: 'tls',
    hosts: /(^|\.)mail\.ru$/i,
    password: tr("Пароль для внешнего приложения"),
    steps: [
      tr("В настройках ящика откройте «Безопасность → Пароли для внешних приложений» и создайте пароль."),
      tr("Введите адрес ящика и этот пароль: пароль от самого ящика программам не подходит."),
      tr("В VK WorkSpace адрес — на домене организации, сервер тот же."),
    ],
  },
  {
    id: 'other',
    name: tr("Другой почтовый сервис"),
    mark: '',
    icon: 'mail',
    about: tr("Любой сервис, который принимает письма по SMTP: почта хостинга и другие."),
    host: '',
    port: 587,
    security: 'starttls',
    password: tr("Пароль"),
    steps: [
      tr("Найдите в справке сервиса параметры отправки для почтовых программ: сервер SMTP, порт и шифрование."),
      tr("Если сервис выдаёт отдельные пароли для программ, создайте такой пароль и введите его."),
    ],
  },
];

/** The service of a saved mail server: the one the officer chose, or the one its address tells. */
function serviceOf(saved: Row): Service | null {
  const host = String(saved.host ?? '').trim();
  if (!host) return null;
  return services.find((service) => service.id === saved.service) ?? services.find((service) => service.hosts?.test(host)) ?? services[0];
}

const lines = (value: string) =>
  value
    .split(/[\n,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);

function Mark({ service }: { service: Service }) {
  return (
    <span className="dlp-service-mark" aria-hidden>
      {service.icon ? <Icon name={service.icon} /> : service.mark}
    </span>
  );
}

/** What became of the test letter. */
function TestResult({ checked }: { checked: Row | null }) {
  if (!checked) return null;
  return checked.sent ? (
    <Note intent="success" title={tr("Письмо принято почтовым сервером")}>
      {tr("Проверьте ящик {0}: акты об инцидентах и оповещения будут приходить туда же.", String(checked.to))}
    </Note>
  ) : (
    <Note intent="error" title={tr("Письмо не отправлено")}>
      {checked.error}
    </Note>
  );
}

/** The server of a connection, as one line: «smtp.gmail.com, порт 587, STARTTLS». */
const serverLine = (host: string, port: number | string, security: Security) => tr("{0}, порт {1}, {2}", host, String(port), securityLabel[security] ?? security);

/** The fields every SMTP connection has: where the server is, how the connection is encrypted and how to log in. */
function ServerFields({ form, set, loginHint }: { form: Row; set: (values: Row) => void; loginHint: string }) {
  return (
    <FormGrid>
      <Field label={tr("Сервер (SMTP)")} required>
        <Input value={form.host} placeholder="mail.example.kz" onChange={(_, data) => set({ host: data.value })} />
      </Field>
      <Field label={tr("Шифрование")} hint={form.security === 'none' ? tr("Только для внутренней сети: письмо идёт открыто") : undefined}>
        <Select
          value={form.security}
          onChange={(_, data) => {
            const security = data.value as Security;
            // The usual port follows the encryption until the port was set to something of its own.
            const usual = Object.values(securityPort).includes(Number(form.port));
            set({ security, ...(usual ? { port: String(securityPort[security]) } : {}) });
          }}
        >
          <option value="starttls">STARTTLS</option>
          <option value="tls">SSL/TLS</option>
          <option value="none">{tr("Без шифрования")}</option>
        </Select>
      </Field>
      <Field label={tr("Порт")}>
        <Input type="number" min={1} max={65535} value={String(form.port)} onChange={(_, data) => set({ port: data.value })} />
      </Field>
      <Field label={tr("Вход на сервер")}>
        <Select value={form.auth} onChange={(_, data) => set({ auth: data.value })}>
          <option value="password">{tr("По логину и паролю")}</option>
          <option value="none">{tr("Без входа")}</option>
        </Select>
      </Field>
      {form.auth !== 'none' && (
        <Field label={tr("Логин")} hint={loginHint}>
          <Input value={form.login} autoComplete="off" onChange={(_, data) => set({ login: data.value })} />
        </Field>
      )}
    </FormGrid>
  );
}

/** The connection of one service: what to do on its side, the mailbox, and the letter that proves it works. */
function ServiceSheet({ service, saved, onClose, onSaved }: { service: Service; saved: Row; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const { notify } = useApp();
  const mine = serviceOf(saved)?.id === service.id;
  const manual = !service.host;
  const [form, setFields] = useState<Row>(() => {
    if (!mine) return { address: '', password: '', recipients: '', host: service.host, port: String(service.port), security: service.security, auth: 'password', login: '' };
    const address = String(saved.from ?? '');
    const recipients = (saved.recipients ?? []) as string[];
    return {
      address,
      password: '',
      // Nobody named: the letters come to the mailbox itself, and the field stays empty.
      recipients: recipients.length === 1 && recipients[0].toLowerCase() === address.toLowerCase() ? '' : recipients.join('\n'),
      host: saved.host,
      port: String(saved.port),
      security: saved.security,
      auth: saved.username ? 'password' : 'none',
      login: saved.username && saved.username !== address ? saved.username : '',
    };
  });
  const [server, setServer] = useState(manual);
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState<Row | null>(null);
  const [removing, setRemoving] = useState(false);
  const set = (values: Row) => setFields((now) => ({ ...now, ...values }));
  const fromDeployment = Boolean(saved.environment);
  const kept = mine && saved.password_set;

  /** Saves the connection; the address the test letter goes to, or '' when something is missing. */
  const save = async (): Promise<string> => {
    const address = String(form.address).trim();
    const host = String(form.host).trim();
    if (!address || !host) {
      notify(!address ? tr("Укажите адрес ящика") : tr("Укажите сервер (SMTP)"), 'error');
      if (!host) setServer(true);
      return '';
    }
    if (form.auth !== 'none' && !form.password && !kept) {
      notify(tr("Заполните поле «{0}»", service.password), 'error');
      return '';
    }
    const recipients = lines(String(form.recipients));
    await api('/settings/mail-server', 'PUT', {
      host,
      port: Number(form.port) || securityPort[form.security as Security],
      security: form.security,
      starttls: form.security === 'starttls',
      service: service.id,
      from: address,
      username: form.auth === 'none' ? '' : String(form.login).trim() || address,
      password: form.auth === 'none' ? '' : form.password,
      clear_password: form.auth === 'none',
      // Nobody named: the server sends to the mailbox itself.
      recipients,
      minimum_severity: saved.minimum_severity || 'high',
    });
    set({ password: '' });
    await onSaved();
    return recipients[0] ?? address;
  };
  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setChecked(null);
    try {
      await work();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <SideSheet
      title={service.name}
      onClose={onClose}
      footer={
        <Actions>
          <Button
            appearance="primary"
            icon={<Icon name="mail" />}
            disabled={busy || fromDeployment}
            onClick={() =>
              void run(async () => {
                const to = await save();
                if (to) setChecked({ ...(await api<Row>('/settings/mail-server/test', 'POST', { to })), to });
              })
            }
          >
            {busy ? tr("Отправляется…") : mine ? tr("Сохранить и проверить") : tr("Подключить и проверить")}
          </Button>
          <Button
            disabled={busy || fromDeployment}
            onClick={() =>
              void run(async () => {
                if (await save()) notify(tr("Подключение сохранено"), 'success');
              })
            }
          >
            {tr("Сохранить")}
          </Button>
          {mine && (
            <Button appearance="subtle" disabled={busy || fromDeployment} onClick={() => setRemoving(true)}>
              {tr("Отключить")}
            </Button>
          )}
        </Actions>
      }
    >
      <Stack>
        {fromDeployment && (
          <Note title={tr("Почта задана при развёртывании")}>{tr("Сервер настроен переменными DLP_SMTP_* на самом сервере DLP: настройки ниже не используются, пока они заданы.")}</Note>
        )}
        <SectionTitle>{tr("Что сделать в сервисе")}</SectionTitle>
        <ol className="dlp-steps">
          {service.steps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
        <SectionTitle>{tr("Подключение")}</SectionTitle>
        <Field label={tr("Адрес ящика")} required hint={tr("От этого адреса система отправляет письма")}>
          <Input type="email" value={form.address} autoComplete="off" placeholder="dlp@example.kz" onChange={(_, data) => set({ address: data.value })} />
        </Field>
        {form.auth !== 'none' && (
          <Field label={service.password} required={!kept} hint={kept ? tr("Задан. Оставьте пустым, чтобы не менять") : tr("Хранится зашифрованным и не показывается")}>
            <Input type="password" value={form.password} autoComplete="new-password" onChange={(_, data) => set({ password: data.value })} />
          </Field>
        )}
        <Field label={tr("Получатели писем")} hint={tr("Кому приходят акты и оповещения, по адресу в строке. Пусто — на адрес ящика.")}>
          <Textarea value={form.recipients} rows={2} onChange={(_, data) => set({ recipients: data.value })} />
        </Field>
        {server ? (
          <ServerFields form={form} set={set} loginHint={tr("Если отличается от адреса ящика")} />
        ) : (
          <Muted>
            {tr("Сервер: {0}", serverLine(String(form.host), form.port, form.security as Security))}{' '}
            <Button appearance="transparent" size="small" onClick={() => setServer(true)}>
              {tr("Изменить")}
            </Button>
          </Muted>
        )}
        <Muted>{tr("Проверка отправляет проверочное письмо первому получателю.")}</Muted>
        <TestResult checked={checked} />
      </Stack>
      {removing && (
        <Confirm
          title={tr("Отключить {0}?", service.name)}
          confirmLabel={tr("Отключить")}
          busy={busy}
          onClose={() => setRemoving(false)}
          onConfirm={() =>
            void run(async () => {
              await api('/settings/mail-server', 'PUT', { host: '', port: 587, from: '', recipients: [], minimum_severity: saved.minimum_severity || 'high', clear_password: true });
              notify(tr("Почтовый сервис отключён"), 'success');
              await onSaved();
              onClose();
            })
          }
        >
          {tr("Акты и оповещения перестанут уходить на почту и останутся только в консоли. Сохранённый пароль будет удалён.")}
        </Confirm>
      )}
    </SideSheet>
  );
}

/** Through which mail service the system sends its own letters. */
function Sending() {
  const { notify } = useApp();
  const saved = useLoader<Row>(() => api('/settings/mail-server'), []);
  const [open, setOpen] = useState<Service | null>(null);
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState<Row | null>(null);
  if (!saved.data) return <ErrorBar message={saved.error} onRetry={saved.reload} />;
  const now = saved.data;
  const status = (now.status ?? {}) as Row;
  const connected = serviceOf(now);
  const recipients = (now.recipients ?? []) as string[];
  const test = async () => {
    setBusy(true);
    setChecked(null);
    try {
      const to = recipients[0] ?? String(now.from);
      setChecked({ ...(await api<Row>('/settings/mail-server/test', 'POST', { to })), to });
      void saved.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Stack>
      {now.environment && (
        <Note title={tr("Почта задана при развёртывании")}>{tr("Сервер настроен переменными DLP_SMTP_* на самом сервере DLP: настройки ниже не используются, пока они заданы.")}</Note>
      )}
      {connected ? (
        <Panel
          title={tr("Подключено")}
          actions={
            <Actions>
              <Button icon={<Icon name="mail" />} disabled={busy} onClick={() => void test()}>
                {busy ? tr("Отправляется…") : tr("Проверочное письмо")}
              </Button>
              <Button onClick={() => setOpen(connected)}>{tr("Изменить")}</Button>
            </Actions>
          }
        >
          <Stack>
            <div className="dlp-service-now">
              <Mark service={connected} />
              <div>
                <b>{connected.name}</b>
                <Muted>{String(now.from)}</Muted>
              </div>
              <ToneBadge tone={status.last_error ? 'danger' : 'success'}>{status.last_error ? tr("Последнее письмо не отправлено") : tr("Работает")}</ToneBadge>
            </div>
            <TestResult checked={checked} />
            <KeyValues
              items={[
                [tr("Сервер"), serverLine(String(now.host), now.port, now.security as Security)],
                [tr("Вход"), now.username ? String(now.username) : tr("без входа")],
                [tr("Получатели"), recipients.join(', ') || '—'],
                [tr("Отправлено писем"), formatNumber(Number(status.sent ?? 0))],
                [tr("Ошибок отправки"), formatNumber(Number(status.failed ?? 0))],
                ...(status.last_error ? [[tr("Последняя ошибка"), String(status.last_error)] as [string, string]] : []),
              ]}
            />
          </Stack>
        </Panel>
      ) : (
        !now.environment && (
          <Note intent="warning" title={tr("Почтовый сервис не подключён")}>
            {tr("Акты об инцидентах и оповещения остаются только в консоли: на почту ничего не уходит. Выберите сервис ниже.")}
          </Note>
        )
      )}
      <SectionTitle>{connected ? tr("Сменить почтовый сервис") : tr("Выберите почтовый сервис")}</SectionTitle>
      <div className="dlp-services">
        {services.map((service) => {
          const on = connected?.id === service.id;
          return (
            <button key={service.id} type="button" className={'dlp-service' + (on ? ' is-on' : '')} onClick={() => setOpen(service)}>
              <span className="dlp-service-head">
                <Mark service={service} />
                <b>{service.name}</b>
              </span>
              <small>{service.about}</small>
              <span className="dlp-service-foot">
                <span>{service.host ? `${service.host} · ${service.port}` : tr("адрес сервера — ваш")}</span>
                <span className="dlp-service-go">
                  {on ? tr("Подключено") : tr("Подключить")}
                  <Icon name={on ? 'check' : 'arrow_forward'} />
                </span>
              </span>
            </button>
          );
        })}
      </div>
      {open && <ServiceSheet key={open.id} service={open} saved={now} onClose={() => setOpen(null)} onSaved={saved.reload} />}
    </Stack>
  );
}

/* ------------------------------------------------------------------ the check of letters */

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

/** The mail servers that ask the DLP server about the letters of their users. */
function Gateways({ onChanged }: { onChanged: () => void }) {
  const { can, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/mail-gateways'), [], 60);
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
      width: '250px',
    },
    { key: 'seen', title: tr("Обращался"), render: (g) => (g.last_seen && g.last_version ? formatDateTime(g.last_seen, true) : '—'), sort: (g) => g.last_seen, width: '150px' },
    {
      key: 'counts',
      title: tr("Писем"),
      render: (g) => <Cell primary={tr("проверено {0}", formatNumber(g.checked))} secondary={tr("отклонено {0} · задержано {1} · ждут {2}", formatNumber(g.refused), formatNumber(g.held), formatNumber(g.waiting))} />,
    },
    {
      key: 'actions',
      title: '',
      width: '320px',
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
            <Tooltip content={tr("Новый токен")} relationship="label">
              <Button
                appearance="subtle"
                icon={<Icon name="key" />}
                onClick={async () => {
                  try {
                    setIssued({ ...g, ...(await api<Row>('/mail-gateways/' + g.id + '/token', 'POST')) });
                  } catch (problem) {
                    notify((problem as Error).message, 'error');
                  }
                }}
              />
            </Tooltip>
          </Actions>
        ),
    },
  ];
  return (
    <>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title={tr("Почтовые серверы")}
        description={tr("Спрашивают сервер DLP о каждом исходящем письме и по ответу отправляют его, отклоняют или задерживают.")}
        count={list.data?.length}
        actions={
          <Button appearance="primary" icon={<Icon name="add" />} onClick={() => setAdding(true)}>
            {tr("Подключить почтовый сервер")}
          </Button>
        }
      >
        <DataTable
          label={tr("Почтовые серверы")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState icon={<Icon name="dns" />} title={tr("Почтовый сервер не подключён")} hint={tr("Подключите его: консоль выдаст токен для модуля почтового сервера.")} />}
        />
      </Panel>
      {adding && !issued && (
        <GatewayDialog
          onClose={() => setAdding(false)}
          onSaved={(answer) => {
            setIssued(answer);
            void list.reload();
            onChanged();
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
    </>
  );
}

/** The server the letters let go leave through: its address, its account, and whether it answers. */
function RelayDialog({ saved, onClose, onSaved }: { saved: Row; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const { notify } = useApp();
  const [form, setFields] = useState<Row>(() => ({
    host: saved.host ?? '',
    port: String(saved.port ?? 587),
    security: saved.security ?? 'starttls',
    auth: saved.host && !saved.username ? 'none' : 'password',
    login: saved.username ?? '',
    password: '',
  }));
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState('');
  const set = (values: Row) => setFields((now) => ({ ...now, ...values }));
  return (
    <Modal
      title={tr("Сервер для выпущенных писем")}
      onClose={onClose}
      onSubmit={async () => {
        setBusy(true);
        setFailed('');
        try {
          await api('/settings/mail-relay', 'PUT', {
            host: String(form.host).trim(),
            port: Number(form.port) || securityPort[form.security as Security],
            security: form.security,
            username: form.auth === 'none' ? '' : String(form.login).trim(),
            password: form.auth === 'none' ? '' : form.password,
          });
          await onSaved();
          const answer = await api<Row>('/settings/mail-relay/check', 'POST');
          if (answer.ok) {
            notify(tr("Сервер для выпущенных писем подключён: соединение проверено"), 'success');
            onClose();
          } else {
            setFailed(String(answer.error));
          }
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy || !String(form.host).trim()}>
          {busy ? tr("Проверяется…") : tr("Сохранить и проверить соединение")}
        </Button>
      }
    >
      <Stack>
        <Note>{tr("Сервер DLP отправляет выпущенное письмо получателям от имени его автора. Учётной записи должно быть разрешено отправлять письма за сотрудников: в Stalwart это учётная запись для пересылки, в Postfix — доверенная сеть или вход с таким правом.")}</Note>
        <ServerFields form={form} set={set} loginHint={tr("Учётная запись для пересылки")} />
        {form.auth !== 'none' && (
          <Field label={tr("Пароль")} hint={saved.password_set ? tr("Задан. Оставьте пустым, чтобы не менять") : tr("Хранится зашифрованным и не показывается")}>
            <Input type="password" value={form.password} autoComplete="new-password" onChange={(_, data) => set({ password: data.value })} />
          </Field>
        )}
        {failed && (
          <Note intent="error" title={tr("Настройка сохранена, но соединение не установлено")}>
            {failed}
          </Note>
        )}
      </Stack>
    </Modal>
  );
}

function Relay({ status, onChanged }: { status: Row | undefined; onChanged: () => void }) {
  const { notify } = useApp();
  const saved = useLoader<Row>(() => api('/settings/mail-relay'), []);
  const [editing, setEditing] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [busy, setBusy] = useState(false);
  const now = saved.data;
  const set = Boolean(now?.host);
  const undelivered = Number(status?.undelivered ?? 0);
  const reload = async () => {
    await saved.reload();
    onChanged();
  };
  return (
    <>
      <ErrorBar message={saved.error} onRetry={saved.reload} />
      <Panel
        title={tr("Отправка выпущенных писем")}
        description={tr("Письмо, выпущенное из задержанных, сервер DLP отправляет получателям сам — через почтовый сервер организации.")}
        actions={
          now &&
          !now.environment && (
            <Actions>
              {set && <Button onClick={() => setRemoving(true)}>{tr("Отключить")}</Button>}
              <Button appearance={set ? 'secondary' : 'primary'} onClick={() => setEditing(true)}>
                {set ? tr("Изменить") : tr("Задать сервер")}
              </Button>
            </Actions>
          )
        }
      >
        <Stack>
          {now?.environment && <Note title={tr("Сервер задан при развёртывании")}>{tr("Он настроен переменными DLP_MAIL_RELAY_* на самом сервере DLP: в консоли не меняется.")}</Note>}
          {now && !set && (
            <Note intent={undelivered > 0 ? 'warning' : 'info'} title={tr("Сервер не задан")}>
              {tr("Пока он не задан, выпущенные письма ждут.")}
              {undelivered > 0 && ' ' + tr("Ждут отправки: {0}.", undelivered)}
            </Note>
          )}
          {now && set && (
            <KeyValues
              items={[
                [tr("Сервер"), serverLine(String(now.host), now.port, now.security as Security)],
                [tr("Вход"), now.username ? String(now.username) : tr("без входа")],
                [tr("Не отправлено писем"), formatNumber(undelivered)],
              ]}
            />
          )}
        </Stack>
      </Panel>
      {editing && now && <RelayDialog saved={now} onClose={() => setEditing(false)} onSaved={reload} />}
      {removing && (
        <Confirm
          title={tr("Отключить сервер для выпущенных писем?")}
          confirmLabel={tr("Отключить")}
          busy={busy}
          onClose={() => setRemoving(false)}
          onConfirm={() =>
            void (async () => {
              setBusy(true);
              try {
                await api('/settings/mail-relay', 'PUT', { host: '' });
                notify(tr("Сервер для выпущенных писем отключён"), 'success');
                await reload();
                setRemoving(false);
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            })()
          }
        >
          {tr("Письма, которые специалист ИБ выпустит, будут ждать, пока сервер не задан снова. Сохранённый пароль будет удалён.")}
        </Confirm>
      )}
    </>
  );
}

interface Coverage {
  key: string;
  mail: string;
  examples: string;
  where: string;
  tone: Tone;
  how: string;
}

/** Where the letters of each kind of mail are checked, and what that takes. Only what the system really does. */
const coverage: Coverage[] = [
  {
    key: 'rspamd',
    mail: tr("Свой сервер с rspamd"),
    examples: tr("Stalwart, Postfix, Exim"),
    where: tr("На почтовом сервере"),
    tone: 'success',
    how: tr("Модуль rspamd из поставки (deploy/mail/rspamd) и токен из таблицы выше. Проверяются письма из любой программы и с телефона: текст и вложения — документы, архивы, сканы, ключи ЭЦП."),
  },
  {
    key: 'filter',
    mail: tr("Свой сервер без rspamd"),
    examples: tr("Exchange, Zimbra и другие"),
    where: tr("На почтовом сервере"),
    tone: 'informative',
    how: tr("Готового модуля нет: фильтр сервера сам отправляет письмо на адрес проверки с токеном. Адрес показывается вместе с токеном."),
  },
  {
    key: 'browser',
    mail: tr("Веб-почта в браузере"),
    examples: tr("Gmail, Яндекс Почта, Mail.ru, веб-почта своего сервера"),
    where: tr("В браузере"),
    tone: 'brand',
    how: tr("Расширение браузера и агент на компьютере сотрудника: тема, текст и вложения проверяются при отправке."),
  },
  {
    key: 'programs',
    mail: tr("Облачная почта в программах и на телефоне"),
    examples: tr("Outlook, Thunderbird, приложения Gmail и Яндекс Почты"),
    where: tr("Не проверяется"),
    tone: 'warning',
    how: tr("Письмо уходит в облачный сервис мимо сервера DLP и браузера."),
  },
];

function Checking() {
  const status = useLoader<Row>(() => api('/mail/status'), [], 60);
  return (
    <Stack>
      <ErrorBar message={status.error} onRetry={status.reload} />
      <Gateways onChanged={() => void status.reload()} />
      <Relay status={status.data} onChanged={() => void status.reload()} />
      <Panel flush title={tr("Как проверяется почта разных сервисов")}>
        <DataTable
          label={tr("Как проверяется почта разных сервисов")}
          columns={[
            { key: 'mail', title: tr("Почта"), render: (row) => <Cell primary={row.mail} secondary={row.examples} />, width: '290px' },
            { key: 'where', title: tr("Где проверяется"), render: (row) => <ToneBadge tone={row.tone}>{row.where}</ToneBadge>, width: '250px' },
            { key: 'how', title: tr("Что для этого нужно"), render: (row) => row.how },
          ]}
          rows={coverage}
          rowKey={(row) => row.key}
        />
      </Panel>
    </Stack>
  );
}

export function MailServicesPage() {
  const { navigate } = useApp();
  const [params] = useState(routeParams);
  // A link from another section («Почта») names the tab it means.
  const [tab, setTab] = useState(params.get('tab') === 'check' ? 'check' : 'send');
  return (
    <Page
      title={tr("Почтовые сервисы")}
      description={tr("Подключение системы к почте: через какой сервис уходят акты и оповещения и как проверяются письма сотрудников.")}
      actions={<Button onClick={() => navigate('mail')}>{tr("Письма и правила почты")}</Button>}
    >
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="send">{tr("Отправка писем")}</Tab>
        <Tab value="check">{tr("Проверка писем")}</Tab>
      </TabList>
      {tab === 'send' && <Sending />}
      {tab === 'check' && <Checking />}
    </Page>
  );
}
