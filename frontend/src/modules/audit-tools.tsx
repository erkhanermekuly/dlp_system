import { useState, type ReactNode } from 'react';
import { Icon } from '../components/icons';
import { api, formValues, query, type Row } from '../services/api';
import { useLoader, useReportDownload } from '../services/hooks';
import { formatDateTime, formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Busy,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  FileField,
  FormGrid,
  Input,
  KeyValues,
  Mono,
  Muted,
  Note,
  Panel,
  PlainList,
  RefreshButton,
  Stack,
  ToneBadge,
  type Column,
  Button,
  Select,
} from '../components/ui';
import { tr } from '../services/i18n';

/**
 * «Журнал аудита → Целостность» (ТЗ 2.1, AC-06): every record is signed and chained to the previous one. The officer
 * checks the chain, keeps a checkpoint outside the server and later checks that the log was not rolled back past it.
 */
export function AuditIntegrity() {
  const { notify } = useApp();
  const state = useLoader<Row>(() => api('/audit-integrity'), []);
  const [verdict, setVerdict] = useState<Row | null>(null);
  const data = state.data;
  const download = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data!.checkpoint, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'audit-checkpoint.json';
    link.click();
    URL.revokeObjectURL(url);
  };
  const verify = async (file: File | null) => {
    setVerdict(null);
    if (!file) return;
    try {
      const checkpoint = JSON.parse(await file.text()) as Row;
      setVerdict(await api<Row>('/audit-integrity/verify-checkpoint', 'POST', checkpoint));
    } catch (problem) {
      notify(problem instanceof SyntaxError ? tr("Это не файл контрольной точки") : (problem as Error).message, 'error');
    }
  };
  return (
    <Stack>
      <ErrorBar message={state.error} onRetry={state.reload} />
      {!data && !state.error && <Busy />}
      {data && (
        <Panel
          title={tr("Целостность журнала аудита")}
          description={tr("Каждая запись подписана и связана с предыдущей")}
          actions={
            <Actions>
              <Button onClick={() => void state.reload()}>{tr("Проверить ещё раз")}</Button>
              {data.checkpoint && (
                <Button icon={<Icon name="download" />} onClick={download}>
                  {tr("Скачать контрольную точку")}
                </Button>
              )}
            </Actions>
          }
        >
          <Stack>
            <div>{data.valid ? <ToneBadge tone="success">{tr("Подписи проверены")}</ToneBadge> : <ToneBadge tone="danger">{tr("НАРУШЕНИЕ ЦЕЛОСТНОСТИ")}</ToneBadge>}</div>
            <KeyValues
              items={[
                [tr("Подписано записей"), formatNumber(Number(data.sealed ?? 0))],
                [tr("Исторических неподписанных"), formatNumber(Number(data.legacy_unsigned ?? 0))],
                [tr("Причина сбоя"), data.reason ? tr(String(data.reason)) : ''],
              ]}
            />
            <Muted>{tr("Храните контрольную точку вне сервера: по ней обнаруживается откат журнала к более раннему состоянию.")}</Muted>
            <FileField label={tr("Проверить сохранённую контрольную точку")} name="checkpoint" accept=".json,application/json" onSelect={(file) => void verify(file)} />
            {verdict && (
              <Note intent={verdict.valid ? 'success' : 'error'}>
                {verdict.valid
                  ? tr("Контрольная точка подтверждена: журнал не откатывали, запись {0} на месте.", String(verdict.checkpoint_sequence))
                  : tr("Контрольная точка не подтверждена: журнал изменён или откачен после её сохранения.")}
              </Note>
            )}
          </Stack>
        </Panel>
      )}
    </Stack>
  );
}

/** Quarters from the current one back two years. */
function quarters(): string[] {
  const now = new Date();
  let year = now.getUTCFullYear();
  let quarter = Math.floor(now.getUTCMonth() / 3) + 1;
  const out: string[] = [];
  for (let i = 0; i < 8; i++) {
    out.push(`${year}-Q${quarter}`);
    quarter -= 1;
    if (quarter === 0) {
      quarter = 4;
      year -= 1;
    }
  }
  return out;
}

const sourceLabel: Record<string, string> = { local: tr("локальная"), directory: tr("каталог AD"), sso: 'Keycloak' };

/** The quarterly report on privileged roles for the auditor (ТЗ 2.1, PV-05). */
export function PrivilegedRolesReport() {
  const options = quarters();
  const [period, setPeriod] = useState(options[0]);
  const path = '/reports/privileged-roles';
  const report = useLoader<Row>(() => api(path + query({ period })), [period]);
  const files = useReportDownload();
  const data = report.data?.period === period ? report.data : undefined;
  const canDownload = data && (!data.kept_at || data.seal_valid === true) && !files.pending;
  const accountColumns: Column<Row>[] = [
    { key: 'name', title: tr("Учётная запись"), render: (a) => <Cell primary={a.name} secondary={<Mono>{a.username}</Mono>} />, sort: (a) => a.username },
    { key: 'roles', title: tr("Роли"), render: (a) => (a.roles as string[]).join(', ') },
    { key: 'source', title: tr("Вход"), render: (a) => sourceLabel[a.source] ?? a.source, width: '120px' },
    {
      key: 'state',
      title: tr("Состояние"),
      render: (a) => (
        <Actions>
          <ToneBadge tone={a.enabled ? 'success' : 'subtle'}>{a.enabled ? tr("включена") : tr("отключена")}</ToneBadge>
          {a.mfa && <ToneBadge tone="success">MFA</ToneBadge>}
          {a.emergency && <ToneBadge tone="danger">{tr("аварийная")}</ToneBadge>}
        </Actions>
      ),
      width: '230px',
    },
    { key: 'login', title: tr("Последний вход"), render: (a) => (a.last_login ? formatDateTime(a.last_login) : '—'), width: '170px' },
  ];
  const changeColumns: Column<Row>[] = [
    { key: 'at', title: tr("Время"), render: (c) => formatDateTime(c.at), sort: (c) => c.at, width: '170px' },
    { key: 'actor', title: tr("Кто"), render: (c) => c.actor, width: '160px' },
    { key: 'title', title: tr("Изменение"), render: (c) => <Cell primary={c.title || c.action} secondary={<Mono>{c.action}</Mono>} /> },
    { key: 'target', title: tr("Учётная запись / объект"), render: (c) => (c.target ? <Mono>{c.target}</Mono> : '—') },
  ];
  return (
    <Stack>
      <Panel
        title={tr("Отчёт о привилегированных ролях")}
        description={tr("Для аудитора: кто имеет права в консоли и что в них менялось за квартал. По окончании квартала отчёт сохраняется как был, опечатывается и отправляется аудитору.")}
        actions={
          <Actions>
            <Select aria-label={tr("Квартал")} value={period} onChange={(_, value) => setPeriod(value.value)}>
              {options.map((option) => (
                <option key={option} value={option}>
                  {option.replace('-Q', tr(" · квартал "))}
                </option>
              ))}
            </Select>
            <Button disabled={!canDownload} onClick={() => files.download(path + query({ period, format: 'pdf' }))} icon={<Icon name="download" />}>
              PDF
            </Button>
            <Button disabled={!canDownload} onClick={() => files.download(path + query({ period, format: 'csv' }))} icon={<Icon name="download" />}>
              CSV
            </Button>
          </Actions>
        }
      >
        <ErrorBar message={report.error} onRetry={report.reload} />
        <ErrorBar message={files.error} />
        {!data && !report.error && <Busy />}
        {data && (
          <Stack>
            {data.kept_at ? (
              <Note intent={data.seal_valid ? 'success' : 'error'}>
                {data.seal_valid
                  ? tr("Отчёт сохранён по окончании квартала {0}; контрольное значение совпадает.", formatDateTime(data.kept_at))
                  : tr("Сохранённый отчёт изменён после того, как был опечатан: контрольное значение не совпадает.")}
              </Note>
            ) : (
              <Muted>{data.snapshot_missing ? tr("Снимок за выбранный квартал не сохранён. Отчёт построен по доступным данным.") : tr("Квартал ещё идёт: отчёт построен по текущему состоянию.")}</Muted>
            )}
            <KeyValues
              items={[
                [tr("Действия аварийной учётной записи"), String(data.usage.emergency_actions)],
                [tr("Аварийные восстановления с сервера"), String(data.usage.break_glass)],
                [tr("Прямые обращения к базе"), String(data.usage.direct_database_access)],
              ]}
            />
            <Muted>{tr(String(data.note ?? ''))}</Muted>
          </Stack>
        )}
      </Panel>
      {data && (
        <>
          <Panel flush title={tr("Учётные записи консоли")} count={data.accounts.length}>
            <DataTable label={tr("Учётные записи консоли")} columns={accountColumns} rows={data.accounts} rowKey={(row) => row.username} />
          </Panel>
          <Panel flush title={tr("Изменения за квартал")} count={data.changes.length}>
            <DataTable label={tr("Изменения за квартал")} columns={changeColumns} rows={data.changes} rowKey={(row) => row.record} empty={<EmptyState title={tr("Изменений не было")} />} />
          </Panel>
          {data.server_accounts.length > 0 && (
            <Panel title={tr("Перечень привилегированных учётных записей")}>
              <PlainList items={data.server_accounts.map((s: Row) => `${s.account}${s.name ? ' — ' + s.name : ''}`)} />
            </Panel>
          )}
        </>
      )}
    </Stack>
  );
}

const kindLabel: Record<string, string> = {
  write: tr("Изменение таблицы"),
  session: tr("Сеанс и запрос"),
  ddl: tr("Изменение структуры"),
  tamper: tr("Наблюдение отключено"),
};

const tableLabel: Record<string, string> = {
  dlp_events: tr("события"),
  evidence: tr("доказательства"),
  audit_log: tr("журнал аудита"),
  audit_seals: tr("печати журнала аудита"),
};

const accessColumns: Column<Row>[] = [
  { key: 'time', title: tr("Время"), render: (r) => formatDateTime(r.observed_at), sort: (r) => r.observed_at, width: '170px' },
  {
    key: 'kind',
    title: tr("Что"),
    render: (r) => (
      <Cell
        primary={kindLabel[r.kind] ?? r.kind}
        secondary={r.object ? `${tableLabel[r.object] ?? r.object} · ${r.operation}` : r.operation}
      />
    ),
    width: '220px',
  },
  { key: 'who', title: tr("Кто"), render: (r) => <Cell primary={r.role || '—'} secondary={`${r.client_address}${r.application ? ' · ' + r.application : ''}`} />, width: '220px' },
  { key: 'query', title: tr("Запрос"), render: (r) => (r.query ? <Mono>{r.query.length > 160 ? r.query.slice(0, 160) + '…' : r.query}</Mono> : '—') },
  { key: 'service', title: '', render: (r) => (r.service ? <ToneBadge tone="subtle">{tr("резервное копирование")}</ToneBadge> : r.kind === 'tamper' ? <ToneBadge tone="danger">{tr("тревога")}</ToneBadge> : <ToneBadge tone="warning">{tr("тревога")}</ToneBadge>), width: '170px' },
];

/** «Журнал аудита → Обращения к базе» (ТЗ 2.1, PV-03): direct access to the database past the server. */
export function DatabaseAccess() {
  const list = useLoader<Row>(() => api('/oversight/db-access'), [], 30);
  const data = list.data;
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      {!data && !list.error && <Busy />}
      {data?.note && <Note>{data.note}</Note>}
      {data?.watch && (
        <Panel title={tr("Что наблюдается")} actions={<RefreshButton onClick={list.reload} />}>
          <KeyValues
            items={[
              ...Object.entries(data.watch.tables as Record<string, boolean>).map(
                ([table, on]) => [tr("Изменения: {0}", tableLabel[table] ?? table), <ToneBadge key={table} tone={on ? 'success' : 'danger'}>{on ? tr("записываются") : tr("триггер отключён")}</ToneBadge>] as [string, ReactNode],
              ),
              [tr("Изменения структуры"), data.watch.structure_watch ? tr("записываются") : tr("не записываются: миграцию выполнял не суперпользователь")],
              [tr("Чтение (сеансы и запросы)"), data.watch.queries_visible ? tr("видны запросы всех сеансов") : tr("видны сеансы; текст запросов — только с ролью pg_read_all_stats")],
              [tr("pgaudit"), data.watch.pgaudit ? tr("включён: полный журнал чтения в журнале PostgreSQL") : tr("не включён в PostgreSQL")],
            ]}
          />
          <Muted>{tr("Каждое обращение становится записью журнала аудита «db.direct_access» и тревогой в SIEM и Telegram. Изменения таблиц видны всегда, чтение — пока сеанс открыт хотя бы несколько секунд; полный журнал чтения ведёт pgaudit.")}</Muted>
        </Panel>
      )}
      {data && (
        <Panel flush title={tr("Прямые обращения к базе в обход системы")} count={data.items.length}>
          <DataTable
            label={tr("Прямые обращения к базе")}
            columns={accessColumns}
            rows={data.items}
            rowKey={(row) => row.id}
            loading={list.loading}
            empty={<EmptyState title={tr("Обращений в обход системы не было")} />}
          />
        </Panel>
      )}
    </Stack>
  );
}

/** «Журнал аудита → Аварийная учётная запись» (ТЗ 2.1, PV-06): who is told at once of every action of an emergency account. */
export function EmergencyRecipients() {
  const { can, notify } = useApp();
  const head = useLoader<Row>(() => api('/oversight/security-head'), []);
  const [busy, setBusy] = useState(false);
  const data = head.data;
  if (!can('settings')) return <Note>{tr("Получателей оповещений настраивает администратор с правом изменять настройки.")}</Note>;
  return (
    <Stack>
      <ErrorBar message={head.error} onRetry={head.reload} />
      {!data && !head.error && <Busy />}
      {data && (
        <Panel
          title={tr("Кому сообщать")}
          description={tr("О каждом действии аварийной учётной записи и об аварийном восстановлении с сервера сразу пишется руководителю ИБ. Квартальный отчёт о привилегированных ролях уходит аудитору.")}
        >
          <form
            key={data.email + data.auditor_email}
            onSubmit={async (event) => {
              event.preventDefault();
              setBusy(true);
              try {
                await api('/oversight/security-head', 'PUT', formValues(event.currentTarget));
                await head.reload();
                notify(tr("Получатели сохранены"), 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            }}
          >
            <Stack>
              <FormGrid>
                <Field label={tr("Руководитель ИБ")}>
                  <Input name="name" defaultValue={data.name} maxLength={200} />
                </Field>
                <Field label={tr("Почта руководителя ИБ")} hint={tr("Несколько адресов — через запятую")}>
                  <Input name="email" defaultValue={data.email} placeholder="ib@kaztbu.edu.kz" />
                </Field>
                <Field label={tr("Почта аудитора")} hint={tr("Если пусто, отчёт получает руководитель ИБ")}>
                  <Input name="auditor_email" defaultValue={data.auditor_email} placeholder="audit@kaztbu.edu.kz" />
                </Field>
              </FormGrid>
              {!data.mail?.enabled && <Note intent="warning">{tr("Почтовый сервер не настроен (DLP_SMTP_HOST, DLP_SMTP_FROM): письма не уходят. Тревоги в SIEM и Telegram и записи аудита работают и без почты.")}</Note>}
              <div>
                <Button appearance="primary" type="submit" disabled={busy}>
                  {tr("Сохранить")}
                </Button>
              </div>
            </Stack>
          </form>
          <Muted>
            {data.emergency_accounts.length
              ? tr("Аварийные учётные записи: {0}. Отметить другую можно в разделе «Пользователи и роли».", data.emergency_accounts.join(', '))
              : tr("Аварийных учётных записей нет. Отметить локальную учётную запись аварийной можно в разделе «Пользователи и роли».")}
          </Muted>
        </Panel>
      )}
    </Stack>
  );
}
