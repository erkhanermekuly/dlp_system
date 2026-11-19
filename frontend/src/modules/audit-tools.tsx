import { useState } from 'react';
import { DownloadOutlined } from '@ant-design/icons';
import { api, fileUrl, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime, formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Busy,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  FileField,
  KeyValues,
  Mono,
  Muted,
  Note,
  Panel,
  PlainList,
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
                <Button icon={<DownloadOutlined />} onClick={download}>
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
                [tr("Причина сбоя"), data.reason ?? ''],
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
  const report = useLoader<Row>(() => api('/reports/privileged-roles' + query({ period })), [period]);
  const data = report.data;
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
            <Button as="a" href={fileUrl('/reports/privileged-roles' + query({ period, format: 'pdf' }))} icon={<DownloadOutlined />}>
              PDF
            </Button>
            <Button as="a" href={fileUrl('/reports/privileged-roles' + query({ period, format: 'csv' }))} icon={<DownloadOutlined />}>
              CSV
            </Button>
          </Actions>
        }
      >
        <ErrorBar message={report.error} onRetry={report.reload} />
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
              <Muted>{tr("Квартал ещё идёт: отчёт построен по текущему состоянию.")}</Muted>
            )}
            <KeyValues
              items={[
                [tr("Действия аварийной учётной записи"), String(data.usage.emergency_actions)],
                [tr("Аварийные восстановления с сервера"), String(data.usage.break_glass)],
                [tr("Прямые обращения к базе"), String(data.usage.direct_database_access)],
              ]}
            />
            <Muted>{data.note}</Muted>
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
