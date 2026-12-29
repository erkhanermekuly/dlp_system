import { useState } from 'react';
import { Icon } from '../components/icons';
import { api, fileUrl, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { channelLabel, formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Busy, DataTable, ErrorBar, FileField, KeyValues, Note, Page, Panel, PlainList, SeverityBadge, StatCard, useFormStyles, RefreshButton, Button } from '../components/ui';
import { tr } from '../services/i18n';
import { CoverageMap } from './coverage-map';

const stateLabel: Record<string, string> = {
  unknown: tr("Устройств пока нет: состояние защиты не установлено"),
  requires_attention: tr("Есть условия, требующие внимания"),
  checks_passed_with_external_acceptance_pending: tr("Автоматические проверки пройдены; внешние испытания ещё впереди"),
};

/** Verifiable snapshot of what is assigned and what is actually observed, per channel. */
export function CoveragePage() {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const snapshot = useLoader<Row>(() => api('/operations/readiness'), [], 60);
  const [verified, setVerified] = useState<boolean | null>(null);
  const [revision, setRevision] = useState(0);
  const data = snapshot.data;
  const online = data?.fleet.enabled ? Math.round(100 * data.fleet.online / data.fleet.enabled) : null;
  return (
    <Page
      title={tr("Покрытие защиты")}
      description={tr("Проверяемый снимок: что назначено и что наблюдается по каждому каналу.")}
      actions={
        <>
          {can('export') && (
            <Button as="a" href={fileUrl('/operations/readiness/download')} icon={<Icon name="download" />}>
              
              {tr("Скачать проверяемый отчёт")}
            </Button>
          )}
          <RefreshButton onClick={() => {
            setRevision((current) => current + 1);
            return snapshot.reload();
          }} />
        </>
      }
    >
      <ErrorBar message={snapshot.error} onRetry={snapshot.reload} />
      {!data && !snapshot.error && <Busy />}
      {data && (
        <>
          <Note intent={data.state === 'requires_attention' ? 'warning' : 'info'}>
            {stateLabel[data.state] ?? data.state}{tr(". Наличие политики и запись события не доказывают предотвращение передачи.")}
          </Note>
          <div className="fleet-view">
            <div className="dlp-scene scene-coverage" aria-hidden />
            <div className="fleet-stats">
              <div className="fleet-ring" style={{ backgroundImage: `conic-gradient(var(--dlp-success) ${online ?? 0}%, var(--dlp-border) 0)` }}>
                <div><strong>{online === null ? '—' : online + '%'}</strong>{tr("На связи")}</div>
              </div>
              <StatCard title={tr("Включённых агентов")} value={data.fleet.enabled} hint={tr("зарегистрировано: {0}", data.fleet.registered)} />
              <StatCard title={tr("На связи")} value={data.fleet.online} />
              <StatCard title={tr("Без связи")} value={data.fleet.offline} />
              <StatCard title={tr("Условий для проверки")} value={data.operational_findings_total} />
            </div>
          </div>
          {can('read') && <CoverageMap revision={revision} />}
          <Panel flush title={tr("Каналы контроля")} description={tr("Снимок от {0} · сервер {1}", formatDateTime(data.generated_at), data.server_version)}>
            <DataTable
              label={tr("Покрытие по каналам")}
              columns={[
                { key: 'channel', title: tr("Канал"), render: (r: Row) => channelLabel[r.channel] ?? r.channel },
                { key: 'policies', title: tr("Политик опубликовано"), render: (r: Row) => r.published_policies },
                { key: 'targeted', title: tr("Устройств в области"), render: (r: Row) => r.targeted_endpoints },
                { key: 'observers', title: tr("Агентов наблюдает"), render: (r: Row) => r.online_agent_observers },
                { key: 'sources', title: tr("Источников журналов"), render: (r: Row) => r.enabled_integrations },
                { key: 'last', title: tr("Последнее событие"), render: (r: Row) => formatDateTime(r.last_event_received) },
              ]}
              rows={data.coverage}
              rowKey={(row) => row.channel}
            />
          </Panel>
          <Panel title={tr("Безопасность доступа")}>
            <KeyValues
              items={[
                [tr("Двухфакторная аутентификация"), data.security.mfa_mode === 'off' ? tr("Выключена на этом сервере") : data.security.mfa_enforced ? tr("Обязательна для администраторов") : tr("Не обязательна")],
                [tr("Привилегированных учётных записей"), data.security.enabled_privileged_accounts],
                ...(data.security.mfa_mode === 'off' ? [] : ([[tr("Из них без настроенной MFA"), data.security.privileged_without_mfa]] as Array<[string, number]>)),
                [tr("Защищённые cookie"), data.security.secure_cookies ? tr("Включены") : tr("Выключены (локальный HTTP)")],
                [tr("Цепочка аудита"), data.audit.valid ? tr("Подписи проверены: {0}", data.audit.sealed) : tr("НАРУШЕНИЕ ЦЕЛОСТНОСТИ")],
              ]}
            />
          </Panel>
          <Panel flush title={tr("Что требует внимания")} count={data.operational_findings_total}>
            <DataTable
              label={tr("Условия, требующие внимания")}
              pageSize={10}
              columns={[
                { key: 'title', title: tr("Условие"), render: (f: Row) => f.title },
                { key: 'severity', title: tr("Важность"), render: (f: Row) => <SeverityBadge value={f.severity} />, width: '168px' },
              ]}
              rows={data.operational_findings}
              rowKey={(row) => row.title + row.kind}
            />
          </Panel>
          <Panel title={tr("Внешние испытания, которые ещё не проводились")}>
            <PlainList items={data.external_acceptance_pending as string[]} />
          </Panel>
          <Panel title={tr("Проверить ранее выгруженный отчёт")} description={tr("Подпись подтверждает, что файл не менялся; она не говорит, что снимок актуален")}>
            <form
              className={form}
              onSubmit={async (event) => {
                event.preventDefault();
                const file = new FormData(event.currentTarget).get('report') as File;
                try {
                  setVerified((await api<Row>('/operations/readiness/verify', 'POST', JSON.parse(await file.text()))).valid);
                } catch (problem) {
                  notify(problem instanceof SyntaxError ? tr("Файл не является отчётом в формате JSON") : (problem as Error).message, 'error');
                }
              }}
            >
              <FileField label={tr("Файл отчёта JSON")} name="report" accept="application/json,.json" required onSelect={() => setVerified(null)} />
              <div>
                <Button type="submit">{tr("Проверить целостность")}</Button>
              </div>
              {verified !== null && (
                <Note intent={verified ? 'success' : 'warning'}>
                  {verified ? tr("Целостность отчёта подтверждена. Снимок может быть устаревшим.") : tr("Подпись не совпадает: файл изменён или подписан другим ключом.")}
                </Note>
              )}
            </form>
          </Panel>
        </>
      )}
    </Page>
  );
}
