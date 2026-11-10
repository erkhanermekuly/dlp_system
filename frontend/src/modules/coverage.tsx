import { useState } from 'react';
import { Button, makeStyles, tokens } from '@fluentui/react-components';
import { ArrowDownload20Regular, ArrowSync20Regular } from '@fluentui/react-icons';
import { api, fileUrl, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { channelLabel, formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Busy, DataTable, ErrorBar, FileField, KeyValues, Note, Page, Panel, SeverityBadge, Stack, StatCard, useFormStyles } from '../components/ui';

const useStyles = makeStyles({
  stats: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: tokens.spacingHorizontalL },
});

const stateLabel: Record<string, string> = {
  unknown: 'Устройств пока нет: состояние защиты не установлено',
  requires_attention: 'Есть условия, требующие внимания',
  checks_passed_with_external_acceptance_pending: 'Автоматические проверки пройдены; внешние испытания ещё впереди',
};

/** Verifiable snapshot of what is assigned and what is actually observed, per channel. */
export function CoveragePage() {
  const styles = useStyles();
  const form = useFormStyles();
  const { can, notify } = useApp();
  const snapshot = useLoader<Row>(() => api('/operations/readiness'), [], 60);
  const [verified, setVerified] = useState<boolean | null>(null);
  const data = snapshot.data;
  return (
    <Page
      title="Покрытие защиты"
      description="Проверяемый снимок: что назначено и что наблюдается по каждому каналу."
      actions={
        <>
          {can('export') && (
            <Button as="a" href={fileUrl('/operations/readiness/download')} icon={<ArrowDownload20Regular />}>
              Скачать проверяемый отчёт
            </Button>
          )}
          <Button icon={<ArrowSync20Regular />} onClick={snapshot.reload}>
            Обновить
          </Button>
        </>
      }
    >
      <ErrorBar message={snapshot.error} onRetry={snapshot.reload} />
      {!data && !snapshot.error && <Busy />}
      {data && (
        <>
          <Note intent={data.state === 'requires_attention' ? 'warning' : 'info'}>
            {stateLabel[data.state] ?? data.state}. Наличие политики и запись события не доказывают предотвращение передачи.
          </Note>
          <div className={styles.stats}>
            <StatCard title="Включённых агентов" value={data.fleet.enabled} hint={`зарегистрировано: ${data.fleet.registered}`} />
            <StatCard title="На связи" value={data.fleet.online} />
            <StatCard title="Без связи" value={data.fleet.offline} />
            <StatCard title="Условий для проверки" value={data.operational_findings_total} />
          </div>
          <Panel flush title="Каналы контроля" description={`Снимок от ${formatDateTime(data.generated_at)} · сервер ${data.server_version}`}>
            <DataTable
              label="Покрытие по каналам"
              columns={[
                { key: 'channel', title: 'Канал', render: (r: Row) => channelLabel[r.channel] ?? r.channel },
                { key: 'policies', title: 'Политик опубликовано', render: (r: Row) => r.published_policies },
                { key: 'targeted', title: 'Устройств в области', render: (r: Row) => r.targeted_endpoints },
                { key: 'observers', title: 'Агентов наблюдает', render: (r: Row) => r.online_agent_observers },
                { key: 'sources', title: 'Источников журналов', render: (r: Row) => r.enabled_integrations },
                { key: 'last', title: 'Последнее событие', render: (r: Row) => formatDateTime(r.last_event_received) },
              ]}
              rows={data.coverage}
              rowKey={(row) => row.channel}
            />
          </Panel>
          <Panel title="Безопасность доступа">
            <KeyValues
              items={[
                ['Двухфакторная аутентификация', data.security.mfa_mode === 'off' ? 'Выключена на этом сервере' : data.security.mfa_enforced ? 'Обязательна для администраторов' : 'Не обязательна'],
                ['Привилегированных учётных записей', data.security.enabled_privileged_accounts],
                ...(data.security.mfa_mode === 'off' ? [] : ([['Из них без настроенной MFA', data.security.privileged_without_mfa]] as Array<[string, number]>)),
                ['Защищённые cookie', data.security.secure_cookies ? 'Включены' : 'Выключены (локальный HTTP)'],
                ['Цепочка аудита', data.audit.valid ? `Подписи проверены: ${data.audit.sealed}` : 'НАРУШЕНИЕ ЦЕЛОСТНОСТИ'],
              ]}
            />
          </Panel>
          <Panel flush title="Что требует внимания" count={data.operational_findings_total}>
            <DataTable
              label="Условия, требующие внимания"
              pageSize={10}
              columns={[
                { key: 'title', title: 'Условие', render: (f: Row) => f.title },
                { key: 'severity', title: 'Важность', render: (f: Row) => <SeverityBadge value={f.severity} />, width: '140px' },
              ]}
              rows={data.operational_findings}
              rowKey={(row) => row.title + row.kind}
            />
          </Panel>
          <Panel title="Внешние испытания, которые ещё не проводились">
            <Stack>
              {(data.external_acceptance_pending as string[]).map((item) => (
                <span key={item}>• {item}</span>
              ))}
            </Stack>
          </Panel>
          <Panel title="Проверить ранее выгруженный отчёт" description="Подпись подтверждает, что файл не менялся; она не говорит, что снимок актуален">
            <form
              className={form}
              onSubmit={async (event) => {
                event.preventDefault();
                const file = new FormData(event.currentTarget).get('report') as File;
                try {
                  setVerified((await api<Row>('/operations/readiness/verify', 'POST', JSON.parse(await file.text()))).valid);
                } catch (problem) {
                  notify(problem instanceof SyntaxError ? 'Файл не является отчётом в формате JSON' : (problem as Error).message, 'error');
                }
              }}
            >
              <FileField label="Файл отчёта JSON" name="report" accept="application/json,.json" required onSelect={() => setVerified(null)} />
              <div>
                <Button type="submit">Проверить целостность</Button>
              </div>
              {verified !== null && (
                <Note intent={verified ? 'success' : 'warning'}>
                  {verified ? 'Целостность отчёта подтверждена. Снимок может быть устаревшим.' : 'Подпись не совпадает: файл изменён или подписан другим ключом.'}
                </Note>
              )}
            </form>
          </Panel>
        </>
      )}
    </Page>
  );
}
