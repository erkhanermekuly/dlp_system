import { useState } from 'react';
import { Button, Field, Input, Select, Tab, TabList, Textarea } from '@fluentui/react-components';
import { api, formValues, localToIso, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatBytes, formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Cell, DataTable, EmptyState, ErrorBar, FileField, FormGrid, Mono, Note, Page, Panel, Stack, ToneBadge, useFormStyles, type Column } from '../components/ui';

const mechanismLabel: Record<string, string> = {
  'windows.removable_storage.deny_write': 'Запрет записи на съёмные диски',
  'windows.removable_storage.deny_all': 'Полный запрет съёмных дисков (чтение и запись)',
};

function Versions() {
  const { can, notify } = useApp();
  const versions = useLoader<Row>(() => api('/agent-versions'), []);
  const columns: Column<Row>[] = [
    { key: 'version', title: 'Версия', render: (v) => <Mono>v{v.version}</Mono> },
    {
      key: 'status',
      title: 'Состояние',
      render: (v) => (
        <ToneBadge tone={v.status === 'target' ? 'success' : v.status === 'outdated' ? 'warning' : 'informative'}>
          {{ target: 'Целевая', outdated: 'Устарела', newer: 'Новее целевой' }[v.status as string] ?? v.status}
        </ToneBadge>
      ),
    },
    { key: 'endpoints', title: 'Устройств', render: (v) => v.endpoints },
    { key: 'release', title: 'Релиз', render: (v) => (v.release_uploaded ? (v.release_rollout ? 'Выдаётся агентам' : 'Загружен') : '—') },
    {
      key: 'actions',
      title: '',
      width: '170px',
      render: (v) =>
        can('updates') &&
        v.status !== 'target' && (
          <Button
            size="small"
            onClick={async () => {
              try {
                await api('/agent-versions/target', 'PUT', { version: v.version });
                await versions.reload();
                notify('Целевая версия изменена', 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              }
            }}
          >
            Сделать целевой
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={versions.error} onRetry={versions.reload} />
      <Panel flush title="Версии агента" description={`Целевая версия: ${versions.data?.target ?? '—'}. Версии ниже целевой считаются устаревшими в реестре и отчётах.`}>
        <DataTable label="Версии агента" columns={columns} rows={versions.data?.versions ?? []} rowKey={(row) => row.version} loading={versions.loading} empty={<EmptyState title="Версий пока нет" />} />
      </Panel>
    </Stack>
  );
}

function Releases() {
  const form = useFormStyles();
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/agent-releases'), []);
  const [busy, setBusy] = useState(false);
  const columns: Column<Row>[] = [
    { key: 'version', title: 'Версия', render: (r) => <Cell primary={'v' + r.version} secondary={`${r.manifest.platform} · ${formatBytes(r.manifest.size)}`} /> },
    { key: 'sha', title: 'SHA-256', render: (r) => <Mono>{r.sha256}</Mono> },
    { key: 'state', title: 'Выдача', render: (r) => <ToneBadge tone={r.enabled ? 'success' : 'subtle'}>{r.enabled ? 'Выдаётся' : 'Остановлена'}</ToneBadge> },
    {
      key: 'actions',
      title: '',
      width: '170px',
      render: (r) => (
        <Button
          size="small"
          onClick={async () => {
            try {
              await api('/agent-releases/' + r.id, 'PATCH', { enabled: !r.enabled });
              await list.reload();
            } catch (problem) {
              notify((problem as Error).message, 'error');
            }
          }}
        >
          {r.enabled ? 'Остановить выдачу' : 'Начать выдачу'}
        </Button>
      ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>Релиз принимается только с подписью ECDSA доверенного ключа, размером и SHA-256. Область пилота и разрешение отката входят в подписанный манифест.</Note>
      <Panel flush title="Подписанные релизы агента" count={list.data?.length}>
        <DataTable label="Релизы агента" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title="Релизов пока нет" />} />
      </Panel>
      <Panel title="Загрузить подписанный релиз">
        <form
          className={form}
          onSubmit={async (event) => {
            event.preventDefault();
            const target = event.currentTarget;
            setBusy(true);
            try {
              await api('/agent-releases', 'POST', new FormData(target));
              target.reset();
              await list.reload();
              notify('Релиз проверен и сохранён', 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          <FileField label="Подписанный EXE" name="file" accept=".exe" required />
          <Field label="Манифест JSON" required>
            <Textarea name="manifest" required resize="vertical" />
          </Field>
          <Field label="Подпись ECDSA, Base64" required>
            <Textarea name="signature" required resize="vertical" />
          </Field>
          <div>
            <Button appearance="primary" type="submit" disabled={busy}>
              Проверить и сохранить
            </Button>
          </div>
        </form>
      </Panel>
    </Stack>
  );
}

function EnforcementTests() {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/enforcement-tests'), []);
  const endpoints = useLoader<Row[]>(() => api('/endpoints'), []);
  const hostname = (id: string) => (endpoints.data ?? []).find((endpoint) => endpoint.id === id)?.hostname ?? id;
  const columns: Column<Row>[] = [
    { key: 'endpoint', title: 'Устройство', render: (t) => <Cell primary={hostname(t.endpoint_id)} secondary={`${t.os} · агент ${t.agent_version}`} /> },
    { key: 'mechanism', title: 'Механизм', render: (t) => mechanismLabel[t.mechanism] ?? t.mechanism },
    { key: 'tester', title: 'Проверил', render: (t) => <Cell primary={t.tester} secondary={formatDateTime(t.tested_at)} /> },
    { key: 'expires', title: 'Действует до', render: (t) => <ToneBadge tone={new Date(t.expires_at) > new Date() ? 'success' : 'warning'}>{formatDateTime(t.expires_at)}</ToneBadge> },
    { key: 'notes', title: 'Сценарий и результат', render: (t) => t.notes },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note intent="warning">
        Сначала выполните физический тест на отдельном компьютере: запрет, сохранение или запрет чтения, повторное подключение и откат. Загрузите протокол как
        доказательство в инцидент этого устройства. Запись ниже — заявление ответственного администратора; сервер испытание не проводит.
      </Note>
      <Panel flush title="Протоколы фактического запрета" count={list.data?.length}>
        <DataTable label="Протоколы испытаний" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title="Протоколов нет" hint="Без действующего протокола политика Block не публикуется." />} />
      </Panel>
      {can('settings') && (
        <Panel title="Зафиксировать испытание">
          <form
            className={form}
            onSubmit={async (event) => {
              event.preventDefault();
              const target = event.currentTarget;
              const values = formValues(target);
              try {
                await api('/enforcement-tests', 'POST', { ...values, expires_at: localToIso(values.expires_at) });
                target.reset();
                await list.reload();
                notify('Испытание зафиксировано', 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              }
            }}
          >
            <FormGrid>
              <Field label="Испытанное устройство" required>
                <Select name="endpoint_id" required defaultValue="">
                  <option value="">Выберите устройство</option>
                  {(endpoints.data ?? []).map((endpoint) => (
                    <option key={endpoint.id} value={endpoint.id}>
                      {endpoint.hostname}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Механизм" required>
                <Select name="mechanism">
                  {Object.entries(mechanismLabel).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="ID доказательства с протоколом" required hint="Показан в карточке инцидента этого устройства.">
                <Input name="evidence_id" required />
              </Field>
              <Field label="Действителен до" required hint="Не более 30 дней.">
                <Input name="expires_at" type="datetime-local" required />
              </Field>
            </FormGrid>
            <Field label="Сценарий, результат и способ отката" required>
              <Textarea name="notes" minLength={30} required resize="vertical" />
            </Field>
            <Field label="Подтверждение" required hint="Введите PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED">
              <Input name="confirmation" pattern="PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED" required />
            </Field>
            <div>
              <Button appearance="primary" type="submit">
                Зафиксировать испытание
              </Button>
            </div>
          </form>
        </Panel>
      )}
    </Stack>
  );
}

export function AgentPage() {
  const { can } = useApp();
  const [tab, setTab] = useState('versions');
  return (
    <Page title="Агент" description="Версии, подписанные релизы и протоколы испытаний запрета.">
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="versions">Версии</Tab>
        {can('updates') && <Tab value="releases">Релизы</Tab>}
        <Tab value="tests">Испытания Block</Tab>
      </TabList>
      {tab === 'versions' && <Versions />}
      {tab === 'releases' && <Releases />}
      {tab === 'tests' && <EnforcementTests />}
    </Page>
  );
}
