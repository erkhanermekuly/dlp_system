// Tokens of external systems for the REST API (ТЗ 2.1, IG-03): a service desk, a SIEM that pulls, a reporting
// system. A token holds only the rights given to it; the token itself is shown once.
import { useState } from 'react';
import { KeyOutlined } from '@ant-design/icons';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Button, Checkbox, CopyButton, DataTable, EmptyState, ErrorBar, Field, FormGrid, Input, Link, Modal, Mono, Muted, Note, Panel, Secret, Stack, ToneBadge, type Column } from '../components/ui';
import { tr } from '../services/i18n';

const permissionLabel: Record<string, string> = {
  read: tr("чтение событий, инцидентов и устройств"),
  reports: tr("отчёты"),
  export: tr("выгрузки CSV и PDF"),
  audit: tr("журнал аудита"),
  investigate: tr("действия по инцидентам"),
  devices: tr("управление устройствами"),
};

export function APITokensPanel() {
  const { notify } = useApp();
  const list = useLoader<Row>(() => api('/api-tokens'), []);
  const [create, setCreate] = useState(false);
  const [issued, setIssued] = useState<Row | null>(null);
  const [chosen, setChosen] = useState<Record<string, boolean>>({ read: true });
  const columns: Column<Row>[] = [
    { key: 'name', title: tr("Система"), render: (t) => t.name, sort: (t) => t.name },
    { key: 'rights', title: tr("Права"), render: (t) => (t.permissions as string[]).map((p) => permissionLabel[p] ?? p).join(', ') },
    { key: 'used', title: tr("Последнее обращение"), render: (t) => (t.last_used_at ? formatDateTime(t.last_used_at) : '—'), width: '170px' },
    { key: 'ends', title: tr("Действует до"), render: (t) => (t.expires_at ? formatDateTime(t.expires_at) : tr("бессрочно")), width: '170px' },
    {
      key: 'state',
      title: '',
      width: '200px',
      render: (t) =>
        t.enabled ? (
          <Actions>
            <ToneBadge tone="success">{tr("Действует")}</ToneBadge>
            <Button
              size="small"
              onClick={async () => {
                try {
                  await api('/api-tokens/' + t.id, 'DELETE');
                  await list.reload();
                  notify(tr("Токен отозван"), 'success');
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                }
              }}
            >
              {tr("Отозвать")}
            </Button>
          </Actions>
        ) : (
          <ToneBadge tone="subtle">{tr("Отозван")}</ToneBadge>
        ),
    },
  ];
  return (
    <Panel
      flush
      title={tr("Токены API внешних систем")}
      description={tr("Внешняя система обращается к тому же API, что и консоль, с токеном в заголовке Authorization: Bearer. У токена только выбранные права, его действия записываются в аудит.")}
      count={list.data?.items.length}
      actions={
        <Actions>
          <Link href="/api/v1/openapi.json">{tr("Описание API (OpenAPI)")}</Link>
          <Button icon={<KeyOutlined />} onClick={() => setCreate(true)}>
            {tr("Выдать токен")}
          </Button>
        </Actions>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <DataTable label={tr("Токены API")} columns={columns} rows={list.data?.items ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Токенов нет")} />} />
      {create && !issued && (
        <Modal
          title={tr("Токен API для внешней системы")}
          onClose={() => setCreate(false)}
          onSubmit={async (form) => {
            const data = new FormData(form);
            try {
              const answer = await api<Row>('/api-tokens', 'POST', {
                name: String(data.get('name') ?? ''),
                valid_days: Number(data.get('valid_days') || 0),
                permissions: Object.keys(chosen).filter((key) => chosen[key]),
              });
              setIssued(answer);
              await list.reload();
            } catch (problem) {
              notify((problem as Error).message, 'error');
            }
          }}
          actions={
            <Button appearance="primary" type="submit">
              {tr("Выдать")}
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label={tr("Система")} required hint={tr("Например: Service Desk университета")}>
                <Input name="name" required minLength={3} maxLength={200} />
              </Field>
              <Field label={tr("Срок, дней")} hint={tr("0 — бессрочно")}>
                <Input name="valid_days" type="number" min={0} max={3650} defaultValue="365" />
              </Field>
            </FormGrid>
            <Muted>{tr("Права токена:")}</Muted>
            {(list.data?.permissions ?? []).map((permission: string) => (
              <Checkbox
                key={permission}
                label={permissionLabel[permission] ?? permission}
                checked={Boolean(chosen[permission])}
                onChange={(_, value) => setChosen((now) => ({ ...now, [permission]: value.checked }))}
              />
            ))}
          </Stack>
        </Modal>
      )}
      {issued && (
        <Modal title={tr("Токен выдан")} onClose={() => { setIssued(null); setCreate(false); }}>
          <Stack>
            <Note intent="warning">{tr("Токен показывается один раз. Сохраните его в настройках внешней системы.")}</Note>
            <Secret>
              <Mono>{issued.token}</Mono>
            </Secret>
            <CopyButton value={issued.token} />
          </Stack>
        </Modal>
      )}
    </Panel>
  );
}
