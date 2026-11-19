import { useState } from 'react';
import { PlusOutlined } from '@ant-design/icons';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { channelLabel, formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { OutboundPanel } from './outbound';
import { APITokensPanel } from './apitokens';
import { Cell, CopyButton, DataTable, EmptyState, ErrorBar, Modal, Mono, Muted, Note, Panel, Secret, Stack, ToneBadge, type Column, Button, Field, Input, Select } from '../components/ui';
import { tr } from '../services/i18n';

/**
 * «Пользователи и роли → Внешние системы»: log sources of mail, web and print (they observe existing logs and never
 * intercept a transfer), recipients outside — SIEM, web hooks, Telegram (IG-02, IG-04, IN-07) — and the API tokens of
 * external systems (IG-03).
 */
export function ExternalSystems() {
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/integrations'), []);
  const endpoints = useLoader<Row[]>(() => api('/endpoints'), []);
  const [create, setCreate] = useState(false);
  const [token, setToken] = useState('');

  const columns: Column<Row>[] = [
    { key: 'name', title: tr("Источник"), render: (i) => <Cell primary={i.name} secondary={formatDateTime(i.created_at)} />, sort: (i) => i.name },
    { key: 'channel', title: tr("Канал"), render: (i) => channelLabel[i.channel] ?? i.channel },
    { key: 'scope', title: tr("Устройств в области"), render: (i) => i.endpoint_ids.length },
    { key: 'address', title: tr("Адрес приёма событий"), render: (i) => <Mono>/api/v1/integrations/{i.id}/events/&#123;endpoint_id&#125;</Mono> },
    { key: 'state', title: tr("Состояние"), render: (i) => <ToneBadge tone={i.enabled ? 'success' : 'subtle'}>{i.enabled ? tr("Включён") : tr("Отключён")}</ToneBadge> },
    {
      key: 'actions',
      title: '',
      width: '130px',
      render: (i) => (
        <Button
          size="small"
          onClick={async () => {
            try {
              await api('/integrations/' + i.id, 'PATCH', { enabled: !i.enabled });
              await list.reload();
            } catch (problem) {
              notify((problem as Error).message, 'error');
            }
          }}
        >
          {i.enabled ? tr("Отключить") : tr("Включить")}
        </Button>
      ),
    },
  ];

  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>{tr("У каждого источника отдельный отзываемый токен, один канал и список устройств. Журнальные интеграции показывают события, но не подтверждают блокировку передачи.")}</Note>
      <Panel
        flush
        title={tr("Источники событий")}
        count={list.data?.length}
        actions={
          <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setCreate(true)}>
            {tr("Подключить источник")}
          </Button>
        }
      >
        <DataTable label={tr("Интеграции")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Источников пока нет")} />} />
      </Panel>
      <OutboundPanel />
      <APITokensPanel />
      {create && !token && (
        <Modal
          title={tr("Подключить источник")}
          onClose={() => setCreate(false)}
          onSubmit={async (target) => {
            const values = formValues(target);
            try {
              const created = await api<Row>('/integrations', 'POST', { name: values.name, channel: values.channel, endpoint_ids: [values.endpoint_id] });
              setToken(created.token);
              await list.reload();
            } catch (problem) {
              notify((problem as Error).message, 'error');
            }
          }}
          actions={
            <Button appearance="primary" type="submit">
              
              {tr("Выдать токен")}
            </Button>
          }
        >
          <Stack>
            <Field label={tr("Название")} required>
              <Input name="name" required minLength={3} />
            </Field>
            <Field label={tr("Канал")}>
              <Select name="channel">
                <option value="email">{tr("Почта")}</option>
                <option value="web">{tr("Веб / прокси")}</option>
                <option value="print">{tr("Печать")}</option>
              </Select>
            </Field>
            <Field label={tr("Устройство, от имени которого принимаются события")} required>
              <Select name="endpoint_id" required defaultValue="">
                <option value="">{tr("Выберите устройство")}</option>
                {(endpoints.data ?? []).map((endpoint) => (
                  <option key={endpoint.id} value={endpoint.id}>
                    {endpoint.hostname}
                  </option>
                ))}
              </Select>
            </Field>
          </Stack>
        </Modal>
      )}
      {token && (
        <Modal
          title={tr("Токен источника")}
          onClose={() => {
            setToken('');
            setCreate(false);
          }}
          actions={<CopyButton value={token} label={tr("Копировать токен")} />}
        >
          <Stack>
            <Note intent="warning">{tr("Сохраните токен сейчас: сервер хранит только его хеш и больше его не покажет.")}</Note>
            <Secret>{token}</Secret>
            <Muted>{tr("Настройка сборщика журналов описана в docs/integrations.md.")}</Muted>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}
