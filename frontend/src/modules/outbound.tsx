import { useState } from 'react';
import { PlusOutlined } from '@ant-design/icons';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { relativeTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Button, Caption1, Cell, Checkbox, CopyButton, DataTable, EmptyState, ErrorBar, Field, FormGrid, Input, Modal, Mono, Muted, Note, Panel, Secret, Select, Stack, ToneBadge, type Column } from '../components/ui';
import { tr } from '../services/i18n';

const kindLabel: Record<string, string> = { webhook: tr("Веб-хук"), telegram: 'Telegram', syslog: 'SIEM (syslog)' };
const streamLabel: Record<string, string> = {
  incidents: tr("Инциденты"),
  alarms: tr("Тревоги (сеансы на серверах, особый контроль)"),
  audit: tr("Журнал аудита"),
  events: tr("События (только метаданные)"),
};
const kindStreams: Record<string, string[]> = {
  webhook: ['incidents', 'alarms', 'audit', 'events'],
  syslog: ['incidents', 'alarms', 'audit', 'events'],
  telegram: ['incidents', 'alarms'],
};
const severityLabel: Record<string, string> = { low: tr("низкой"), medium: tr("средней"), high: tr("высокой"), critical: tr("критической") };

function where(t: Row): string {
  const s = t.settings ?? {};
  if (t.kind === 'webhook') return s.url;
  if (t.kind === 'telegram') return tr("чат ") + s.chat_id;
  return `${s.address} · ${String(s.protocol).toUpperCase()} · ${String(s.format).toUpperCase()}`;
}

/** Recipients outside the platform: a SIEM over syslog, web hooks and Telegram (ТЗ 2.1: IG-02, IG-04, IN-07). */
export function OutboundPanel() {
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/outbound'), [], 30);
  const [creating, setCreating] = useState(false);
  const [kind, setKind] = useState('syslog');
  const [signingKey, setSigningKey] = useState('');
  const [busy, setBusy] = useState(false);

  const act = async (work: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    try {
      await work();
      if (done) notify(done, 'success');
      await list.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<Row>[] = [
    { key: 'name', title: tr("Получатель"), render: (t) => <Cell primary={t.name} secondary={kindLabel[t.kind] ?? t.kind} />, sort: (t) => t.name },
    { key: 'where', title: tr("Куда"), render: (t) => <Mono>{where(t)}</Mono> },
    {
      key: 'streams',
      title: tr("Что"),
      render: (t) => (
        <Cell
          primary={(t.streams as string[]).map((s) => streamLabel[s]?.split(' (')[0] ?? s).join(', ')}
          secondary={(t.streams as string[]).includes('incidents') ? tr("инциденты от {0} важности", severityLabel[t.min_severity] ?? t.min_severity) : ''}
        />
      ),
    },
    {
      key: 'state',
      title: tr("Доставка"),
      render: (t) =>
        !t.enabled ? (
          <ToneBadge tone="subtle">{tr("Отключён")}</ToneBadge>
        ) : t.last_error ? (
          <Cell primary={<ToneBadge tone="danger">{tr("Ошибка")}</ToneBadge>} secondary={t.last_error} />
        ) : (
          <Cell primary={<ToneBadge tone="success">{tr("Работает")}</ToneBadge>} secondary={t.last_ok_at ? tr("отправлено {0}, последнее {1}", t.sent, relativeTime(t.last_ok_at)) : tr("ещё ничего не отправлено")} />
        ),
      width: '260px',
    },
    {
      key: 'actions',
      title: '',
      width: '320px',
      render: (t) => (
        <Actions>
          <Button
            size="small"
            disabled={busy}
            onClick={() =>
              act(async () => {
                const result = await api<Row>(`/outbound/${t.id}/test`, 'POST');
                notify(result.ok ? tr("Проверочное сообщение доставлено") : tr("Не доставлено: ") + result.error, result.ok ? 'success' : 'error');
              })
            }
          >
            
            {tr("Проверить связь")}
          </Button>
          <Button size="small" disabled={busy} onClick={() => act(() => api(`/outbound/${t.id}`, 'PATCH', { enabled: !t.enabled }), t.enabled ? tr("Получатель отключён") : tr("Получатель включён"))}>
            {t.enabled ? tr("Отключить") : tr("Включить")}
          </Button>
          <Button size="small" appearance="subtle" disabled={busy} onClick={() => act(() => api(`/outbound/${t.id}`, 'DELETE'), tr("Получатель удалён"))}>
            
            {tr("Удалить")}
          </Button>
        </Actions>
      ),
    },
  ];

  return (
    <>
      <Panel
        flush
        title={tr("Получатели: SIEM, веб-хуки, Telegram")}
        count={list.data?.length}
        actions={
          <Button icon={<PlusOutlined />} onClick={() => setCreating(true)}>
            
            {tr("Добавить получателя")}
          </Button>
        }
      >
        <ErrorBar message={list.error} onRetry={list.reload} />
        <DataTable
          label={tr("Получатели")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState title={tr("Получателей пока нет")} hint={tr("Добавьте SIEM университета, веб-хук службы поддержки или чат ИБ в Telegram.")} />}
        />
      </Panel>
      {creating && !signingKey && (
        <Modal
          title={tr("Новый получатель")}
          onClose={() => setCreating(false)}
          onSubmit={async (target) => {
            const values = formValues(target);
            const streams = new FormData(target).getAll('streams').map(String);
            const settings =
              kind === 'webhook'
                ? { url: values.url }
                : kind === 'telegram'
                  ? { chat_id: values.chat_id }
                  : { address: values.address, protocol: values.protocol, format: values.format };
            await act(async () => {
              const created = await api<Row>('/outbound', 'POST', { name: values.name, kind, settings, secret: values.secret ?? '', streams, min_severity: values.min_severity });
              if (created.signing_key) setSigningKey(created.signing_key);
              else setCreating(false);
            }, tr("Получатель добавлен"));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Добавить")}
            </Button>
          }
        >
          <Stack>
            <FormGrid>
              <Field label={tr("Название")} required>
                <Input name="name" required minLength={2} placeholder={tr("SIEM университета")} />
              </Field>
              <Field label={tr("Вид")}>
                <Select name="kind" value={kind} onChange={(_, data) => setKind(data.value)}>
                  <option value="syslog">SIEM (syslog)</option>
                  <option value="webhook">{tr("Веб-хук")}</option>
                  <option value="telegram">Telegram</option>
                </Select>
              </Field>
              {kind === 'syslog' && (
                <>
                  <Field label={tr("Адрес")} required hint={tr("узел:порт, например siem.kaztbu.local:6514")}>
                    <Input name="address" required />
                  </Field>
                  <Field label={tr("Протокол")}>
                    <Select name="protocol" defaultValue="tls">
                      <option value="tls">{tr("TCP с TLS (RFC 5425)")}</option>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </Select>
                  </Field>
                  <Field label={tr("Формат")}>
                    <Select name="format" defaultValue="cef">
                      <option value="cef">CEF</option>
                      <option value="json">JSON</option>
                    </Select>
                  </Field>
                </>
              )}
              {kind === 'webhook' && (
                <Field label={tr("Адрес веб-хука")} required hint={tr("https://…; запрос подписывается ключом (X-DLP-Signature)")}>
                  <Input name="url" type="url" required />
                </Field>
              )}
              {kind === 'telegram' && (
                <>
                  <Field label={tr("Токен бота")} required hint={tr("Выдаёт @BotFather; хранится зашифрованным и больше не показывается")}>
                    <Input name="secret" type="password" required autoComplete="off" />
                  </Field>
                  <Field label={tr("Чат")} required hint={tr("Числовой идентификатор (у группы — с минусом) или @имя_канала")}>
                    <Input name="chat_id" required />
                  </Field>
                </>
              )}
              <Field label={tr("Инциденты — от важности")}>
                <Select name="min_severity" defaultValue="high">
                  <option value="low">{tr("низкой")}</option>
                  <option value="medium">{tr("средней")}</option>
                  <option value="high">{tr("высокой")}</option>
                  <option value="critical">{tr("критической")}</option>
                </Select>
              </Field>
            </FormGrid>
            <div role="group" aria-label={tr("Что отправлять")} className="dlp-check-row">
              {kindStreams[kind].map((stream) => (
                <Checkbox key={kind + stream} name="streams" value={stream} label={streamLabel[stream]} defaultChecked={stream === 'incidents' || stream === 'alarms'} />
              ))}
            </div>
            <Caption1>
              
              {tr("Отправляется то, что появилось после добавления получателя. Содержимое документов не отправляется никогда: события несут только метаданные. Если получатель недоступен, доставка продолжается с того места, где остановилась.")}
            </Caption1>
          </Stack>
        </Modal>
      )}
      {signingKey && (
        <Modal
          title={tr("Ключ подписи веб-хука")}
          onClose={() => {
            setSigningKey('');
            setCreating(false);
          }}
          actions={<CopyButton value={signingKey} label={tr("Копировать ключ")} />}
        >
          <Stack>
            <Note intent="warning">{tr("Сохраните ключ сейчас: сервер хранит его зашифрованным и больше не покажет.")}</Note>
            <Secret>{signingKey}</Secret>
            <Muted>
              
              {tr("Проверка на стороне получателя: HMAC-SHA256 от «X-DLP-Timestamp.тело запроса» этим ключом должен совпасть с X-DLP-Signature (sha256=…). Описание — docs/integrations.md.")}
            </Muted>
          </Stack>
        </Modal>
      )}
    </>
  );
}

