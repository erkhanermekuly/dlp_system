import { useState } from 'react';
import { PlayCircleOutlined } from '@ant-design/icons';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatBytes, formatDateTime, formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import { allSections } from '../components/navigation';
import {
  Busy,
  Cell,
  DataTable,
  ErrorBar,
  FormGrid,
  KeyValues,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  Stack,
  ToneBadge,
  useFormStyles,
  Button,
  Field,
  Input,
  type Column,
} from '../components/ui';
import { tr } from '../services/i18n';
import { ProcessingRestrictions } from './restrictions';

const fields: Array<[string, string, string?]> = [
  ['events_days', tr("События, дней")],
  ['evidence_days', tr("Доказательства закрытых инцидентов, дней")],
  ['notifications_days', tr("Уведомления, дней")],
  ['live_recordings_days', tr("Записи трансляций («Контроль»), дней"), tr("От начала записи.")],
  ['watch_recordings_days', tr("Записи особого контроля, дней"), tr("После снятия контроля.")],
];

/**
 * The kinds of screen recordings: what they are called and where they are watched — the list of recordings of
 * live control, all orders of special control (each order has its tab «Записи экрана»), the sessions on servers.
 */
const recordingKinds: Record<string, { title: string; section: string; route: string; from: string }> = {
  live: { title: tr("Записи трансляций"), section: 'control', route: 'control?tab=recordings', from: tr("от начала записи") },
  watch: { title: tr("Особый контроль"), section: 'watch', route: 'watch?view=all', from: tr("после снятия контроля") },
  sessions: { title: tr("Сеансы на серверах"), section: 'servers', route: 'servers', from: tr("после окончания сеанса") },
};

/** Screen recordings of all three kinds: how many, how much space, how long they are kept, what goes next. */
function Recordings({ items }: { items: Row[] }) {
  const { navigate, can } = useApp();
  const columns: Column<Row>[] = [
    {
      key: 'kind',
      title: tr("Вид записей"),
      render: (row) => {
        const kind = recordingKinds[row.kind];
        return (
          <Cell
            primary={kind?.title ?? row.kind}
            secondary={row.going > 0 ? <ToneBadge tone="danger">{tr("идёт запись: {0}", formatNumber(Number(row.going)))}</ToneBadge> : undefined}
          />
        );
      },
    },
    { key: 'count', title: tr("Записей"), width: '110px', render: (row) => formatNumber(Number(row.count)) },
    { key: 'bytes', title: tr("Объём"), width: '120px', render: (row) => formatBytes(Number(row.bytes)) },
    {
      key: 'days',
      title: tr("Хранятся"),
      render: (row) => (
        <Cell
          primary={tr("{0} дн. {1}", row.days, recordingKinds[row.kind]?.from ?? '')}
          secondary={row.setting ? tr("срок меняется выше, в «Сроках хранения»") : tr("срок меняется в «Сеансы на серверах» → «Настройки»")}
        />
      ),
    },
    {
      key: 'next',
      title: tr("Удаление"),
      render: (row) => (
        <Cell
          primary={
            Number(row.due) > 0
              ? tr("{0} — при ближайшей автоматической очистке", formatNumber(Number(row.due)))
              : row.next_due
                ? tr("следующая — {0}", formatDateTime(row.next_due))
                : tr("пока нечего удалять")
          }
          secondary={Number(row.held ?? 0) > 0 ? tr("сохраняются из-за подтверждённого инцидента: {0}", formatNumber(Number(row.held))) : undefined}
        />
      ),
    },
    {
      key: 'open',
      title: '',
      width: '120px',
      render: (row) => {
        const kind = recordingKinds[row.kind];
        const section = kind && allSections.find((item) => item.id === kind.section);
        return section && can(section.permission) ? (
          <Button size="small" icon={<PlayCircleOutlined />} onClick={() => navigate(kind.route)}>
            {tr("Смотреть")}
          </Button>
        ) : null;
      },
    },
  ];
  return (
    <Panel
      flush
      title={tr("Записи экрана")}
      description={tr("Видео и снимки экрана хранятся на сервере зашифрованными и удаляются автоматически, каждый вид — по своему сроку.")}
    >
      <DataTable label={tr("Записи экрана")} columns={columns} rows={items} rowKey={(row) => String(row.kind)} />
    </Panel>
  );
}

/** Retention periods and the controlled purge of expired data. The audit log is never purged. */
export function RetentionPage() {
  const form = useFormStyles();
  const { notify } = useApp();
  const settings = useLoader<Row>(() => api('/settings/retention'), []);
  const [purge, setPurge] = useState(false);
  const [busy, setBusy] = useState(false);
  const data = settings.data;
  const recordings = (data?.recordings ?? []) as Row[];
  return (
    <Page title={tr("Хранение данных")} description={tr("Сроки хранения и контролируемая очистка.")}>
      <ErrorBar message={settings.error} onRetry={settings.reload} />
      {!data && !settings.error && <Busy />}
      {data && (
        <>
          <Panel title={tr("Сроки хранения")}>
            <form
              className={form}
              key={JSON.stringify(fields.map(([key]) => data[key]))}
              onSubmit={async (event) => {
                event.preventDefault();
                const values = Object.fromEntries(Object.entries(formValues(event.currentTarget)).map(([key, value]) => [key, Number(value)]));
                try {
                  await api('/settings/retention', 'PUT', values);
                  await settings.reload();
                  notify(tr("Сроки хранения сохранены"), 'success');
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                }
              }}
            >
              <FormGrid>
                {fields
                  .filter(([key]) => data[key] !== undefined)
                  .map(([key, label, hint]) => (
                    <Field key={key} label={label} hint={hint}>
                      <Input name={key} type="number" min={1} max={3650} required defaultValue={String(data[key])} />
                    </Field>
                  ))}
              </FormGrid>
              <Muted>{tr("Новый срок записей экрана действует и для уже сделанных записей. Запись, которая ещё идёт, не удаляется.")}</Muted>
              <div>
                <Button appearance="primary" type="submit">

                  {tr("Сохранить сроки")}
                </Button>
              </div>
            </form>
          </Panel>
          {recordings.length > 0 && <Recordings items={recordings} />}
          <ProcessingRestrictions />
          <Panel title={tr("Кандидаты на удаление")} description={tr("Что будет удалено при очистке прямо сейчас")}>
            <Stack>
              <KeyValues
                items={[
                  [tr("События"), formatNumber(data.eligible.events)],
                  [tr("Доказательства"), formatNumber(data.eligible.evidence)],
                  [tr("Уведомления"), formatNumber(data.eligible.notifications)],
                ]}
              />
              <Note>{data.protected}</Note>
              <Muted>{tr("Записи экрана этой кнопкой не удаляются: сервер удаляет их сам по их срокам (см. «Записи экрана»).")}</Muted>
              <div>
                <Button onClick={() => setPurge(true)}>{tr("Удалить просроченные записи…")}</Button>
              </div>
            </Stack>
          </Panel>
        </>
      )}
      {purge && (
        <Modal
          title={tr("Удаление просроченных данных")}
          onClose={() => setPurge(false)}
          onSubmit={async (target) => {
            setBusy(true);
            try {
              const removed = await api<Row>('/settings/retention/purge', 'POST', formValues(target));
              setPurge(false);
              await settings.reload();
              notify(tr("Удалено: событий {0}, доказательств {1}, уведомлений {2}", removed.events, removed.evidence, removed.notifications), 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>

              {tr("Удалить")}
            </Button>
          }
        >
          <Stack>
            <span>{tr("Удаление необратимо и записывается в аудит. События, связанные с инцидентами, и доказательства с запретом автоудаления сохраняются.")}</span>
            <Field label={tr("Подтверждение")} required hint={tr("Введите DELETE_EXPIRED_DATA")}>
              <Input name="confirmation" required pattern="DELETE_EXPIRED_DATA" />
            </Field>
          </Stack>
        </Modal>
      )}
    </Page>
  );
}
