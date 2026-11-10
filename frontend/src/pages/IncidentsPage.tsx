import { useState } from 'react';
import { Button, Caption1, Checkbox, Field, Input, Link, Select, Text, Textarea } from '@fluentui/react-components';
import { ArrowDownload20Regular, ArrowSync20Regular, ArrowUpload20Regular } from '@fluentui/react-icons';
import { api, fileUrl, formValues, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import {
  eventSubject,
  eventTypeName,
  formatBytes,
  formatDateTime,
  incidentStatusLabel,
  incidentStatusTone,
  outcomeLabel,
  outcomeTone,
  severityLabel,
  severityOrder,
} from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Busy,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  FileField,
  Filters,
  FormGrid,
  KeyValues,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  Search,
  SectionTitle,
  SeverityBadge,
  SideSheet,
  Stack,
  StatusBadge,
  Timeline,
  useFormStyles,
  type Column,
} from '../components/ui';

const statuses = ['new', 'assigned', 'investigating', 'waiting', 'confirmed', 'false_positive', 'closed'];

export const incidentColumns: Column<Row>[] = [
  { key: 'title', title: 'Инцидент', render: (i) => <Cell primary={i.title} secondary={<Mono>{i.number}</Mono>} />, sort: (i) => i.title },
  { key: 'device', title: 'Устройство', render: (i) => <Cell primary={i.hostname} secondary={i.department} />, sort: (i) => i.hostname, width: '18%' },
  { key: 'severity', title: 'Критичность', render: (i) => <SeverityBadge value={i.severity} />, sort: (i) => severityOrder[i.severity] ?? 9, width: '130px' },
  {
    key: 'status',
    title: 'Статус',
    render: (i) => <StatusBadge value={i.status} labels={incidentStatusLabel} tones={incidentStatusTone} />,
    sort: (i) => statuses.indexOf(i.status),
    width: '190px',
  },
  { key: 'assignee', title: 'Ответственный', render: (i) => i.assignee || '—', sort: (i) => i.assignee || '', width: '16%' },
  { key: 'created', title: 'Обнаружен', render: (i) => formatDateTime(i.created_at, true), sort: (i) => i.created_at, width: '130px' },
];

/** Encrypted attachments of an incident: list, upload, download and the keep-beyond-retention switch. */
function Evidence({ incidentId }: { incidentId: string }) {
  const form = useFormStyles();
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/incidents/' + incidentId + '/evidence'), [incidentId]);
  const [held, setHeld] = useState<Record<string, boolean>>({});
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      {(list.data ?? []).map((item) => (
        <div key={item.id}>
          <Text weight="semibold">{item.filename}</Text>
          <div>
            <Muted>
              {formatBytes(item.size)} · {item.author} · {formatDateTime(item.created_at)}
            </Muted>
          </div>
          <div>
            <Mono>ID {item.id}</Mono>
          </div>
          <div>
            <Mono>SHA-256 {item.sha256}</Mono>
          </div>
          <Actions>
            <Link href={fileUrl('/evidence/' + item.id + '/download')}>Скачать</Link>
            <Checkbox
              label="Запрет автоудаления"
              checked={held[item.id] ?? item.legal_hold}
              onChange={async (_, data) => {
                const hold = Boolean(data.checked);
                // Show the choice at once; the server answer confirms it or puts the box back.
                setHeld((now) => ({ ...now, [item.id]: hold }));
                try {
                  await api('/evidence/' + item.id + '/hold', 'PATCH', {
                    legal_hold: hold,
                    reason: hold ? 'Сохранить на период расследования' : 'Расследование не требует дополнительного удержания',
                  });
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                }
                await list.reload();
                setHeld(({ [item.id]: _settled, ...rest }) => rest);
              }}
            />
          </Actions>
        </div>
      ))}
      {list.data && !list.data.length && <Muted>Доказательств пока нет.</Muted>}
      <form
        className={form}
        onSubmit={async (event) => {
          event.preventDefault();
          const target = event.currentTarget;
          try {
            await api('/incidents/' + incidentId + '/evidence', 'POST', new FormData(target));
            target.reset();
            await list.reload();
            notify('Доказательство добавлено и зашифровано', 'success');
          } catch (problem) {
            notify((problem as Error).message, 'error');
          }
        }}
      >
        <FileField label="Файл доказательства" name="file" required hint="До 1 МиБ. Загрузка и каждое скачивание записываются в аудит." />
        <div>
          <Button type="submit" icon={<ArrowUpload20Regular />}>
            Добавить доказательство
          </Button>
        </div>
      </form>
    </Stack>
  );
}

/** Incident card: context, related events, evidence, history and the next action. */
export function IncidentSheet({ incidentId, onClose, onChanged }: { incidentId: string; onClose: () => void; onChanged?: () => void }) {
  const form = useFormStyles();
  const { can, me, notify, refreshCounters } = useApp();
  const incident = useLoader<Row>(() => api('/incidents/' + incidentId), [incidentId]);
  const [busy, setBusy] = useState(false);
  const data = incident.data;
  return (
    <SideSheet title={data ? `${data.number} · ${data.title}` : 'Инцидент'} size="large" onClose={onClose}>
      <ErrorBar message={incident.error} onRetry={incident.reload} />
      {!data && !incident.error && <Busy />}
      {data && (
        <Stack>
          <Actions>
            <SeverityBadge value={data.severity} />
            <StatusBadge value={data.status} labels={incidentStatusLabel} tones={incidentStatusTone} />
          </Actions>
          <Note>Срабатывание правила требует проверки и не подтверждает утечку.</Note>
          <KeyValues
            items={[
              ['Устройство', data.hostname],
              ['Подразделение', data.department],
              ['Обнаружен', formatDateTime(data.created_at)],
              ['Обновлён', formatDateTime(data.updated_at)],
              ['Ответственный', data.assignee || 'Не назначен'],
              ['Итог расследования', data.resolution],
            ]}
          />
          <SectionTitle>Связанные события ({data.events.length})</SectionTitle>
          <Timeline
            items={data.events.map((event: Row) => ({
              key: event.id,
              title: eventTypeName(event.event_type),
              meta: `${formatDateTime(event.occurred_at)} · ${event.username || 'пользователь не определён'}`,
              body: (
                <Actions>
                  <Caption1>{eventSubject(event.details)}</Caption1>
                  <StatusBadge value={event.outcome} labels={outcomeLabel} tones={outcomeTone} />
                </Actions>
              ),
            }))}
          />
          {can('evidence') && (
            <>
              <SectionTitle>Защищённые доказательства</SectionTitle>
              <Evidence incidentId={data.id} />
            </>
          )}
          <SectionTitle>История расследования</SectionTitle>
          <Timeline
            items={data.history.map((step: Row, index: number) => ({
              key: String(index),
              title: incidentStatusLabel[step.status] ?? step.status,
              meta: `${formatDateTime(step.at)} · ${step.actor}${step.assignee ? ' · ответственный: ' + step.assignee : ''}`,
              body: (
                <>
                  <Caption1>{step.comment}</Caption1>
                  {step.resolution && <Caption1>Итог: {step.resolution}</Caption1>}
                </>
              ),
            }))}
          />
          {can('investigate') && (
            <>
              <SectionTitle>Добавить действие</SectionTitle>
              <form
                className={form}
                key={data.updated_at}
                onSubmit={async (event) => {
                  event.preventDefault();
                  setBusy(true);
                  try {
                    await api('/incidents/' + data.id + '/actions', 'POST', formValues(event.currentTarget));
                    await incident.reload();
                    onChanged?.();
                    refreshCounters();
                    notify('Действие записано', 'success');
                  } catch (problem) {
                    notify((problem as Error).message, 'error');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <FormGrid>
                  <Field label="Статус">
                    <Select name="status" defaultValue={data.status === 'new' ? 'assigned' : data.status}>
                      {statuses
                        .filter((status) => status !== 'new')
                        .map((status) => (
                          <option key={status} value={status}>
                            {incidentStatusLabel[status]}
                          </option>
                        ))}
                    </Select>
                  </Field>
                  <Field label="Ответственный">
                    <Input name="assignee" defaultValue={data.assignee || me.name} />
                  </Field>
                </FormGrid>
                <Field label="Комментарий" required>
                  <Textarea name="comment" required resize="vertical" placeholder="Что проверено и какие меры приняты" />
                </Field>
                <Field label="Итог расследования" hint="Обязателен для закрытия инцидента.">
                  <Input name="resolution" defaultValue={data.resolution} />
                </Field>
                <div>
                  <Button appearance="primary" type="submit" disabled={busy}>
                    Сохранить действие
                  </Button>
                </div>
              </form>
            </>
          )}
        </Stack>
      )}
    </SideSheet>
  );
}

export function IncidentsPage() {
  const { can } = useApp();
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [open, setOpen] = useState('');
  const q = useDebounced(search);
  const list = useLoader<Row[]>(() => api('/incidents' + query({ q, severity, status })), [q, severity, status], 60);
  return (
    <Page
      title="Инциденты"
      description="Срабатывания правил, требующие проверки, и ход расследований."
      actions={
        <>
          {can('export') && (
            <Button as="a" href={fileUrl('/reports/incidents.csv' + query({ severity, status }))} icon={<ArrowDownload20Regular />}>
              Экспорт CSV
            </Button>
          )}
          <Button icon={<ArrowSync20Regular />} onClick={list.reload}>
            Обновить
          </Button>
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        actions={
          <Filters>
            <Search placeholder="Номер или название" value={search} onChange={setSearch} />
            <Select aria-label="Критичность" value={severity} onChange={(_, data) => setSeverity(data.value)}>
              <option value="">Любая критичность</option>
              {Object.entries(severityLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
            <Select aria-label="Статус" value={status} onChange={(_, data) => setStatus(data.value)}>
              <option value="">Все статусы</option>
              {statuses.map((value) => (
                <option key={value} value={value}>
                  {incidentStatusLabel[value]}
                </option>
              ))}
            </Select>
          </Filters>
        }
        title="Все инциденты"
        count={list.data?.length}
      >
        <DataTable
          label="Инциденты"
          columns={incidentColumns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          loading={list.loading}
          empty={<EmptyState title="Инцидентов нет" hint="Они появятся, когда событие совпадёт с опубликованной политикой." />}
        />
      </Panel>
      {open && <IncidentSheet incidentId={open} onClose={() => setOpen('')} onChanged={list.reload} />}
    </Page>
  );
}
