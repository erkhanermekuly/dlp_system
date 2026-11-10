import { useEffect, useState } from 'react';
import { Button, Field, Input, Select, Tab, TabList } from '@fluentui/react-components';
import { ArrowSync20Regular, Play20Regular } from '@fluentui/react-icons';
import { api, formValues, query, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { alertKindLabel, alertStatusLabel, alertStatusTone, formatBytes, formatDateTime, severityLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  Filters,
  FormGrid,
  Json,
  KeyValues,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  SectionTitle,
  SeverityBadge,
  SideSheet,
  Stack,
  StatusBadge,
  Timeline,
  ToneBadge,
  useFormStyles,
  type Column,
} from '../components/ui';
import { IncidentSheet } from '../pages/IncidentsPage';

const PAGE = 20;
const historyLabel: Record<string, string> = { opened: 'Обнаружено', reopened: 'Появилось снова', condition_cleared: 'Условие исчезло', acknowledged: 'Принято в работу' };

function AlertSheet({ alert, onClose, onChanged }: { alert: Row; onClose: () => void; onChanged: () => void }) {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const [incident, setIncident] = useState('');
  const [busy, setBusy] = useState(false);
  return (
    <SideSheet title={alert.title} onClose={onClose}>
      <Stack>
        <Actions>
          <SeverityBadge value={alert.severity} />
          <StatusBadge value={alert.status} labels={alertStatusLabel} tones={alertStatusTone} />
        </Actions>
        <KeyValues
          items={[
            ['Причина', alertKindLabel[alert.kind] ?? alert.kind],
            ['Наблюдается с', formatDateTime(alert.first_seen)],
            ['Последняя проверка', formatDateTime(alert.last_seen)],
            ['Эпизодов', alert.episodes],
          ]}
        />
        {alert.incident_id && (
          <div>
            <Button onClick={() => setIncident(alert.incident_id)}>Открыть расследование</Button>
          </div>
        )}
        {alert.status === 'open' && can('investigate') && (
          <form
            className={form}
            onSubmit={async (event) => {
              event.preventDefault();
              setBusy(true);
              try {
                await api('/operations/alerts/' + alert.id + '/acknowledge', 'POST', formValues(event.currentTarget));
                notify('Тревога принята в работу', 'success');
                onChanged();
                onClose();
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            }}
          >
            <Field label="Комментарий к тревоге" required hint="Принятие в работу не устраняет причину: тревога закроется сама, когда условие исчезнет.">
              <Input name="comment" minLength={5} required placeholder="Кто и что будет проверять" />
            </Field>
            <div>
              <Button appearance="primary" type="submit" disabled={busy}>
                Принять в работу
              </Button>
            </div>
          </form>
        )}
        <SectionTitle>История</SectionTitle>
        <Timeline
          items={(alert.history as Row[]).map((step, index) => ({
            key: String(index),
            title: historyLabel[step.action] ?? step.action,
            meta: `${formatDateTime(step.at)} · ${step.actor}`,
            body: step.comment && <Muted>{step.comment}</Muted>,
          }))}
        />
        <SectionTitle>Основание</SectionTitle>
        <Json value={alert.details} />
      </Stack>
      {incident && <IncidentSheet incidentId={incident} onClose={() => setIncident('')} />}
    </SideSheet>
  );
}

function AlertList() {
  const { can, notify } = useApp();
  const [status, setStatus] = useState('active');
  const [kind, setKind] = useState('');
  const [severity, setSeverity] = useState('');
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<Row | null>(null);
  useEffect(() => setOffset(0), [status, kind, severity]);
  const list = useLoader<Row>(() => api('/operations/alerts' + query({ status, kind, severity, offset, limit: PAGE })), [status, kind, severity, offset], 60);
  const columns: Column<Row>[] = [
    { key: 'title', title: 'Тревога', render: (a) => <Cell primary={a.title} secondary={alertKindLabel[a.kind] ?? a.kind} /> },
    { key: 'severity', title: 'Важность', render: (a) => <SeverityBadge value={a.severity} />, width: '130px' },
    { key: 'status', title: 'Состояние', render: (a) => <StatusBadge value={a.status} labels={alertStatusLabel} tones={alertStatusTone} />, width: '170px' },
    { key: 'since', title: 'Наблюдается с', render: (a) => formatDateTime(a.first_seen, true), width: '140px' },
    { key: 'episodes', title: 'Эпизодов', render: (a) => a.episodes, width: '100px' },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title="Тревоги"
        count={list.data?.total}
        description={`Последняя проверка условий: ${list.data?.last_check ? formatDateTime(list.data.last_check) : 'ещё не выполнялась'}`}
        actions={
          <Filters>
            <Select aria-label="Состояние тревоги" value={status} onChange={(_, data) => setStatus(data.value)}>
              <option value="active">Все действующие</option>
              <option value="open">Новые</option>
              <option value="acknowledged">Принятые в работу</option>
              <option value="resolved">Условие исчезло</option>
              <option value="">Вся история</option>
            </Select>
            <Select aria-label="Тип тревоги" value={kind} onChange={(_, data) => setKind(data.value)}>
              <option value="">Все причины</option>
              {Object.entries(alertKindLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
            <Select aria-label="Важность" value={severity} onChange={(_, data) => setSeverity(data.value)}>
              <option value="">Любая важность</option>
              {Object.entries(severityLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
            <Button icon={<ArrowSync20Regular />} onClick={list.reload}>
              Обновить
            </Button>
            {can('settings') && (
              <Button
                appearance="primary"
                icon={<Play20Regular />}
                onClick={async () => {
                  try {
                    await api('/operations/check', 'POST');
                    await list.reload();
                    notify('Условия проверены', 'success');
                  } catch (problem) {
                    notify((problem as Error).message, 'error');
                  }
                }}
              >
                Проверить сейчас
              </Button>
            )}
          </Filters>
        }
      >
        <DataTable
          label="Оперативные тревоги"
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row.id}
          onOpen={setOpen}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={<EmptyState title="Тревог в выбранном состоянии нет" hint="Отсутствие тревог не является подтверждением полной защиты." />}
        />
      </Panel>
      {open && <AlertSheet alert={open} onClose={() => setOpen(null)} onChanged={list.reload} />}
    </Stack>
  );
}

const thresholds: Array<[string, string, number, number]> = [
  ['offline_seconds', 'Нет связи с агентом, секунд', 60, 86400],
  ['delivery_grace_seconds', 'Ожидание применения политики, секунд', 60, 86400],
  ['backup_max_hours', 'Свежесть резервной копии, часов', 1, 720],
  ['restore_max_days', 'Свежесть проверки восстановления, дней', 1, 365],
  ['critical_minutes', 'Критический инцидент, минут', 15, 10080],
  ['high_minutes', 'Высокая критичность, минут', 15, 43200],
  ['medium_minutes', 'Средняя критичность, минут', 15, 86400],
  ['low_minutes', 'Низкая критичность, минут', 15, 129600],
];

function Thresholds() {
  const form = useFormStyles();
  const { notify } = useApp();
  const config = useLoader<Row>(() => api('/operations/monitor-config'), []);
  return (
    <Panel title="Пороги и целевые сроки" description="Срок расследования отсчитывается от создания инцидента до закрытия. Это внутренние цели, а не гарантия доступности.">
      <ErrorBar message={config.error} onRetry={config.reload} />
      {config.data && (
        <form
          className={form}
          key={JSON.stringify(config.data)}
          onSubmit={async (event) => {
            event.preventDefault();
            const values = Object.fromEntries(Object.entries(formValues(event.currentTarget)).map(([key, value]) => [key, Number(value)]));
            try {
              await api('/operations/monitor-config', 'PUT', values);
              await config.reload();
              notify('Пороги сохранены, изменение записано в аудит', 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            }
          }}
        >
          <FormGrid>
            {thresholds.map(([key, label, min, max]) => (
              <Field key={key} label={label}>
                <Input name={key} type="number" min={min} max={max} required defaultValue={String(config.data![key])} />
              </Field>
            ))}
          </FormGrid>
          <div>
            <Button appearance="primary" type="submit">
              Сохранить пороги
            </Button>
          </div>
        </form>
      )}
    </Panel>
  );
}

function Backups() {
  const list = useLoader<Row[]>(() => api('/operations/backups'), []);
  const columns: Column<Row>[] = [
    { key: 'kind', title: 'Операция', render: (b) => (b.kind === 'backup' ? 'Резервная копия' : 'Проверка восстановления') },
    { key: 'status', title: 'Сообщено', render: (b) => <ToneBadge tone={b.status === 'succeeded' ? 'success' : 'danger'}>{b.status === 'succeeded' ? 'Успех' : 'Ошибка'}</ToneBadge> },
    { key: 'at', title: 'Когда', render: (b) => formatDateTime(b.occurred_at), sort: (b) => b.occurred_at },
    { key: 'archive', title: 'Архив', render: (b) => <Cell primary={b.archive_name} secondary={formatBytes(b.size)} /> },
    { key: 'sha', title: 'SHA-256', render: (b) => <Mono>{String(b.sha256).slice(0, 16)}…</Mono> },
    { key: 'note', title: 'Проверка', render: (b) => b.verification || '—' },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>Служба резервирования передаёт только метаданные и контрольную сумму отдельным токеном. Сервер не получает архив и не проверяет восстановление сам.</Note>
      <Panel flush title="Результаты резервирования" count={list.data?.length}>
        <DataTable label="Результаты резервирования" columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title="Подтверждения от службы резервирования ещё не поступали" />} />
      </Panel>
    </Stack>
  );
}

export function AlertsPage() {
  const { can } = useApp();
  const [tab, setTab] = useState('alerts');
  return (
    <Page title="Оперативные тревоги" description="Сбои защиты: связь, доставка политик, сроки расследований, резервные копии. Это не утечки.">
      {can('settings') && (
        <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
          <Tab value="alerts">Тревоги</Tab>
          <Tab value="thresholds">Пороги и сроки</Tab>
          <Tab value="backups">Резервные копии</Tab>
        </TabList>
      )}
      {tab === 'alerts' && <AlertList />}
      {tab === 'thresholds' && <Thresholds />}
      {tab === 'backups' && <Backups />}
    </Page>
  );
}
