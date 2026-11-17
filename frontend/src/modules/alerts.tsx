import { useEffect, useState } from 'react';
import { CaretRightOutlined } from '@ant-design/icons';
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
  FilterSelect,
  RefreshButton,
  Button,
  Field,
  Input,
  Tab,
  TabList,
} from '../components/ui';
import { IncidentSheet } from '../pages/IncidentsPage';
import { tr } from '../services/i18n';

const PAGE = 20;
const historyLabel: Record<string, string> = { opened: tr("Обнаружено"), reopened: tr("Появилось снова"), condition_cleared: tr("Условие исчезло"), acknowledged: tr("Принято в работу") };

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
            [tr("Причина"), alertKindLabel[alert.kind] ?? alert.kind],
            [tr("Наблюдается с"), formatDateTime(alert.first_seen)],
            [tr("Последняя проверка"), formatDateTime(alert.last_seen)],
            [tr("Эпизодов"), alert.episodes],
          ]}
        />
        {alert.incident_id && (
          <div>
            <Button onClick={() => setIncident(alert.incident_id)}>{tr("Открыть расследование")}</Button>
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
                notify(tr("Тревога принята в работу"), 'success');
                onChanged();
                onClose();
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            }}
          >
            <Field label={tr("Комментарий к тревоге")} required hint={tr("Принятие в работу не устраняет причину: тревога закроется сама, когда условие исчезнет.")}>
              <Input name="comment" minLength={5} required placeholder={tr("Кто и что будет проверять")} />
            </Field>
            <div>
              <Button appearance="primary" type="submit" disabled={busy}>
                
                {tr("Принять в работу")}
              </Button>
            </div>
          </form>
        )}
        <SectionTitle>{tr("История")}</SectionTitle>
        <Timeline
          items={(alert.history as Row[]).map((step, index) => ({
            key: String(index),
            title: historyLabel[step.action] ?? step.action,
            meta: `${formatDateTime(step.at)} · ${step.actor}`,
            body: step.comment && <Muted>{step.comment}</Muted>,
          }))}
        />
        <SectionTitle>{tr("Основание")}</SectionTitle>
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
    { key: 'title', title: tr("Тревога"), render: (a) => <Cell primary={a.title} secondary={alertKindLabel[a.kind] ?? a.kind} /> },
    { key: 'severity', title: tr("Важность"), render: (a) => <SeverityBadge value={a.severity} />, width: '130px' },
    { key: 'status', title: tr("Состояние"), render: (a) => <StatusBadge value={a.status} labels={alertStatusLabel} tones={alertStatusTone} />, width: '170px' },
    { key: 'since', title: tr("Наблюдается с"), render: (a) => formatDateTime(a.first_seen, true), width: '140px' },
    { key: 'episodes', title: tr("Эпизодов"), render: (a) => a.episodes, width: '100px' },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        title={tr("Тревоги")}
        count={list.data?.total}
        description={tr("Последняя проверка условий: {0}", list.data?.last_check ? formatDateTime(list.data.last_check) : 'ещё не выполнялась')}
        actions={
          <Filters>
            <FilterSelect aria-label={tr("Состояние тревоги")} value={status} onChange={(_, data) => setStatus(data.value)}>
              <option value="active">{tr("Все действующие")}</option>
              <option value="open">{tr("Новые")}</option>
              <option value="acknowledged">{tr("Принятые в работу")}</option>
              <option value="resolved">{tr("Условие исчезло")}</option>
              <option value="">{tr("Вся история")}</option>
            </FilterSelect>
            <FilterSelect aria-label={tr("Тип тревоги")} value={kind} onChange={(_, data) => setKind(data.value)}>
              <option value="">{tr("Все причины")}</option>
              {Object.entries(alertKindLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect aria-label={tr("Важность")} value={severity} onChange={(_, data) => setSeverity(data.value)}>
              <option value="">{tr("Любая важность")}</option>
              {Object.entries(severityLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </FilterSelect>
            <RefreshButton onClick={list.reload} />
            {can('settings') && (
              <Button
                appearance="primary"
                icon={<CaretRightOutlined />}
                onClick={async () => {
                  try {
                    await api('/operations/check', 'POST');
                    await list.reload();
                    notify(tr("Условия проверены"), 'success');
                  } catch (problem) {
                    notify((problem as Error).message, 'error');
                  }
                }}
              >
                
                {tr("Проверить сейчас")}
              </Button>
            )}
          </Filters>
        }
      >
        <DataTable
          label={tr("Оперативные тревоги")}
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row.id}
          onOpen={setOpen}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={<EmptyState title={tr("Тревог в выбранном состоянии нет")} hint={tr("Отсутствие тревог не является подтверждением полной защиты.")} />}
        />
      </Panel>
      {open && <AlertSheet alert={open} onClose={() => setOpen(null)} onChanged={list.reload} />}
    </Stack>
  );
}

const thresholds: Array<[string, string, number, number]> = [
  ['offline_seconds', tr("Нет связи с агентом, секунд"), 60, 86400],
  ['delivery_grace_seconds', tr("Ожидание применения политики, секунд"), 60, 86400],
  ['backup_max_hours', tr("Свежесть резервной копии, часов"), 1, 720],
  ['restore_max_days', tr("Свежесть проверки восстановления, дней"), 1, 365],
  ['critical_minutes', tr("Критический инцидент, минут"), 15, 10080],
  ['high_minutes', tr("Высокая критичность, минут"), 15, 43200],
  ['medium_minutes', tr("Средняя критичность, минут"), 15, 86400],
  ['low_minutes', tr("Низкая критичность, минут"), 15, 129600],
];

function Thresholds() {
  const form = useFormStyles();
  const { notify } = useApp();
  const config = useLoader<Row>(() => api('/operations/monitor-config'), []);
  return (
    <Panel title={tr("Пороги и целевые сроки")} description={tr("Срок расследования отсчитывается от создания инцидента до закрытия. Это внутренние цели, а не гарантия доступности.")}>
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
              notify(tr("Пороги сохранены, изменение записано в аудит"), 'success');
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
              
              {tr("Сохранить пороги")}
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
    { key: 'kind', title: tr("Операция"), render: (b) => (b.kind === 'backup' ? tr("Резервная копия") : tr("Проверка восстановления")) },
    { key: 'status', title: tr("Сообщено"), render: (b) => <ToneBadge tone={b.status === 'succeeded' ? 'success' : 'danger'}>{b.status === 'succeeded' ? tr("Успех") : tr("Ошибка")}</ToneBadge> },
    { key: 'at', title: tr("Когда"), render: (b) => formatDateTime(b.occurred_at), sort: (b) => b.occurred_at },
    { key: 'archive', title: tr("Архив"), render: (b) => <Cell primary={b.archive_name} secondary={formatBytes(b.size)} /> },
    { key: 'sha', title: 'SHA-256', render: (b) => <Mono>{String(b.sha256).slice(0, 16)}…</Mono> },
    { key: 'note', title: tr("Проверка"), render: (b) => b.verification || '—' },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>{tr("Служба резервирования передаёт только метаданные и контрольную сумму отдельным токеном. Сервер не получает архив и не проверяет восстановление сам.")}</Note>
      <Panel flush title={tr("Результаты резервирования")} count={list.data?.length}>
        <DataTable label={tr("Результаты резервирования")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Подтверждения от службы резервирования ещё не поступали")} />} />
      </Panel>
    </Stack>
  );
}

export function AlertsPage() {
  const { can } = useApp();
  const [tab, setTab] = useState('alerts');
  return (
    <Page title={tr("Оперативные тревоги")} description={tr("Сбои защиты: связь, доставка политик, сроки расследований, резервные копии. Это не утечки.")}>
      {can('settings') && (
        <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
          <Tab value="alerts">{tr("Тревоги")}</Tab>
          <Tab value="thresholds">{tr("Пороги и сроки")}</Tab>
          <Tab value="backups">{tr("Резервные копии")}</Tab>
        </TabList>
      )}
      {tab === 'alerts' && <AlertList />}
      {tab === 'thresholds' && <Thresholds />}
      {tab === 'backups' && <Backups />}
    </Page>
  );
}
