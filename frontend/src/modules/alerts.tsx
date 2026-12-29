import { Scene, Fact } from '../components/Scene';
import { useEffect, useState } from 'react';
import { Icon } from '../components/icons';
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
  Checkbox,
  Field,
  Input,
  Select,
  Tab,
  TabList,
} from '../components/ui';
import { IncidentSheet } from '../pages/IncidentsPage';
import { tr } from '../services/i18n';

const PAGE = 20;
const PROTECTION_ALERT = 'endpoint_protection_degraded';
const QUARANTINE_STORAGE_ALERT = 'quarantine_storage_low';
const historyLabel: Record<string, string> = { opened: tr("Обнаружено"), reopened: tr("Появилось снова"), condition_cleared: tr("Условие исчезло"), acknowledged: tr("Принято в работу") };
const protectionCheckLabel: Record<string, string> = {
  defender_realtime: tr("Защита Microsoft Defender в реальном времени"),
  defender_journal: tr("Журнал Microsoft Defender"),
  ransomware_watch: tr("Наблюдение за изменениями документов"),
};
const quarantineLimitLabel: Record<string, string> = {
  quota: tr("Лимит карантина"),
  disk: tr("Место на диске"),
};

function isBehavior(alert: Row): boolean {
  return alert.kind === 'behavior_anomaly' || alert.kind === 'gradual_export';
}

function alertTitle(alert: Row): string {
  if (isBehavior(alert)) return [alertKindLabel[alert.kind], alert.details?.username].filter(Boolean).join(' · ');
  if (alert.kind === PROTECTION_ALERT) {
    const check = protectionCheckLabel[alert.details?.protection_check];
    if (check && alert.details?.hostname) return `${check} · ${alert.details.hostname}`;
  }
  if (alert.kind === QUARANTINE_STORAGE_ALERT && alert.details?.hostname) {
    return `${alertKindLabel[QUARANTINE_STORAGE_ALERT]} · ${alert.details.hostname}`;
  }
  return alert.title;
}

const storageBytes = (value: unknown) => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? formatBytes(value) : '—';

function alertObservation(alert: Row): [string, string][] {
  const details = alert.details;
  if (alert.kind === PROTECTION_ALERT) {
    return [
      [tr("Компьютер"), details?.hostname || '—'],
      [tr("Нет подтверждения с"), formatDateTime(details?.missing_since)],
      [tr("Последнее подтверждение защиты"), formatDateTime(details?.last_confirmed_at)],
    ];
  }
  const since: [string, string] = [tr("Наблюдается с"), formatDateTime(alert.first_seen)];
  if (isBehavior(alert)) {
    return [
      [tr("Учётная запись"), details.username],
      [tr("Операций за 7 дней"), String(details.attempts)],
      [tr("Активных дней"), String(details.days)],
      [tr("Заблокировано"), String(details.blocked)],
      [tr("Задержано"), String(details.held)],
      since,
    ];
  }
  if (alert.kind === QUARANTINE_STORAGE_ALERT) {
    return [
      [tr("Компьютер"), details?.hostname || '—'],
      [tr("Свободно для карантина"), storageBytes(details?.available_bytes)],
      [tr("Занято / лимит карантина"), `${storageBytes(details?.used_bytes)} / ${storageBytes(details?.quota_bytes)}`],
      [tr("Свободно на диске"), storageBytes(details?.disk_free_bytes)],
      [tr("Резерв диска"), storageBytes(details?.disk_reserve_bytes)],
      [tr("Что ограничивает объём"), quarantineLimitLabel[details?.limiting_resource] ?? '—'],
      [tr("Последний отчёт агента"), formatDateTime(details?.reported_at)],
      since,
    ];
  }
  return [since];
}

function AlertSheet({ alert, onClose, onChanged }: { alert: Row; onClose: () => void; onChanged: () => void }) {
  const form = useFormStyles();
  const { can, navigate, notify } = useApp();
  const [incident, setIncident] = useState('');
  const [busy, setBusy] = useState(false);
  const hasDeviceDetails = alert.kind === PROTECTION_ALERT || alert.kind === QUARANTINE_STORAGE_ALERT;
  return (
    <SideSheet title={alertTitle(alert)} onClose={onClose}>
      <Stack>
        <Actions>
          <SeverityBadge value={alert.severity} />
          <StatusBadge value={alert.status} labels={alertStatusLabel} tones={alertStatusTone} />
        </Actions>
        <KeyValues
          items={[
            [tr("Причина"), alertKindLabel[alert.kind] ?? alert.kind],
            ...alertObservation(alert),
            [tr("Последняя проверка"), formatDateTime(alert.last_seen)],
            [tr("Эпизодов"), alert.episodes],
          ]}
        />
        {isBehavior(alert) && (
          <Actions>
            <Button onClick={() => navigate('behavior' + query({ q: alert.details.username, open: alert.details.username }))}>{tr("Анализ поведения")}</Button>
            <Button onClick={() => navigate('events' + query({ username: alert.details.username, since: alert.details.since, until: alert.details.until }))}>{tr("События за период")}</Button>
          </Actions>
        )}
        {hasDeviceDetails && alert.endpoint_id && can('read') && (
          <div>
            <Button onClick={() => navigate('endpoints?open=' + encodeURIComponent(alert.endpoint_id))}>{tr("Открыть карточку устройства")}</Button>
          </div>
        )}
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
        {!hasDeviceDetails && (
          <>
            <SectionTitle>{tr("Основание")}</SectionTitle>
            <Json value={alert.details} />
          </>
        )}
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
    { key: 'title', title: tr("Тревога"), render: (a) => <Cell primary={alertTitle(a)} secondary={alertKindLabel[a.kind] ?? a.kind} /> },
    { key: 'severity', title: tr("Важность"), render: (a) => <SeverityBadge value={a.severity} />, width: '168px' },
    { key: 'status', title: tr("Состояние"), render: (a) => <StatusBadge value={a.status} labels={alertStatusLabel} tones={alertStatusTone} />, width: '170px' },
    { key: 'since', title: tr("Наблюдается с"), render: (a) => formatDateTime(a.kind === PROTECTION_ALERT ? a.details?.missing_since ?? a.first_seen : a.first_seen, true), width: '140px' },
    { key: 'episodes', title: tr("Эпизодов"), render: (a) => a.episodes, width: '100px' },
  ];
  const first = list.data?.items?.[0];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Scene art={!first || first.kind === 'agent_offline' ? 'offline' : 'alerts'}>
        {first ? (
          <>
            <Fact icon="warning">{alertTitle(first)}</Fact>
            {first.details?.hostname && <Fact icon="desktop_windows">{first.details.hostname}</Fact>}
            <Fact icon="shield"><SeverityBadge value={first.severity} /></Fact>
            <Fact icon="history" label={tr("Наблюдается с")}>{formatDateTime(first.first_seen, true)}</Fact>
            <Fact icon="pulse" label={tr("Последняя проверка")}>{formatDateTime(first.last_seen)}</Fact>
            <Button onClick={() => setOpen(first)}>{tr("Тревога")} · {alertKindLabel[first.kind] ?? first.kind}</Button>
          </>
        ) : <Fact icon="notifications" label={tr("Тревоги")}>{list.data?.total ?? '—'}</Fact>}
      </Scene>
      <Panel
        flush
        title={tr("Тревоги")}
        count={list.data?.total}
        description={tr("Последняя проверка условий: {0}", list.data?.last_check ? formatDateTime(list.data.last_check) : tr("ещё не выполнялась"))}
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
                icon={<Icon name="play_arrow" />}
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
  ['incident_group_minutes', tr("Объединять события пользователя в один инцидент, минут"), 5, 10080],
  ['disk_free_percent', tr("Тревога, когда свободного места на диске меньше, %"), 1, 50],
  ['event_delay_seconds', tr("Тревога, когда события приходят с задержкой больше, секунд"), 60, 86400],
  ['volume_anomaly_factor', tr("Необычный объём: во столько раз больше обычного за день"), 2, 50],
  ['volume_anomaly_min_files', tr("Необычный объём: не меньше файлов за сутки (0 — не следить)"), 0, 100000],
];

const weekdays = [tr("Пн"), tr("Вт"), tr("Ср"), tr("Чт"), tr("Пт"), tr("Сб"), tr("Вс")];
const clockText = (minutes: number) => `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
const clockMinutes = (text: string) => {
  const [hours, minutes] = text.split(':').map(Number);
  return hours * 60 + (minutes || 0);
};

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
            const target = event.currentTarget;
            const values: Record<string, number> = Object.fromEntries(thresholds.map(([key]) => [key, Number((target.elements.namedItem(key) as HTMLInputElement).value)]));
            // DR-03: the working hours in which a silent agent counts.
            const data = new FormData(target);
            values.work_hours_enabled = data.get('work_hours_enabled') ? 1 : 0;
            values.work_day_start_minute = clockMinutes(String(data.get('work_start') || '09:00'));
            values.work_day_end_minute = clockMinutes(String(data.get('work_end') || '18:00'));
            values.work_days_mask = weekdays.reduce((mask, _, index) => (data.get('work_day_' + index) ? mask | (1 << index) : mask), 0);
            values.work_utc_offset_minutes = Number(data.get('work_offset') ?? 300);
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
          <SectionTitle>{tr("Рабочие часы")}</SectionTitle>
          <Checkbox name="work_hours_enabled" label={tr("Считать молчание агента только в рабочие часы")} defaultChecked={config.data.work_hours_enabled === 1} />
          <Muted>{tr("Компьютер, выключенный на ночь или выходные, не поднимает тревогу «Нет связи»: учитывается только время молчания, пришедшееся на рабочие часы.")}</Muted>
          <FormGrid>
            <Field label={tr("Начало рабочего дня")}>
              <Input name="work_start" type="time" defaultValue={clockText(config.data.work_day_start_minute)} />
            </Field>
            <Field label={tr("Конец рабочего дня")}>
              <Input name="work_end" type="time" defaultValue={clockText(config.data.work_day_end_minute)} />
            </Field>
            <Field label={tr("Часовой пояс")}>
              <Select name="work_offset" defaultValue={String(config.data.work_utc_offset_minutes)}>
                {[180, 240, 300, 360].map((offset) => (
                  <option key={offset} value={String(offset)}>
                    UTC+{offset / 60}
                  </option>
                ))}
              </Select>
            </Field>
          </FormGrid>
          <Actions>
            {weekdays.map((day, index) => (
              <Checkbox key={day} name={'work_day_' + index} label={day} defaultChecked={(config.data!.work_days_mask & (1 << index)) !== 0} />
            ))}
          </Actions>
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
