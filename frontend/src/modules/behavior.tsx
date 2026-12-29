import { ActivityWaves } from '../components/GlassCharts';
import { useEffect, useState } from 'react';
import { useApp } from '../components/app-context';
import {
  Actions, Button, Cell, DataTable, EmptyState, ErrorBar, Filters, KeyValues, MiniBars, Muted, Note, Page,
  Panel, RefreshButton, Search, SectionTitle, SideSheet, Stack, ToneBadge, ViewCards, type Column,
} from '../components/ui';
import { api, query } from '../services/api';
import { routeParams, useDebounced, useLoader } from '../services/hooks';
import { tr } from '../services/i18n';
import { formatNumber } from '../services/labels';

const PAGE = 50;
const channelNames: Record<string, string> = {
  usb: 'USB', cloud: tr("Облачная папка"), web: tr("Браузер"), email: tr("Почтовое вложение"),
};
type Counts = Record<string, number>;
interface Period {
  attempts: number;
  blocked: number;
  held: number;
  matched: number;
  night: number;
  channels: Counts | null;
  days: Counts | null;
}
interface Profile {
  account: string;
  history: Period;
  recent: Period;
  by_date: Record<string, Counts>;
  peak: number;
  peak_limit: number;
  ready: boolean;
  anomaly: boolean;
  unusual_night: boolean;
  new_channels: string[];
  gradual: boolean;
  capped: number;
}
interface Report {
  items: Profile[];
  counts: Counts;
  total: number;
  since: string;
  until: string;
  zone: string;
  calendar: string[];
  rules: Counts;
}

function channelSummary(counts: Counts | null) {
  return Object.entries(counts ?? {}).map(([key, count]) => (channelNames[key] ?? key) + ' × ' + formatNumber(count)).join(' · ');
}

function Signals({ person }: { person: Profile }) {
  return (
    <Actions>
      {person.gradual && <ToneBadge tone="severe">{tr("Постепенная выгрузка")}</ToneBadge>}
      {person.anomaly && <ToneBadge tone="warning">{tr("Аномалия")}</ToneBadge>}
      {!person.ready && <ToneBadge tone="subtle">{tr("Мало истории")}</ToneBadge>}
      {person.ready && !person.gradual && !person.anomaly && <Muted>{tr("Без отклонений")}</Muted>}
    </Actions>
  );
}

function ProfileSheet({ person, report, close }: { person: Profile; report: Report; close: () => void }) {
  const { navigate } = useApp();
  const { rules, calendar, zone } = report;
  const { recent, history, account } = person;
  const pastDays = Object.keys(history.days ?? {}).length;
  return (
    <SideSheet title={account} onClose={close}>
      <Stack>
        <Signals person={person} />
        <Actions>
          <Button appearance="primary" onClick={() => navigate('events' + query({ username: account, since: report.since, until: report.until }))}>
            {tr("События за период")}
          </Button>
          <Button onClick={() => navigate('people' + query({ open: account }))}>{tr("Карточка сотрудника")}</Button>
        </Actions>
        <SectionTitle>{tr("Операции за 7 дней")}</SectionTitle>
        <KeyValues items={[
          [tr("Каналы"), channelSummary(recent.channels)],
          [tr("Всего операций"), formatNumber(recent.attempts)],
          [tr("Сработало правило"), formatNumber(recent.matched)],
          [tr("Заблокировано"), formatNumber(recent.blocked)],
          [tr("Задержано"), formatNumber(recent.held)],
        ]} />
        <SectionTitle>{tr("По дням · {0}", zone)}</SectionTitle>
        <KeyValues items={calendar.map((date) => [date, channelSummary(person.by_date[date]) || '—'])} />
        <Note intent={person.gradual ? 'warning' : 'info'}>
          {tr("За день учитывается до {0} операций. За неделю учтено {1} при пороге {2}. Нужны минимум 3 дня и 2 канала.", rules.daily_cap, person.capped, rules.gradual_threshold)}
        </Note>
        <SectionTitle>{tr("Сравнение с предыдущими 28 днями")}</SectionTitle>
        <KeyValues items={[
          [tr("Активных дней"), pastDays],
          [tr("Всего операций"), formatNumber(history.attempts)],
          [tr("Каналы"), channelSummary(history.channels)],
          [tr("Ночью с 22 до 6"), formatNumber(history.night)],
        ]} />
        {!person.ready ? (
          <Muted>{tr("Для сравнения нужно минимум {0} активных дней и {1} операций за предыдущие 28 дней.", rules.history_days, rules.history_events)}</Muted>
        ) : (
          <>
            <KeyValues items={[
              [tr("Пик за день / порог"), formatNumber(person.peak) + ' / ' + formatNumber(person.peak_limit)],
              [tr("Новые каналы"), person.new_channels.map((key) => channelNames[key]).join(', ') || '—'],
              [tr("Ночных операций за неделю"), formatNumber(recent.night)],
            ]} />
            {person.peak >= person.peak_limit && <Note intent="warning">{tr("Превышен привычный дневной объём.")}</Note>}
            {person.unusual_night && <Note intent="warning">{tr("Раньше ночных операций не было.")}</Note>}
            <Muted>{tr("Новый канал или непривычное ночное время учитываются от {0} операций за неделю.", rules.unusual_attempts)}</Muted>
          </>
        )}
      </Stack>
    </SideSheet>
  );
}

export function BehaviorPage() {
  const [params] = useState(routeParams);
  const [view, setView] = useState(params.get('view') || 'all');
  const [search, setSearch] = useState(params.get('q') || '');
  const [open, setOpen] = useState(params.get('open') || '');
  const [offset, setOffset] = useState(0);
  const q = useDebounced(search);
  useEffect(() => setOffset(0), [q, view]);
  const list = useLoader<Report>(
    (signal) => api('/operations/behavior' + query({ view, q, offset, limit: PAGE }), 'GET', undefined, { signal }),
    [view, q, offset], 90,
  );
  const report = list.data;
  const counts = report?.counts;
  const rows = report?.items ?? [];
  const selected = rows.find((item) => item.account === open);
  const focus = selected ?? rows[0];
  const columns: Column<Profile>[] = [
    { key: 'account', title: tr("Учётная запись"), render: (p) => <Cell primary={p.account} truncate /> },
    { key: 'signals', title: tr("Сигналы"), render: (p) => <Signals person={p} /> },
    { key: 'attempts', title: tr("Операций за 7 дней"), render: (p) => (
      <Actions>
        {formatNumber(p.recent.attempts)}
        <MiniBars values={(report?.calendar ?? []).map((date) => p.recent.days?.[date] ?? 0)} />
      </Actions>
    ) },
    { key: 'channels', title: tr("Каналы"), render: (p) => channelSummary(p.recent.channels) },
    { key: 'blocks', title: tr("Заблокировано"), render: (p) => formatNumber(p.recent.blocked) },
  ];
  return (
    <Page title={tr("Анализ поведения")} actions={<RefreshButton onClick={list.reload} />}
      description={tr("Отклонения от привычной активности и возможная постепенная выгрузка по нескольким каналам.")}>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <div className="scene-split">
        {report ? (
          <div className="behavior-plot">
            {focus ? <button type="button" onClick={() => setOpen(focus.account)}>{focus.account} · {tr("Операции за 7 дней")}</button> : tr("Подходящих операций нет")}
            <ActivityWaves calendar={report.calendar} series={Object.entries(channelNames).map(([key, label]) => ({
              label, values: report.calendar.map(date => focus?.by_date[date]?.[key] ?? 0),
            }))} />
          </div>
        ) : <div />}
        <div className="scene-info">
          <ViewCards label={tr("Сигналы")} value={view} onChange={setView} options={[
            { value: 'all', label: tr("Все сотрудники"), count: counts?.all, hint: tr("С операциями за неделю") },
            { value: 'gradual', label: tr("Постепенная выгрузка"), count: counts?.gradual, hint: tr("Несколько дней и каналов") },
            { value: 'anomaly', label: tr("Аномалии UEBA"), count: counts?.anomaly, hint: tr("Время, канал или объём") },
            { value: 'learning', label: tr("Мало истории"), count: counts?.learning, hint: tr("Профиль ещё формируется") },
          ]} />
        </div>
      </div>
      <Panel flush title={tr("Активность сотрудников")} count={report?.total}
        lead={<Filters>
          <Search value={search} onChange={setSearch} placeholder={tr("Поиск по учётной записи")} />
          {report && <Muted>{report.calendar[0]} — {report.calendar[6]} · {report.zone}</Muted>}
        </Filters>}>
        <DataTable label={tr("Активность сотрудников")} columns={columns} rows={rows} rowKey={(row) => row.account}
          onOpen={(row) => setOpen(row.account)} activeKey={open} loading={list.loading}
          pageSize={PAGE} total={report?.total} offset={offset} onOffset={setOffset}
          empty={<EmptyState title={tr("Подходящих операций нет")} hint={tr("Проверьте фильтр и наличие событий за последние 7 дней.")} />} />
      </Panel>
      <Muted>{tr("Учитываются зарегистрированные попытки, включая заблокированные и задержанные. Сигнал требует проверки и сам по себе не подтверждает утечку.")}</Muted>
      {report && selected && <ProfileSheet person={selected} report={report} close={() => setOpen('')} />}
    </Page>
  );
}
