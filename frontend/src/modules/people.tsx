import { Scene, Fact } from '../components/Scene';
import { useEffect, useRef, useState } from 'react';
import { Icon } from '../components/icons';
import { api, query, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader } from '../services/hooks';
import {
  channelLabel,
  eventSubject,
  eventTypeName,
  formatDateTime,
  formatNumber,
  incidentStatusLabel,
  incidentStatusTone,
  relativeTime,
  severityLabel,
  type Tone,
} from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Busy,
  Button,
  Caption1,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  EventOutcomeBadge,
  Filters,
  FilterSelect,
  KeyValues,
  MiniBars,
  Muted,
  Note,
  Page,
  Panel,
  RefreshButton,
  Search,
  SectionTitle,
  SeverityBadge,
  SideSheet,
  Stack,
  StatusBadge,
  Timeline,
  ToneBadge,
  ViewCards,
  rowStep,
  type Column,
  type SheetStepper,
} from '../components/ui';
import { tr } from '../services/i18n';

const PAGE = 50;

/** The levels of risk, the highest first. «none»: nothing of the person matched a rule in the period. */
export const riskLabel: Record<string, string> = {
  critical: tr("Критический"),
  high: tr("Высокий"),
  medium: tr("Средний"),
  low: tr("Низкий"),
  none: tr("Нет нарушений"),
};
const riskTone: Record<string, Tone> = { critical: 'danger', high: 'severe', medium: 'warning', low: 'informative', none: 'subtle' };
const severities = ['critical', 'high', 'medium', 'low'];

function Risk({ person }: { person: Row }) {
  return <ToneBadge tone={riskTone[person.level] ?? 'subtle'}>{riskLabel[person.level] ?? person.level}</ToneBadge>;
}

/** Where the person works: the computer with most of their events, how many more there are, and the departments. */
function workplace(person: Row): string {
  const first = person.computers[0]?.hostname;
  const computers = first ? (person.computers.length > 1 ? tr("{0} и ещё {1}", first, person.computers.length - 1) : first) : '';
  return [computers, person.departments.join(', ')].filter(Boolean).join(' · ');
}

// Five columns: the list reads without scrolling sideways in a window of a laptop.
const columns: Column<Row>[] = [
  { key: 'account', title: tr("Сотрудник"), render: (p) => <Cell primary={p.account} secondary={workplace(p)} />, sort: (p) => p.account },
  { key: 'level', title: tr("Уровень риска"), render: (p) => <Cell plain primary={<Risk person={p} />} secondary={p.score ? tr("Баллов: {0}", formatNumber(p.score)) : ''} />, sort: (p) => -p.score, width: '160px' },
  {
    key: 'matches',
    title: tr("Срабатывания"),
    render: (p) => <Cell plain primary={formatNumber(p.matches)} secondary={p.blocked ? tr("отказано: {0}", formatNumber(p.blocked)) : tr("Событий: {0}", formatNumber(p.events))} />,
    sort: (p) => p.matches,
    width: '150px',
  },
  {
    key: 'incidents',
    title: tr("Инциденты"),
    render: (p) => (
      <Cell
        plain
        primary={formatNumber(p.incidents)}
        secondary={[p.incidents_open ? tr("открытых: {0}", p.incidents_open) : '', p.incidents_confirmed ? tr("подтверждённых: {0}", p.incidents_confirmed) : ''].filter(Boolean).join(', ')}
      />
    ),
    sort: (p) => p.incidents,
    width: '170px',
  },
  { key: 'last', title: tr("Последнее событие"), render: (p) => relativeTime(p.last_event_at), sort: (p) => p.last_event_at, width: '150px' },
];

/** The card of a person: the level with every number it is made of, then what the numbers are about. */
function PersonSheet({ account, days, onClose, step }: { account: string; days: number; onClose: () => void; step?: SheetStepper }) {
  const { navigate } = useApp();
  const card = useLoader<Row>(() => api('/people/' + encodeURIComponent(account) + query({ days })), [account, days]);
  const data = card.data;
  const person: Row | undefined = data?.person;
  const model: Row | undefined = data?.model;
  return (
    <SideSheet size="large" title={account} onClose={onClose} step={step}>
      <ErrorBar message={card.error} onRetry={card.reload} />
      {!data && !card.error && <Busy />}
      {data && person && model && (
        <Stack>
          <Actions>
            <Risk person={person} />
            {person.privileged && <ToneBadge tone="important">{tr("Привилегированная учётная запись")}</ToneBadge>}
            {person.watched && <ToneBadge tone="brand">{tr("Под особым контролем")}</ToneBadge>}
          </Actions>
          {data.restricted && <Note intent="warning">{tr("Обработка данных этого человека ограничена по его запросу: показано только то, что относится к открытым инцидентам.")}</Note>}
          <Scene art="employee">
            <Fact icon="person">{account}</Fact>
            <Fact icon="desktop_windows">{workplace(person) || '—'}</Fact>
            <Fact icon="history">{tr("За {0} дн.", data.days)}</Fact>
            <Fact icon="bolt" label={tr("События")}>{formatNumber(person.events)}</Fact>
            <Fact icon="warning" label={tr("Инциденты")}>{formatNumber(person.incidents)}</Fact>
            <Actions>
              <Button icon={<Icon name="bolt" />} onClick={() => navigate('events?username=' + encodeURIComponent(account))}>
                {tr("События сотрудника")}
              </Button>
              {!data.restricted && (
                <Button icon={<Icon name="pulse" />} onClick={() => navigate('behavior' + query({ q: account, open: account }))}>
                  {tr("Анализ поведения")}
                </Button>
              )}
            </Actions>
          </Scene>

          <SectionTitle>{tr("Из чего сложился уровень")}</SectionTitle>
          <Muted>{tr("Уровень считается за период по срабатываниям правил и инцидентам. Это подсказка, на кого посмотреть первым, а не вывод о нарушении.")}</Muted>
          <KeyValues
            items={[
              ...severities
                .filter((severity) => person.matches_by_severity[severity])
                .map((severity): [string, string] => [
                  tr("Срабатывания: {0}", severityLabel[severity] ?? severity),
                  tr("{0} × {1} = {2}", formatNumber(person.matches_by_severity[severity]), model.match_points[severity], formatNumber(person.matches_by_severity[severity] * model.match_points[severity])),
                ]),
              [tr("Срабатывания, в счёт идёт не более {0}", model.match_cap), tr("Баллов: {0}", formatNumber(person.score_matches))],
              [tr("Открытые инциденты"), tr("{0} × {1} = {2}", person.incidents_open, model.incident_open, person.incidents_open * model.incident_open)],
              [tr("Подтверждённые инциденты"), tr("{0} × {1} = {2}", person.incidents_confirmed, model.incident_confirmed, person.incidents_confirmed * model.incident_confirmed)],
              [tr("Итого"), tr("Баллов: {0}", formatNumber(person.score))],
            ]}
          />
          <Muted>
            {tr("Уровни: низкий — от {0}, средний — от {1}, высокий — от {2}, критический — от {3} баллов.", model.level_from.low, model.level_from.medium, model.level_from.high, model.level_from.critical)}
          </Muted>

          <SectionTitle>{tr("За {0} дн.", data.days)}</SectionTitle>
          <KeyValues
            items={[
              [tr("Событий"), formatNumber(person.events)],
              [tr("Срабатываний правил"), formatNumber(person.matches)],
              [tr("Отказано"), formatNumber(person.blocked)],
              [tr("Последнее событие"), formatDateTime(person.last_event_at)],
              [tr("Компьютеры"), person.computers.map((computer: Row) => `${computer.hostname || '—'} (${formatNumber(computer.events)})`).join(', ') || '—'],
              [tr("Подразделения"), person.departments.join(', ') || '—'],
              [tr("Срабатывания за последние 12 дней"), <MiniBars key="days" values={data.trend.map((day: Row) => day.matches)} />],
            ]}
          />

          {data.channels.length > 0 && (
            <>
              <SectionTitle>{tr("По каналам")}</SectionTitle>
              <KeyValues
                items={data.channels.map((entry: Row): [string, string] => [
                  channelLabel[entry.channel] ?? entry.channel,
                  tr("срабатываний {0} из {1} событий", formatNumber(entry.matches), formatNumber(entry.events)),
                ])}
              />
            </>
          )}

          {data.policies.length > 0 && (
            <>
              <SectionTitle>{tr("Сработавшие политики")}</SectionTitle>
              <KeyValues items={data.policies.map((policy: Row): [string, string] => [policy.name || tr("Политика удалена"), formatNumber(policy.matches)])} />
            </>
          )}

          <SectionTitle>{tr("Инциденты")}</SectionTitle>
          {data.incidents.length ? (
            <Timeline
              items={data.incidents.map((incident: Row) => ({
                key: incident.id,
                title: `${incident.number} · ${incident.title}`,
                meta: `${formatDateTime(incident.created_at)} · ${incident.hostname}`,
                body: (
                  <Actions>
                    <SeverityBadge value={incident.severity} />
                    <StatusBadge value={incident.status} labels={incidentStatusLabel} tones={incidentStatusTone} />
                    <Button size="small" appearance="subtle" onClick={() => navigate('incidents?open=' + incident.id)}>
                      {tr("Открыть инцидент")}
                    </Button>
                  </Actions>
                ),
              }))}
            />
          ) : (
            <Muted>{tr("Инцидентов за период нет.")}</Muted>
          )}

          <SectionTitle>{tr("Последние срабатывания")}</SectionTitle>
          {data.events.length ? (
            <Timeline
              items={data.events.map((event: Row) => ({
                key: event.id,
                title: eventTypeName(event.event_type),
                meta: `${formatDateTime(event.occurred_at)} · ${event.hostname}`,
                body: (
                  <Actions>
                    <Caption1>{eventSubject(event.details, event.event_type)}</Caption1>
                    <EventOutcomeBadge event={event} />
                  </Actions>
                ),
              }))}
            />
          ) : (
            <Muted>{tr("Срабатываний правил за период нет.")}</Muted>
          )}
        </Stack>
      )}
    </SideSheet>
  );
}

const periods = [7, 30, 90, 365];

export function PeoplePage() {
  const [params] = useState(routeParams);
  const [search, setSearch] = useState(params.get('q') ?? '');
  const [level, setLevel] = useState(params.get('level') ?? '');
  const [department, setDepartment] = useState('');
  const [days, setDays] = useState(30);
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState(params.get('open') ?? '');
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  useEffect(() => setOffset(0), [q, level, department, days]);
  const list = useLoader<Row>(() => api('/people' + query({ q, level, department, days, offset, limit: PAGE })), [q, level, department, days, offset], 60);
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const counts: Row = list.data?.counts ?? {};
  const rows: Row[] = list.data?.items ?? [];
  return (
    <Page
      title={tr("Сотрудники")}
      description={tr("Люди, которых называют события: срабатывания правил, инциденты и уровень риска за период.")}
      actions={<RefreshButton onClick={list.reload} />}
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Scene art="employee">
        <ViewCards
          label={tr("Уровень риска")}
          value={level}
          onChange={setLevel}
          options={[
            { value: 'critical', label: riskLabel.critical, count: counts.critical, hint: tr("Смотреть первыми") },
            { value: 'high', label: riskLabel.high, count: counts.high, hint: tr("Требуют внимания") },
            { value: 'medium', label: riskLabel.medium, count: counts.medium, hint: tr("Есть срабатывания") },
            { value: 'low', label: riskLabel.low, count: counts.low, hint: tr("Единичные случаи") },
            { value: '', label: tr("Все"), count: counts.all, hint: tr("Включая без нарушений") },
          ]}
        />
      </Scene>
      <Panel
        flush
        lead={
          <Filters>
            <Search placeholder={tr("Учётная запись или компьютер")} value={search} onChange={setSearch} />
            <FilterSelect aria-label={tr("Период")} prefix={tr("Период")} value={String(days)} onChange={(_, data) => setDays(Number(data.value) || 30)} emphasize={false}>
              {periods.map((value) => (
                <option key={value} value={String(value)}>
                  {tr("{0} дн.", value)}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect aria-label={tr("Подразделение")} prefix={tr("Подразделение")} idle={tr("Подразделение: все")} searchable value={department} onChange={(_, data) => setDepartment(data.value)}>
              <option value="">{tr("Все подразделения")}</option>
              {(departments.data ?? []).map((item) => (
                <option key={item.id} value={item.name}>
                  {item.name}
                </option>
              ))}
            </FilterSelect>
          </Filters>
        }
      >
        <DataTable
          label={tr("Сотрудники")}
          columns={columns}
          rows={rows}
          rowKey={(row) => row.account}
          onOpen={(row) => setOpen(row.account)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={
            <EmptyState
              title={counts.all ? tr("На этом уровне никого нет") : tr("Событий с пользователями за период нет")}
              hint={counts.all ? tr("Выберите другой уровень или измените фильтры.") : tr("Сотрудники появятся здесь, когда агенты пришлют события с именем пользователя.")}
            />
          }
        />
      </Panel>
      {open && <PersonSheet account={open} days={days} onClose={() => setOpen('')} step={() => rowStep(order.current, (row) => row.account === open, (row) => setOpen(row.account))} />}
    </Page>
  );
}
