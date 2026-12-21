import { useEffect, useState } from 'react';
import { api, query } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { channelLabel, formatDateTime, policyChannels, policyDeliveryLabel, type Tone } from '../services/labels';
import { Cell, DataTable, type Column, EmptyState, ErrorBar, Filters, FilterSelect, KeyValues, Muted, Note, Panel, Search, SideSheet, Stack, ToneBadge } from '../components/ui';
import { tr } from '../services/i18n';
import './coverage-map.css';

const stateLabels = {
  missing: { label: tr("Нет контроля"), short: tr("Нет"), tone: 'danger' },
  partial: { label: tr("Частичное покрытие"), short: tr("Часть"), tone: 'warning' },
  confirmed: { label: tr("Контроль подтверждён"), short: tr("Есть"), tone: 'success' },
  offline: { label: tr("Без связи"), short: tr("Офлайн"), tone: 'subtle' },
  disabled: { label: tr("Агент выключен"), short: tr("Выкл."), tone: 'subtle' },
  external: { label: tr("Внешний источник"), short: tr("Вне ПК"), tone: 'informative' },
  idle: { label: tr("Браузеры закрыты"), short: tr("Простой"), tone: 'subtle' },
  unassigned: { label: tr("Нет назначений"), short: '—', tone: 'subtle' },
} satisfies Record<string, { label: string; short: string; tone: Tone }>;

const channelTitles: Record<string, string> = {
  usb: 'USB', file: tr("Файлы"), web: tr("Веб"), download: tr("Загрузки"), email: tr("Почта"),
  print: tr("Печать"), app: tr("Программы"), screen: tr("Снимки"), clipboard: tr("Буфер"),
};

const reasonLabels: Record<string, string> = {
  ...policyDeliveryLabel,
  no_browser_extension: tr("Расширение не подтвердило правило во всех браузерах"),
  integration: tr("Для компьютера настроен сбор журналов"),
  mail_gateway: tr("Правило действует на почтовом шлюзе"),
  no_source: tr("Нет подходящего шлюза или источника журналов"),
  usb_test: tr("Для этой ОС и версии агента нужно испытание USB"),
  print_unverified: tr("Агент не сообщает о доступности журнала печати"),
  observer_missing: tr("Агент не подтвердил нужные функции наблюдения"),
  browser_unreported: tr("Нет данных по отдельным браузерам"),
  browser_incomplete: tr("Есть браузеры без подтверждения расширения"),
  no_browser: tr("Поддерживаемые браузеры не запущены"),
};

const extensionLabels: Record<string, {label: string; tone: Tone}> = {
  active: { label: tr("На связи"), tone: 'success' },
  waiting: { label: tr("Ждём ответа"), tone: 'warning' },
  missing: { label: tr("Нет ответа"), tone: 'danger' },
  unknown: { label: tr("Нет данных"), tone: 'subtle' },
};
const browserNames: Record<string, string> = {
  'chrome.exe': 'Google Chrome', 'msedge.exe': 'Microsoft Edge', 'brave.exe': 'Brave',
  'opera.exe': 'Opera', 'vivaldi.exe': 'Vivaldi', 'browser.exe': tr("Яндекс Браузер"),
};

interface Extension {
  browser: string;
  version?: string;
  status: string;
  last_seen_at?: string;
}

interface Coverage {
  state: keyof typeof stateLabels;
  assigned: number;
  acknowledged: number;
  reasons?: string[];
}

interface Device {
  id: string;
  hostname: string;
  department: string;
  agent_version: string;
  enabled: boolean;
  reachable: boolean;
  last_seen: string;
  channels: Record<string, Coverage>;
  browser_extensions: Extension[] | null;
}

interface Result {
  total: number;
  items: Device[];
  generated_at: string;
  offline_seconds: number;
}

function receiptCount(channel: string, cell: Coverage) {
  return channel === 'email' || !cell.assigned || ['offline', 'disabled'].includes(cell.state)
    ? '—' : tr("{0} из {1}", cell.acknowledged, cell.assigned);
}

function reasons(cell: Coverage) {
  return cell.reasons?.map((code) => reasonLabels[code] ?? code).join(' · ') || '—';
}

function badge(cell: Coverage) {
  const entry = stateLabels[cell.state];
  return <ToneBadge tone={entry.tone}>{entry.label}</ToneBadge>;
}

function matrixCell(device: Device, channel: string) {
  const cell = device.channels[channel];
  const entry = stateLabels[cell.state];
  const title = [channelLabel[channel], entry.label, reasons(cell)].filter((value) => value !== '—').join(' · ');
  return (
    <span title={title} aria-label={title}>
      {cell.state === 'unassigned' ? <Muted>—</Muted> : <ToneBadge tone={entry.tone}>{entry.short}</ToneBadge>}
    </span>
  );
}

function CoverageDetails({ device, onClose }: {device: Device; onClose: () => void}) {
  const status = !device.enabled ? stateLabels.disabled.label : device.reachable ? tr("На связи") : tr("Без связи");
  const browsers = device.browser_extensions;
  return (
    <SideSheet title={device.hostname} onClose={onClose} size="large">
      <Stack>
        <KeyValues items={[
          [tr("Подразделение"), device.department],
          [tr("Агент"), [device.agent_version, status].filter(Boolean).join(' · ')],
          [tr("Последняя связь"), formatDateTime(device.last_seen)],
        ]} />
        <Panel title={tr("Расширения в запущенных браузерах")} flush={!!browsers?.length}>
          {!device.reachable && <Note intent="warning">{tr("Показаны последние известные данные. Связь с агентом не подтверждена.")}</Note>}
          {browsers?.length ? (
            <DataTable<Extension>
              label={tr("Расширения в запущенных браузерах")}
              rows={browsers}
              rowKey={(browser) => browser.browser}
              columns={[
                { key: 'browser', title: tr("Браузер"), render: (row) => browserNames[row.browser] ?? row.browser },
                { key: 'extension', title: tr("Расширение"), render: (row) => {
                  const entry = extensionLabels[row.status] ?? extensionLabels.unknown;
                  return <ToneBadge tone={device.reachable ? entry.tone : 'subtle'}>{device.reachable ? entry.label : tr("Нет свежих данных")}</ToneBadge>;
                } },
                { key: 'version', title: tr("Версия"), render: (row) => row.version || '—', width: '110px' },
                { key: 'seen', title: tr("Последний ответ"), render: (row) => formatDateTime(row.last_seen_at) },
              ]}
            />
          ) : <Muted>{browsers == null ? reasonLabels.browser_unreported : reasonLabels.no_browser}</Muted>}
        </Panel>
        <Panel title={tr("Покрытие по каналам")} flush>
          <DataTable<string>
            label={tr("Подтверждения по каналам")}
            rows={policyChannels}
            rowKey={(channel) => channel}
            columns={[
              { key: 'channel', title: tr("Канал"), render: (channel) => channelLabel[channel] },
              { key: 'coverage', title: tr("Состояние"), render: (channel) => badge(device.channels[channel]), width: '210px' },
              { key: 'assigned', title: tr("Назначено"), render: (channel) => device.channels[channel].assigned, width: '108px' },
              { key: 'receipts', title: tr("Подтверждено"), render: (channel) => receiptCount(channel, device.channels[channel]), width: '140px' },
              { key: 'reasons', title: tr("Пояснение"), render: (channel) => reasons(device.channels[channel]) },
            ]}
          />
        </Panel>
        <Muted>{tr("Подтверждения относятся к текущим версиям политик. Настроенный шлюз или сбор журналов не подтверждает передачу данных через этот компьютер.")}</Muted>
      </Stack>
    </SideSheet>
  );
}

const pageSize = 25;

export function CoverageMap({ revision }: {revision: number}) {
  const [search, setSearch] = useState('');
  const [channel, setChannel] = useState('');
  const [state, setState] = useState('');
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState('');
  const q = useDebounced(search);
  const url = '/operations/coverage-map' + query({ q, channel, state, offset, limit: pageSize });
  const result = useLoader<Result>((signal) => api(url, 'GET', undefined, { signal }), [url, revision], 60);
  const rows = result.data?.items ?? [];
  const current = rows.find((device) => device.id === selected);
  useEffect(() => {
    if (!result.loading && !result.error && result.data && !result.data.items.length && offset) setOffset(0);
    if (!current && selected) setSelected('');
  }, [result.data, result.loading, result.error, offset, current, selected]);
  const columns: Column<Device>[] = [
    { key: 'hostname', title: tr("Компьютер"), render: (row) => <Cell primary={row.hostname} secondary={row.department} truncate />, width: '198px' },
  ];
  if (channel) {
    columns.push(
      { key: 'coverage', title: tr("Состояние"), render: (row) => badge(row.channels[channel]), width: '210px' },
      { key: 'assigned', title: tr("Назначено"), render: (row) => row.channels[channel].assigned, width: '108px' },
      { key: 'receipts', title: tr("Подтверждено"), render: (row) => receiptCount(channel, row.channels[channel]), width: '140px' },
      { key: 'reasons', title: tr("Пояснение"), render: (row) => reasons(row.channels[channel]) },
      { key: 'seen', title: tr("Последняя связь"), render: (row) => formatDateTime(row.last_seen), width: '165px' },
    );
  } else {
    for (const key of policyChannels) {
      columns.push({ key, title: channelTitles[key], render: (row) => matrixCell(row, key), width: '89px' });
    }
  }

  return (
    <Panel title={tr("Карта покрытия по компьютерам")} count={result.data?.total} flush
      description={tr("Выберите канал для подробностей или откройте компьютер для проверки браузеров. Прочерк означает, что политика не назначена.")}>
      <div className="dlp-panel-body">
        <Filters>
          <Search value={search} onChange={(value) => { setSearch(value); setOffset(0); }} label={tr("Поиск по карте покрытия")} placeholder={tr("Компьютер или подразделение")} />
          <FilterSelect aria-label={tr("Канал на карте")} value={channel} onChange={(_, data) => { setChannel(data.value); setOffset(0); }}>
            <option value="">{tr("Все каналы")}</option>
            {policyChannels.map((key) => <option key={key} value={key}>{channelLabel[key]}</option>)}
          </FilterSelect>
          <FilterSelect aria-label={tr("Состояние покрытия")} value={state} onChange={(_, data) => { setState(data.value); setOffset(0); }}>
            <option value="">{tr("Все состояния")}</option>
            {Object.entries(stateLabels).map(([key, entry]) => <option key={key} value={key}>{entry.label}</option>)}
          </FilterSelect>
          {result.data && <Muted>{tr("Обновлено {0} · порог потери связи {1} с", formatDateTime(result.data.generated_at), result.data.offline_seconds)}</Muted>}
        </Filters>
      </div>
      <ErrorBar message={result.error} onRetry={result.reload} />
      <div className={channel ? 'coverage-table' : 'coverage-table coverage-matrix'}>
        <DataTable
          label={tr("Карта покрытия по компьютерам")}
          rows={rows}
          rowKey={(row) => row.id}
          columns={columns}
          pageSize={pageSize}
          total={result.data?.total}
          offset={offset}
          onOffset={setOffset}
          onOpen={(row) => setSelected(row.id)}
          activeKey={selected}
          loading={result.loading}
          empty={<EmptyState title={tr("Компьютеры не найдены")} hint={tr("Проверьте фильтры и регистрацию агентов.")} />}
        />
      </div>
      {current && <CoverageDetails device={current} onClose={() => setSelected('')} />}
    </Panel>
  );
}
