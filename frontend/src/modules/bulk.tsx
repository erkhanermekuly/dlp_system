import { useState } from 'react';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { cloudProviderName, formatBytes, formatDateTime, formatMoment, severityLabel, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Button,
  Cell,
  Checkbox,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  FormGrid,
  Input,
  KeyValues,
  Link,
  Muted,
  Note,
  Page,
  Panel,
  SectionTitle,
  Select,
  SideSheet,
  Stack,
  Tab,
  TabList,
  ToneBadge,
  useFormStyles,
  type Column,
} from '../components/ui';
import { tr } from '../services/i18n';

/** Where the files went, by the channel the agent counted them on. */
const channelName: Record<string, string> = {
  usb: tr("Съёмный носитель"),
  cloud: tr("Облачное хранилище"),
  web: tr("Браузер"),
};

/** What became of the export: stopped by the agent, only told, or a stop the rule in force does not confirm. */
const outcomeName: Record<string, string> = {
  blocked: tr("Остановлена"),
  audit: tr("Не остановлена"),
  unverified: tr("Не подтверждено"),
};
const outcomeTone: Record<string, Tone> = { blocked: 'success', audit: 'danger', unverified: 'warning' };

/** The medium, the client of cloud storage or the site the files went to. */
function place(item: Row): string {
  const details = item.details ?? {};
  if (details.channel === 'cloud') return cloudProviderName(details.cloud_provider || details.place);
  return details.place || details.domain || details.serial || '';
}

/** The rule in force, in one line. */
function ruleLine(rule: Row): string {
  const channels = (rule.channels as string[]).map((channel) => channelName[channel] ?? channel).join(', ');
  return tr("Файлов: {0} за {1} мин — {2}. Каналы: {3}.", rule.files, rule.minutes, rule.action === 'block' ? tr("выгрузка останавливается") : tr("только сообщение"), channels);
}

/** The mass exports the agents told of, latest first, each with the person who did it and its incident. */
function Found({ onRule }: { onRule?: () => void }) {
  const list = useLoader<Row[]>(() => api('/bulk-exports'), [], 30);
  const rule = useLoader<Row>(() => api('/settings/bulk-export'), []);
  const [open, setOpen] = useState<Row | null>(null);
  const columns: Column<Row>[] = [
    {
      key: 'at',
      title: tr("Когда"),
      width: '130px',
      render: (item) => {
        const moment = formatMoment(item.occurred_at);
        return <Cell primary={moment.time} secondary={moment.day} />;
      },
      sort: (item) => item.occurred_at,
    },
    { key: 'who', title: tr("Кто"), render: (item) => <Cell primary={item.username || '—'} secondary={item.hostname} />, sort: (item) => item.username },
    { key: 'where', title: tr("Куда"), width: '220px', render: (item) => <Cell primary={channelName[item.details?.channel] ?? item.details?.channel} secondary={place(item)} truncate /> },
    {
      key: 'files',
      title: tr("Файлов"),
      width: '150px',
      render: (item) => <Cell primary={String(item.details?.files ?? '—')} secondary={tr("за {0} мин · {1}", item.details?.minutes, formatBytes(item.details?.size ?? 0))} />,
      sort: (item) => Number(item.details?.files ?? 0),
    },
    {
      key: 'outcome',
      title: tr("Что сделано"),
      width: '200px',
      render: (item) => (
        <Cell
          plain
          primary={<ToneBadge tone={outcomeTone[item.outcome] ?? 'subtle'}>{outcomeName[item.outcome] ?? item.outcome}</ToneBadge>}
          secondary={item.details?.taken_back ? tr("в карантине: {0}", item.details.taken_back) : ''}
        />
      ),
    },
    {
      key: 'incident',
      title: tr("Инцидент"),
      width: '140px',
      render: (item) => (item.incident ? <Link href={'#/incidents?open=' + item.incident.id}>{item.incident.number}</Link> : '—'),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error ?? rule.error} onRetry={list.reload} />
      {rule.data &&
        (rule.data.enabled ? (
          <Note actions={onRule && <Button size="small" onClick={onRule}>{tr("Изменить правило")}</Button>}>{ruleLine(rule.data)}</Note>
        ) : (
          <Note intent="warning" actions={onRule && <Button size="small" onClick={onRule}>{tr("Включить")}</Button>}>
            {tr("Правило выключено: агенты не считают файлы и массовую выгрузку не останавливают.")}
          </Note>
        ))}
      <Panel flush title={tr("Обнаруженные массовые выгрузки")} count={list.data?.length}>
        <DataTable
          label={tr("Массовые выгрузки")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          onOpen={setOpen}
          activeKey={open?.id}
          initialSort={{ key: 'at', descending: true }}
          empty={
            <EmptyState
              title={tr("Массовых выгрузок не было")}
              hint={tr("Здесь появится каждый случай, когда сотрудник отправит больше файлов за короткое время, чем разрешает правило.")}
            />
          }
        />
      </Panel>
      {open && (
        <SideSheet title={open.title} onClose={() => setOpen(null)}>
          <Stack>
            <KeyValues
              items={[
                [tr("Кто"), open.username || '—'],
                [tr("Компьютер"), open.hostname],
                [tr("Куда"), [channelName[open.details?.channel], place(open)].filter(Boolean).join(' · ')],
                [tr("Файлов"), tr("{0} за {1} мин (порог — {2})", open.details?.files, open.details?.minutes, open.details?.limit)],
                [tr("Объём"), formatBytes(open.details?.size ?? 0)],
                [tr("Первый файл"), formatDateTime(open.details?.first_at)],
                [tr("Последний файл"), formatDateTime(open.details?.last_at)],
                [tr("Что сделано"), <ToneBadge key="outcome" tone={outcomeTone[open.outcome] ?? 'subtle'}>{outcomeName[open.outcome] ?? open.outcome}</ToneBadge>],
                [tr("Убрано в карантин"), String(open.details?.taken_back ?? 0)],
                [tr("Инцидент"), open.incident ? <Link key="incident" href={'#/incidents?open=' + open.incident.id}>{open.incident.number}</Link> : '—'],
              ]}
            />
            <SectionTitle>{tr("Файлы")}</SectionTitle>
            <ul className="dlp-list">
              {((open.details?.names as string[]) ?? []).map((name, index) => (
                <li key={index}>{name}</li>
              ))}
            </ul>
            {open.details?.channel !== 'web' && open.details?.taken_back > 0 && (
              <Muted>{tr("Убранные файлы лежат в карантине агента на этом компьютере: «Съёмные носители → Карантин». Оттуда их можно вернуть по решению с основанием.")}</Muted>
            )}
          </Stack>
        </SideSheet>
      )}
    </Stack>
  );
}

/** The rule the agents count with: how many files within how many minutes, on which channels, and what is done. */
function Rule() {
  const form = useFormStyles();
  const { notify } = useApp();
  const rule = useLoader<Row>(() => api('/settings/bulk-export'), []);
  const [busy, setBusy] = useState(false);
  return (
    <Panel title={tr("Правило массовой выгрузки")} description={tr("Агент считает файлы, которые сотрудник отправляет по одному каналу. Сколько файлов за сколько минут считать массовой выгрузкой и что с ней делать — решаете вы.")}>
      <ErrorBar message={rule.error} onRetry={rule.reload} />
      {rule.data && (
        <form
          className={form}
          key={JSON.stringify(rule.data)}
          onSubmit={async (event) => {
            event.preventDefault();
            const data = new FormData(event.currentTarget);
            const body = {
              enabled: Boolean(data.get('enabled')),
              files: Number(data.get('files')),
              minutes: Number(data.get('minutes')),
              action: String(data.get('action')),
              severity: String(data.get('severity')),
              channels: ['usb', 'web', 'cloud'].filter((channel) => data.get('channel_' + channel)),
            };
            setBusy(true);
            try {
              await api('/settings/bulk-export', 'PUT', body);
              await rule.reload();
              notify(tr("Правило сохранено: агенты получат его при следующей связи"), 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          <Checkbox name="enabled" label={tr("Отслеживать массовую выгрузку")} defaultChecked={Boolean(rule.data.enabled)} />
          <FormGrid>
            <Field label={tr("Файлов, не меньше")} hint={tr("От 2 до 10 000. Один и тот же файл, сохранённый повторно, считается один раз.")}>
              <Input name="files" type="number" min={2} max={10000} required defaultValue={String(rule.data.files)} />
            </Field>
            <Field label={tr("За сколько минут")} hint={tr("От 1 до 1440. Столько же минут канал остаётся закрытым после выгрузки.")}>
              <Input name="minutes" type="number" min={1} max={1440} required defaultValue={String(rule.data.minutes)} />
            </Field>
            <Field label={tr("Что делать")}>
              <Select name="action" defaultValue={rule.data.action}>
                <option value="block">{tr("Остановить выгрузку")}</option>
                <option value="alert">{tr("Только сообщить")}</option>
              </Select>
            </Field>
            <Field label={tr("Критичность инцидента")}>
              <Select name="severity" defaultValue={rule.data.severity}>
                {['critical', 'high', 'medium', 'low'].map((severity) => (
                  <option key={severity} value={severity}>
                    {severityLabel[severity]}
                  </option>
                ))}
              </Select>
            </Field>
          </FormGrid>
          <SectionTitle>{tr("Каналы")}</SectionTitle>
          <Stack>
            <Checkbox name="channel_usb" label={tr("Съёмные носители: флешки, внешние диски, карты памяти")} defaultChecked={rule.data.channels.includes('usb')} />
            <Checkbox name="channel_web" label={tr("Браузер: файлы, загружаемые на сайты, в облачные диски и веб-почту")} defaultChecked={rule.data.channels.includes('web')} />
            <Checkbox name="channel_cloud" label={tr("Папки облачных дисков на компьютере: OneDrive, Google Диск, Яндекс Диск, Dropbox")} defaultChecked={rule.data.channels.includes('cloud')} />
            <Muted>
              {tr("Для папок облачных дисков считается каждый сохранённый в них файл — в том числе на Рабочем столе и в Документах, если Windows синхронизирует их с OneDrive. Включайте этот канал, если такие папки на компьютерах университета не используются для обычной работы.")}
            </Muted>
          </Stack>
          <Note>
            {tr("Если выгрузку нужно остановить, агент закрывает канал для сотрудника: файлы этой пачки, ещё лежащие на носителе или в папке облачного диска, и каждый следующий файл уходят в карантин, браузер отказывает в отправке. Через браузер файлы до порога уже ушли — их агент вернуть не может. Печать и почта, проверяемая почтовым сервером, не считаются. Работает на агентах 0.9.11 и новее.")}
          </Note>
          <Actions>
            <Button appearance="primary" type="submit" disabled={busy}>
              {tr("Сохранить правило")}
            </Button>
          </Actions>
        </form>
      )}
    </Panel>
  );
}

/**
 * Mass export (owner, 30.11.2026: «ещё должна быть массовая выгрузка. И кто сделал его. Данные не должны уйти»): many
 * files within a short time on a removable medium, in a folder of cloud storage or through the browser. The agent stops
 * it as the rule says, and every export is listed here with the person who did it, the computer, where the files went
 * and its incident.
 */
export function BulkExportPage() {
  const { can } = useApp();
  const [tab, setTab] = useState('found');
  return (
    <Page
      title={tr("Массовая выгрузка")}
      description={tr("Много файлов за короткое время на съёмный носитель, в облачное хранилище или через браузер: кто это сделал, с какого компьютера, куда — и остановлена ли выгрузка.")}
    >
      {can('settings') && (
        <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
          <Tab value="found">{tr("Обнаруженные")}</Tab>
          <Tab value="rule">{tr("Правило")}</Tab>
        </TabList>
      )}
      {tab === 'rule' && can('settings') ? <Rule /> : <Found onRule={can('settings') ? () => setTab('rule') : undefined} />}
    </Page>
  );
}
