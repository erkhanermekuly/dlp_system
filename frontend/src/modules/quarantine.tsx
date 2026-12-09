import { useEffect, useState } from 'react';
import { api, formValues, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { channelLabel, cloudProviderName, formatBytes, formatDateTime, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Button, Cell, DataTable, EmptyState, ErrorBar, Field, Filters, KeyValues, Modal, Mono, Note, Panel, QuickFilters, Search, Segments, Stack, Textarea, ToneBadge, type Column } from '../components/ui';
import { tr } from '../services/i18n';
import { QuarantineStorage } from './quarantine-storage';

const PAGE = 50;

const stateLabel: Record<string, string> = {
  held: tr("В карантине"),
  release_requested: tr("Возврат ждёт агента"),
  released: tr("Возвращён"),
  failed: tr("Не возвращён"),
  purged: tr("Удалён по сроку хранения"),
};
const stateTone: Record<string, Tone> = { held: 'warning', release_requested: 'informative', released: 'success', failed: 'danger', purged: 'subtle' };

/** Why the agent could not put a file back, as it names the reason. */
const failureLabel: Record<string, string> = {
  medium_absent: tr("носитель не вставлен в компьютер"),
  other_medium: tr("в компьютер вставлен другой носитель"),
  exists: tr("на носителе уже есть файл с таким именем"),
  gone: tr("файла уже нет в карантине"),
  hash_mismatch: tr("копия в карантине изменена"),
  medium_read_only: tr("носитель защищён от записи"),
};

/** The same reasons for a file that was taken out of a folder of cloud storage: there is no medium to speak of. */
const cloudFailureLabel: Record<string, string> = {
  medium_absent: tr("папки, где лежал файл, на компьютере нет"),
  exists: tr("в папке уже есть файл с таким именем"),
};

const fileName = (path: string) => path.split(/[\\/]/).pop() || path;
/** Where the file was taken from. */
const takenFrom = (item: Row) => (item.download ? channelLabel.download : item.cloud_provider ? tr("папка {0}", cloudProviderName(item.cloud_provider)) : item.serial ? tr("носитель {0}", item.serial) : '');

export function Quarantine() {
  const [section, setSection] = useState('files');
  return (
    <Stack>
      <Actions>
        <Segments label={tr("Раздел карантина")} value={section} onChange={setSection} options={[
          { value: 'files', label: tr("Файлы") },
          { value: 'storage', label: tr("Место на компьютерах") },
        ]} />
      </Actions>
      {section === 'storage' ? <QuarantineStorage /> : <QuarantineFiles />}
    </Stack>
  );
}

/**
 * The files the agents placed in quarantine. The security officer sees where the file is kept and can release files
 * for the channels that support returning them.
 */
function QuarantineFiles() {
  const { can, notify } = useApp();
  const [view, setView] = useState('kept');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [give, setGive] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const q = useDebounced(search);
  useEffect(() => setOffset(0), [q, view]);
  const list = useLoader<Row>(() => api('/quarantine' + query({ view, q, offset, limit: PAGE })), [view, q, offset], 15);
  const counts: Row = list.data?.counts ?? {};
  const act = async (work: () => Promise<unknown>, done: string, close?: () => void) => {
    setBusy(true);
    try {
      await work();
      notify(done, 'success');
      close?.();
      await list.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const columns: Column<Row>[] = [
    // Five columns, so the list reads in a window of a laptop: the medium stands with the computer, the moment with the rule.
    { key: 'file', title: tr("Файл"), render: (item) => <Cell primary={fileName(item.path)} secondary={`${item.path} · ${formatBytes(item.size)}`} />, sort: (item) => fileName(item.path) },
    {
      key: 'computer',
      title: tr("Компьютер"),
      render: (item) => <Cell primary={item.hostname} secondary={[item.username || item.department, takenFrom(item)].filter(Boolean).join(' · ')} />,
      width: '190px',
    },
    {
      key: 'rule',
      title: tr("Правило"),
      render: (item) => <Cell plain primary={item.policies || '—'} secondary={tr("убран {0}", formatDateTime(item.quarantined_at, true))} />,
      sort: (item) => item.quarantined_at,
      width: '190px',
    },
    {
      key: 'state',
      title: tr("Состояние"),
      width: '200px',
      render: (item) => (
        <Cell
          plain
          primary={<ToneBadge tone={stateTone[item.state] ?? 'subtle'}>{stateLabel[item.state] ?? item.state}</ToneBadge>}
          secondary={
            item.state === 'failed'
              ? ((item.cloud_provider ? cloudFailureLabel[item.result] : undefined) ?? failureLabel[item.result] ?? item.result)
              : item.state === 'release_requested' || item.state === 'released'
                ? `${item.requested_by}: ${item.reason}`
                : item.state === 'held' && !item.agent_can_release && !item.download
                  ? tr("агент не умеет возвращать файлы: обновите его")
                  : ''
          }
        />
      ),
    },
    {
      key: 'actions',
      title: '',
      width: '170px',
      render: (item) =>
        can('devices') && (
          <Actions>
            {item.can_release && (
              <Button size="small" disabled={busy} onClick={() => setGive(item)}>
                {tr("Вернуть файл…")}
              </Button>
            )}
            {item.state === 'release_requested' && (
              <Button size="small" disabled={busy} onClick={() => void act(() => api('/quarantine/' + item.id + '/cancel', 'POST'), tr("Решение о возврате отменено"))}>
                {tr("Отменить возврат")}
              </Button>
            )}
          </Actions>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>
        {tr("Файл, который правило не пускает на съёмный носитель или в папку облачного диска, агент убирает в карантин на том же компьютере и хранит там до конца срока. Если проверка показала, что файл можно отдать, верните его: агент положит файл туда, откуда убрал, — на тот же носитель, когда тот вставлен в компьютер, или в ту же папку.")}
        {' '}{tr("Загрузки из браузера хранятся в карантине на компьютере до конца срока.")}
      </Note>
      <Panel
        flush
        lead={
          <QuickFilters
            label={tr("Вид карантина")}
            value={view}
            onChange={setView}
            options={[
              { value: 'kept', label: tr("В карантине"), count: counts.kept },
              { value: 'waiting', label: tr("Ждут агента"), count: counts.waiting },
              { value: 'released', label: tr("Возвращены"), count: counts.released },
              { value: 'all', label: tr("Все"), count: counts.all },
            ]}
          />
        }
        actions={
          <Filters>
            <Search placeholder={tr("Файл, компьютер, пользователь или носитель")} value={search} onChange={setSearch} />
          </Filters>
        }
      >
        <DataTable
          label={tr("Файлы в карантине")}
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={<EmptyState title={counts.all ? tr("В этом виде файлов нет") : tr("Карантин пуст")} hint={counts.all ? '' : tr("Здесь появятся файлы, которые агент поместит в карантин по блокирующей политике.")} />}
        />
      </Panel>
      {give && (
        <Modal
          title={give.cloud_provider ? tr("Вернуть файл в папку облачного диска") : tr("Вернуть файл на носитель")}
          onClose={() => setGive(null)}
          onSubmit={(target) => {
            void act(() => api('/quarantine/' + give.id + '/release', 'POST', { reason: formValues(target).reason }), tr("Решение принято: агент вернёт файл, когда выйдет на связь"), () => setGive(null));
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {tr("Вернуть файл")}
            </Button>
          }
        >
          <Stack>
            <KeyValues
              items={[
                [tr("Файл"), give.path],
                [tr("Компьютер"), `${give.hostname}${give.username ? ' · ' + give.username : ''}`],
                [tr("Правило"), give.policies || '—'],
                give.cloud_provider ? [tr("Облачный диск"), cloudProviderName(give.cloud_provider)] : [tr("Носитель"), give.serial ? <Mono key="serial">{give.serial}</Mono> : '—'],
              ]}
            />
            <Note intent="warning">
              {give.cloud_provider
                ? tr("Файл вернётся в папку таким, каким был убран, правило не уберёт его снова, и программа облачного диска отправит его в облако. Решение и основание записываются в журнал аудита.")
                : tr("Файл вернётся на носитель таким, каким был убран, и правило не уберёт его снова. Решение и основание записываются в журнал аудита.")}
            </Note>
            <Field label={tr("Основание")} required>
              <Textarea name="reason" required minLength={3} maxLength={500} resize="vertical" />
            </Field>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}
