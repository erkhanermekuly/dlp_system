import { useState } from 'react';
import { DownloadOutlined, FolderOpenOutlined, PauseOutlined, PlayCircleOutlined, PlusOutlined, SearchOutlined } from '@ant-design/icons';
import { api, fileUrl, formValues, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { classifierLabel, formatBytes, formatDateTime, formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Button,
  Caption1,
  Cell,
  Checkbox,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  FilterSelect,
  Filters,
  FormGrid,
  Input,
  KeyValues,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  QuickFilters,
  Search,
  Select,
  SideSheet,
  Stack,
  Textarea,
  ToneBadge,
  type Column,
} from '../components/ui';
import { tr } from '../services/i18n';

const weekdays = [tr("воскресенье"), tr("понедельник"), tr("вторник"), tr("среду"), tr("четверг"), tr("пятницу"), tr("субботу")];
const runStateLabel: Record<string, string> = { running: tr("идёт"), done: tr("завершён"), failed: tr("ошибка"), stopped: tr("остановлен"), interrupted: tr("прерван") };
const runStateTone: Record<string, 'informative' | 'success' | 'danger' | 'subtle' | 'warning'> = {
  running: 'informative',
  done: 'success',
  failed: 'danger',
  stopped: 'subtle',
  interrupted: 'warning',
};

function when(t: Row): string {
  const hour = String(t.hour).padStart(2, '0') + ':00';
  if (t.schedule === 'once') return tr("Один раз");
  if (t.schedule === 'daily') return tr("Каждый день в {0}", hour);
  return tr("Каждую {0} в {1}", weekdays[t.weekday] ?? '', hour);
}

function where(t: Row): string {
  return (t.paths as string[]).map((p) => (p === 'fixed_drives' ? tr("все локальные диски") : p)).join(', ');
}

function scope(t: Row): string {
  const s = t.scope ?? {};
  const parts = [s.department && tr("подразделение ") + s.department, s.group && tr("группа ") + s.group, s.endpoint_ids?.length && tr("{0} компьютер(ов)", s.endpoint_ids.length)].filter(Boolean);
  return parts.length ? parts.join(tr(" и ")) : tr("все компьютеры");
}

/** What a detector found, in words; reference documents and exports are named generally. */
function foundLabel(item: Row): string {
  const id = String(item.id);
  if (id.startsWith('fingerprint:')) return tr("фрагмент эталона ({0} %)", item.count);
  if (id.startsWith('edm:')) return tr("строки выгрузки ({0})", item.count);
  return `${classifierLabel[id]?.split(' (')[0] ?? id}: ${item.count}`;
}

function TaskDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [schedule, setSchedule] = useState('weekly');
  const [drives, setDrives] = useState(true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={tr("Задание поиска данных в покое")}
      onClose={onClose}
      onSubmit={async (form) => {
        const v = formValues(form);
        const paths = [...(drives ? ['fixed_drives'] : []), ...v.paths.split(/\r?\n/).map((p) => p.trim()).filter(Boolean)];
        setBusy(true);
        setError('');
        try {
          await api('/discovery/tasks', 'POST', {
            name: v.name,
            description: v.description,
            scope: { department: v.department, group: v.group, endpoint_ids: v.endpoints.split(/[\s,]+/).filter(Boolean) },
            paths,
            schedule,
            weekday: Number(v.weekday ?? 6),
            hour: Number(v.hour),
            idle_minutes: Number(v.idle_minutes),
          });
          onDone();
        } catch (problem) {
          setError((problem as Error).message);
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          
          {tr("Создать задание")}
        </Button>
      }
    >
      <Stack>
        <Muted>
          
          {tr("Агенты обходят указанные места с низким приоритетом и ставят поиск на паузу, пока человек работает за компьютером. В отчёт попадают файлы, где найдены защищаемые данные: где лежит файл, кто владелец, кому открыт доступ. Содержимое файлов на сервер не передаётся.")}
        </Muted>
        <Field label={tr("Название")} required>
          <Input name="name" required minLength={3} maxLength={200} placeholder={tr("Например: Диски бухгалтерии")} />
        </Field>
        <SectionLike>{tr("Где искать")}</SectionLike>
        <Checkbox label={tr("Все локальные диски компьютера (кроме папок Windows и программ)")} checked={drives} onChange={(_, data) => setDrives(data.checked)} />
        <Field label={tr("Папки и сетевые папки, по одной в строке")} hint={tr("Например: C:\\Users\\Public или \\\\fs01\\Общая. Сетевые папки агент открывает от имени компьютера.")}>
          <Textarea name="paths" rows={3} />
        </Field>
        <SectionLike>{tr("На каких компьютерах")}</SectionLike>
        <FormGrid>
          <Field label={tr("Подразделение")}>
            <Input name="department" placeholder={tr("Все подразделения")} />
          </Field>
          <Field label={tr("Группа устройств")}>
            <Input name="group" placeholder={tr("Все группы")} />
          </Field>
        </FormGrid>
        <Field label={tr("Компьютеры: UUID через запятую")} hint={tr("Пусто — все компьютеры подразделения и группы.")}>
          <Input name="endpoints" />
        </Field>
        <SectionLike>{tr("Когда")}</SectionLike>
        <FormGrid>
          <Field label={tr("Расписание")}>
            <Select value={schedule} onChange={(_, data) => setSchedule(data.value)}>
              <option value="weekly">{tr("Раз в неделю")}</option>
              <option value="daily">{tr("Каждый день")}</option>
              <option value="once">{tr("Один раз")}</option>
            </Select>
          </Field>
          {schedule === 'weekly' && (
            <Field label={tr("День недели")}>
              <Select name="weekday" defaultValue="6">
                {weekdays.map((day, i) => (
                  <option key={i} value={String(i)}>
                    {day === tr("среду") ? tr("среда") : day === tr("пятницу") ? tr("пятница") : day === tr("субботу") ? tr("суббота") : day}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          {schedule !== 'once' && (
            <Field label={tr("Час (время компьютера)")}>
              <Select name="hour" defaultValue="13">
                {Array.from({ length: 24 }, (_, h) => (
                  <option key={h} value={String(h)}>
                    {String(h).padStart(2, '0')}:00
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Field label={tr("Пауза, пока человек работает")} hint={tr("Поиск ждёт, если клавиатурой или мышью пользовались за последние N минут. 0 — не ждать.")}>
            <Input name="idle_minutes" type="number" min={0} max={120} defaultValue="5" />
          </Field>
        </FormGrid>
        <Field label={tr("Описание")}>
          <Textarea name="description" maxLength={2000} />
        </Field>
        <ErrorBar message={error} />
      </Stack>
    </Modal>
  );
}

function SectionLike({ children }: { children: string }) {
  return <Caption1>{children}</Caption1>;
}

function RunsSheet({ task, onClose }: { task: Row; onClose: () => void }) {
  const runs = useLoader<Row[]>(() => api('/discovery/runs' + query({ task_id: task.id })), [task.id], 30);
  const columns: Column<Row>[] = [
    { key: 'host', title: tr("Компьютер"), render: (r) => <Cell primary={r.hostname} secondary={formatDateTime(r.started_at, true)} /> },
    { key: 'state', title: tr("Проход"), render: (r) => <ToneBadge tone={runStateTone[r.state] ?? 'subtle'}>{runStateLabel[r.state] ?? r.state}</ToneBadge>, width: '120px' },
    {
      key: 'files',
      title: tr("Файлов"),
      render: (r) => <Cell primary={tr("проверено {0}, найдено {1}", formatNumber(r.files_scanned), formatNumber(r.files_found))} secondary={r.bytes_scanned ? formatBytes(r.bytes_scanned) : undefined} />,
    },
    { key: 'paused', title: tr("Пауза"), render: (r) => (r.paused_seconds ? tr("{0} мин", Math.round(r.paused_seconds / 60)) : '—'), width: '90px' },
  ];
  return (
    <SideSheet title={task.name} onClose={onClose}>
      <Stack>
        <KeyValues
          items={[
            [tr("Где"), where(task)],
            [tr("Компьютеры"), scope(task)],
            [tr("Когда"), when(task)],
            [tr("Пауза при работе человека"), task.idle_minutes ? tr("{0} мин", task.idle_minutes) : tr("нет")],
          ]}
        />
        <ErrorBar message={runs.error} onRetry={runs.reload} />
        <DataTable label={tr("Проходы")} columns={columns} rows={runs.data ?? []} rowKey={(r) => r.id} loading={runs.loading && !runs.data} empty={<EmptyState title={tr("Проходов ещё не было")} />} />
      </Stack>
    </SideSheet>
  );
}

export function DiscoveryPage() {
  const { can, notify } = useApp();
  const tasks = useLoader<Row[]>(() => api('/discovery/tasks'), [], 30);
  const [creating, setCreating] = useState(false);
  const [opened, setOpened] = useState<Row | null>(null);
  const [taskFilter, setTaskFilter] = useState('');
  const [classifier, setClassifier] = useState('');
  const [open, setOpen] = useState('');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const q = useDebounced(search);
  const filter = { task_id: taskFilter, classifier, open: open === 'open' ? '1' : '', q };
  const findings = useLoader<Row>(() => api('/discovery/findings' + query({ ...filter, offset, limit: 50 })), [taskFilter, classifier, open, q, offset], 60);
  const act = async (work: () => Promise<unknown>, done: string) => {
    try {
      await work();
      notify(done, 'success');
      await tasks.reload();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };
  const taskColumns: Column<Row>[] = [
    { key: 'name', title: tr("Задание"), render: (t) => <Cell primary={t.name} secondary={where(t)} truncate />, sort: (t) => t.name },
    { key: 'scope', title: tr("Компьютеры"), render: (t) => <Cell primary={formatNumber(t.computers)} secondary={scope(t)} />, width: '200px' },
    { key: 'when', title: tr("Когда"), render: (t) => <Cell primary={when(t)} secondary={t.status === 'paused' ? tr("приостановлено") : t.last_run_at ? tr("последний ") + formatDateTime(t.last_run_at, true) : tr("ещё не запускалось")} />, width: '220px' },
    {
      key: 'runs',
      title: tr("Проходы"),
      render: (t) => (
        <Cell
          primary={tr("найдено файлов: {0}", formatNumber(t.files_found))}
          secondary={Object.entries(t.runs ?? {})
            .map(([state, n]) => `${runStateLabel[state] ?? state}: ${n}`)
            .join(', ')}
        />
      ),
      width: '220px',
    },
    {
      key: 'actions',
      title: '',
      render: (t) =>
        can('policies') && (
          <Actions>
            {t.status === 'active' && (
              <Button size="small" icon={<PlayCircleOutlined />} onClick={() => act(() => api(`/discovery/tasks/${t.id}/run-now`, 'POST'), tr("Компьютеры начнут поиск при следующей связи"))}>
                
                {tr("Запустить")}
              </Button>
            )}
            <Button
              size="small"
              icon={t.status === 'active' ? <PauseOutlined /> : <PlayCircleOutlined />}
              onClick={() => act(() => api(`/discovery/tasks/${t.id}`, 'PATCH', { status: t.status === 'active' ? 'paused' : 'active' }), t.status === 'active' ? tr("Задание приостановлено") : tr("Задание возобновлено"))}
            >
              {t.status === 'active' ? tr("Пауза") : tr("Возобновить")}
            </Button>
          </Actions>
        ),
      width: '250px',
    },
  ];
  const findingColumns: Column<Row>[] = [
    { key: 'path', title: tr("Файл"), render: (f) => <Cell primary={f.path} secondary={tr("{0} · {1} · изменён {2}", f.hostname, formatBytes(f.size), formatDateTime(f.modified_at, true))} truncate /> },
    { key: 'found', title: tr("Найдено"), render: (f) => <Cell primary={(f.classifications as Row[]).map(foundLabel).join(', ')} secondary={(f.policies as Row[]).map((p) => p.name).join(', ')} truncate />, width: '300px' },
    {
      key: 'access',
      title: tr("Владелец и доступ"),
      render: (f) => (
        <Cell
          primary={f.owner || '—'}
          secondary={
            <>
              {f.open_to_all && <ToneBadge tone="danger">{tr("открыт всем")}</ToneBadge>} {(f.readers as string[]).slice(0, 3).join(', ')}
              {(f.readers as string[]).length > 3 ? ` +${(f.readers as string[]).length - 3}` : ''}
            </>
          }
        />
      ),
      width: '280px',
    },
  ];
  const list = tasks.data ?? [];
  const page = findings.data;
  return (
    <Page
      title={tr("Данные в покое")}
      description={tr("Где на компьютерах и в общих папках лежат персональные данные, ключи и документы с грифом, кто владелец и кому они открыты.")}
      actions={
        can('policies') && (
          <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setCreating(true)}>
            
            {tr("Задание поиска")}
          </Button>
        )
      }
    >
      <ErrorBar message={tasks.error} onRetry={tasks.reload} />
      <Panel title={tr("Задания")} count={list.length} flush>
        <DataTable
          label={tr("Задания поиска")}
          columns={taskColumns}
          rows={list}
          rowKey={(t) => t.id}
          onOpen={setOpened}
          loading={tasks.loading && !tasks.data}
          empty={<EmptyState icon={<FolderOpenOutlined />} title={tr("Заданий нет")} hint={tr("Создайте задание: например, раз в неделю обходить все локальные диски.")} />}
        />
      </Panel>
      <Panel
        title={tr("Найденные файлы")}
        count={page?.total}
        flush
        actions={
          can('export') && (
            <Button icon={<DownloadOutlined />} onClick={() => window.open(fileUrl('/discovery/findings.csv' + query(filter)), '_blank')}>
              CSV
            </Button>
          )
        }
      >
        <Filters>
          <Search value={search} onChange={(value) => (setSearch(value), setOffset(0))} placeholder={tr("Компьютер, путь или владелец")} />
          <FilterSelect value={taskFilter} onChange={(_, data) => (setTaskFilter(data.value), setOffset(0))} aria-label={tr("Задание")}>
            <option value="">{tr("Все задания")}</option>
            {list.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </FilterSelect>
          <FilterSelect value={classifier} onChange={(_, data) => (setClassifier(data.value), setOffset(0))} aria-label={tr("Что найдено")}>
            <option value="">{tr("Любые данные")}</option>
            {Object.entries(classifierLabel).map(([id, label]) => (
              <option key={id} value={id}>
                {label.split(' (')[0]}
              </option>
            ))}
          </FilterSelect>
          <QuickFilters
            label={tr("Доступ")}
            options={[
              { value: '', label: tr("Все") },
              { value: 'open', label: tr("Открытые всем") },
            ]}
            value={open}
            onChange={(value) => (setOpen(value), setOffset(0))}
          />
        </Filters>
        <ErrorBar message={findings.error} onRetry={findings.reload} />
        <DataTable
          label={tr("Найденные файлы")}
          columns={findingColumns}
          rows={page?.items ?? []}
          rowKey={(f) => f.id}
          total={page?.total}
          offset={offset}
          onOffset={setOffset}
          pageSize={50}
          loading={findings.loading && !findings.data}
          empty={<EmptyState icon={<SearchOutlined />} title={tr("Ничего не найдено")} hint={tr("Файлы появятся здесь после прохода задания.")} />}
        />
      </Panel>
      <Note>
        
        {tr("Ищутся документы, таблицы, PDF, архивы, изображения и файлы ключей; внутри тип определяется по содержимому. Папки Windows, программ и облачные файлы, которых нет на диске (OneDrive), пропускаются. Неизменённый файл повторно не читается.")}
      </Note>
      {creating && (
        <TaskDialog
          onClose={() => setCreating(false)}
          onDone={() => {
            setCreating(false);
            notify(tr("Задание создано: компьютеры получат его при следующей связи"), 'success');
            void tasks.reload();
          }}
        />
      )}
      {opened && <RunsSheet task={opened} onClose={() => setOpened(null)} />}
    </Page>
  );
}
