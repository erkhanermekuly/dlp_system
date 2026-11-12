import { useEffect, useRef, useState } from 'react';
import { CaretRightOutlined, FileSearchOutlined, InboxOutlined, PauseOutlined, PlusOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import { api, isoToLocal, localToIso, type Row } from '../services/api';
import { routeParams, useLoader } from '../services/hooks';
import {
  channelLabel,
  classifierLabel,
  conditionLabel,
  formatDateTime,
  locationLabel,
  modeLabel,
  policyStatusLabel,
  policyStatusTone,
  severityLabel,
  severityOrder,
  usbActionLabel,
} from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Cell,
  Confirm,
  DataTable,
  EmptyState,
  ErrorBar,
  FileField,
  Filters,
  FormGrid,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  QuickFilters,
  Search,
  SectionTitle,
  SeverityBadge,
  SideSheet,
  Stack,
  StatusBadge,
  ToneBadge,
  useFormStyles,
  type Column,
  FilterSelect,
  RefreshButton,
  Button,
  Caption1,
  Checkbox,
  Field,
  Input,
  Select,
  Text,
  Textarea,
} from '../components/ui';

const blank: Row = {
  name: '',
  description: '',
  channel: 'usb',
  category: 'confidential',
  condition: 'untrusted',
  value: '',
  department: '',
  group: '',
  endpoint_ids: [],
  exceptions: [],
  severity: 'high',
  mode: 'alert',
  create_incident: true,
  inspect_content: false,
  minimum_matches: 1,
  usb_action: 'observe',
  location: 'any',
  effective_from: '',
  notify_user: false,
};

const split = (text: string) =>
  text
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);

function scope(policy: Row): string {
  const parts = [policy.department, policy.group && 'группа ' + policy.group, policy.endpoint_ids?.length && `устройств: ${policy.endpoint_ids.length}`].filter(Boolean);
  return parts.length ? parts.join(' · ') : 'Все устройства';
}

/** What is in force for a policy: the published version, or that only a draft exists. */
function state(policy: Row): string {
  if (!policy.published_version) return `черновик v${policy.version}`;
  const scheduled = policy.published_effective_from && new Date(policy.published_effective_from) > new Date();
  const published = `действует v${policy.published_version}` + (scheduled ? ` с ${formatDateTime(policy.published_effective_from, true)}` : '');
  return policy.published_version === policy.version ? published : `${published} · черновик v${policy.version}`;
}

function options(labels: Record<string, string>) {
  return Object.entries(labels).map(([value, label]) => (
    <option key={value} value={value}>
      {label}
    </option>
  ));
}

function PolicySheet({ selected, onClose, onChanged, onSaved }: { selected: Row | null; onClose: () => void; onChanged: () => void; onSaved: (id: string) => void }) {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const editable = can('policies');
  const [policy, setPolicy] = useState<Row>(selected ? { ...blank, ...selected } : blank);
  const [sample, setSample] = useState('{"trusted": false, "serial": "TEST-USB"}');
  const [result, setResult] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const [archive, setArchive] = useState(false);
  const versions = useLoader<Row[]>(() => (selected ? api('/policies/' + selected.id + '/versions') : Promise.resolve([])), [selected?.id, selected?.version]);
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  const set = (key: string, value: unknown) => setPolicy((now) => ({ ...now, [key]: value }));

  const run = async (work: () => Promise<unknown>, done: string, close = false) => {
    setBusy(true);
    try {
      await work();
      notify(done, 'success');
      onChanged();
      if (close) onClose();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  // A saved policy is only a draft: its card opens again at once, with the button that publishes it.
  const save = () =>
    run(
      async () => {
        const saved = await (selected ? api<Row>('/policies/' + selected.id + '?expected_version=' + selected.version, 'PUT', policy) : api<Row>('/policies', 'POST', policy));
        onSaved(saved.id);
      },
      'Сохранено как черновик. Чтобы политика начала действовать, нажмите «Опубликовать»',
      true,
    );
  const setStatus = (status: string, done: string) => run(() => api('/policies/' + selected!.id + '/status', 'POST', { status }), done, true);

  return (
    <SideSheet title={selected ? `${selected.name} · версия ${selected.version}` : 'Новая политика'} size="large" onClose={onClose}>
      <Stack>
        {selected && (
          <Actions>
            <StatusBadge value={selected.status} labels={policyStatusLabel} tones={policyStatusTone} />
            <Caption1>{state(selected)}</Caption1>
            {can('publish') && selected.status !== 'archived' && selected.published_version !== selected.version && (
              <Button appearance="primary" icon={<CaretRightOutlined />} disabled={busy} onClick={() => setStatus('active', 'Политика опубликована')}>
                {selected.published_version ? `Опубликовать v${selected.version}` : 'Опубликовать'}
              </Button>
            )}
            {can('publish') && selected.published_version && (
              <Button icon={<PauseOutlined />} disabled={busy} onClick={() => setStatus('paused', 'Политика приостановлена')}>
                Приостановить
              </Button>
            )}
            {can('publish') && selected.status !== 'archived' && (
              <Button icon={<InboxOutlined />} disabled={busy} onClick={() => setArchive(true)}>
                В архив
              </Button>
            )}
            {can('publish') && selected.status === 'archived' && (
              <Button icon={<CaretRightOutlined />} disabled={busy} onClick={() => setStatus('active', 'Политика опубликована снова')}>
                Опубликовать снова
              </Button>
            )}
          </Actions>
        )}
        <form
          className={form}
          onSubmit={(event) => {
            event.preventDefault();
            void save();
          }}
        >
          <fieldset disabled={!editable} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }} className={form}>
            <Field label="Название" required>
              <Input value={policy.name} minLength={3} required onChange={(_, data) => set('name', data.value)} placeholder="Например, Контроль внешних накопителей" />
            </Field>
            <Field label="Описание">
              <Textarea value={policy.description} resize="vertical" onChange={(_, data) => set('description', data.value)} />
            </Field>
            <FormGrid>
              <Field label="Канал">
                <Select value={policy.channel} onChange={(_, data) => set('channel', data.value)}>
                  {options({ usb: channelLabel.usb, file: channelLabel.file, web: channelLabel.web, email: channelLabel.email, print: channelLabel.print })}
                </Select>
              </Field>
              <Field label="Категория данных">
                <Select value={policy.category} onChange={(_, data) => set('category', data.value)}>
                  {options({ public: 'Публичная', internal: 'Внутренняя', confidential: 'Конфиденциальная', critical: 'Критически важная' })}
                </Select>
              </Field>
              <Field label="Условие">
                <Select value={policy.condition} onChange={(_, data) => set('condition', data.value)}>
                  {options(conditionLabel)}
                </Select>
              </Field>
              {policy.condition === 'classifier' ? (
                <Field label="Классификатор">
                  <Select value={policy.value} onChange={(_, data) => setPolicy((now) => ({ ...now, value: data.value, inspect_content: true }))}>
                    <option value="">Выберите классификатор</option>
                    {options(classifierLabel)}
                  </Select>
                </Field>
              ) : (
                <Field
                  label="Значение условия"
                  hint={
                    policy.condition === 'keyword' ? 'Слова через запятую' : policy.condition === 'extension' ? 'Расширения через запятую: xlsx, csv' : undefined
                  }
                >
                  <Input value={policy.value} disabled={['any', 'untrusted'].includes(policy.condition)} onChange={(_, data) => set('value', data.value)} />
                </Field>
              )}
              <Field label="Критичность">
                <Select value={policy.severity} onChange={(_, data) => set('severity', data.value)}>
                  {options(severityLabel)}
                </Select>
              </Field>
              <Field label="Режим">
                <Select value={policy.mode} onChange={(_, data) => set('mode', data.value)}>
                  {options(modeLabel)}
                </Select>
              </Field>
              {policy.channel === 'usb' && (
                <Field label="Действие USB" hint="Запрет применяется только режимом Block и только после испытания.">
                  <Select value={policy.usb_action} onChange={(_, data) => set('usb_action', data.value)}>
                    {options(usbActionLabel)}
                  </Select>
                </Field>
              )}
              {policy.channel === 'file' && (
                <Field label="Где применять">
                  <Select value={policy.location ?? 'any'} onChange={(_, data) => set('location', data.value)}>
                    {options(locationLabel)}
                  </Select>
                </Field>
              )}
              {policy.condition === 'classifier' && (
                <Field label="Минимум совпадений классификатора">
                  <Input type="number" min={1} max={1000} value={String(policy.minimum_matches)} onChange={(_, data) => set('minimum_matches', Number(data.value) || 1)} />
                </Field>
              )}
            </FormGrid>
            <SectionTitle>Область действия</SectionTitle>
            <Muted>Заполненные поля объединяются по «И». Пустая область — все устройства.</Muted>
            <FormGrid>
              <Field label="Подразделение">
                <Input value={policy.department} list="policy-departments" placeholder="Все подразделения" onChange={(_, data) => set('department', data.value)} />
              </Field>
              <Field label="Группа устройств">
                <Input value={policy.group} list="policy-groups" placeholder="Все группы" onChange={(_, data) => set('group', data.value)} />
              </Field>
              <Field label="Устройства: UUID через запятую" hint="Режим Block требует явный список испытанных устройств.">
                <Input value={(policy.endpoint_ids ?? []).join(', ')} onChange={(_, data) => set('endpoint_ids', split(data.value))} />
              </Field>
              <Field label="Исключения" hint="Подстроки пути, имени файла, домена или серийного номера через запятую.">
                <Input value={(policy.exceptions ?? []).join(', ')} onChange={(_, data) => set('exceptions', split(data.value))} />
              </Field>
              <Field label="Дата начала действия" hint="Пусто — сразу после публикации.">
                <Input type="datetime-local" value={isoToLocal(policy.effective_from ?? '')} onChange={(_, data) => set('effective_from', localToIso(data.value))} />
              </Field>
            </FormGrid>
            <datalist id="policy-departments">
              {(departments.data ?? []).map((item) => (
                <option key={item.id} value={item.name} />
              ))}
            </datalist>
            <datalist id="policy-groups">
              {(groups.data ?? []).map((item) => (
                <option key={item.id} value={item.name} />
              ))}
            </datalist>
            {(policy.channel === 'file' || policy.channel === 'web') && (
              <Checkbox
                label="Разрешить агенту проверять содержимое файлов этой политикой"
                checked={Boolean(policy.inspect_content)}
                onChange={(_, data) => set('inspect_content', Boolean(data.checked))}
              />
            )}
            <Checkbox label="Создавать инцидент при совпадении" checked={Boolean(policy.create_incident)} onChange={(_, data) => set('create_incident', Boolean(data.checked))} />
            <Checkbox
              label="Показывать пользователю компьютера уведомление при срабатывании"
              checked={Boolean(policy.notify_user)}
              onChange={(_, data) => set('notify_user', Boolean(data.checked))}
            />
          </fieldset>
          {['block', 'approval'].includes(policy.mode) && (
            <Note intent="warning">
              {policy.channel === 'file'
                ? 'Block для файлов действует на съёмных носителях (выберите «Только запись на съёмный носитель» или «…на недоверенный носитель»): файл, подошедший под правило, агент через 1–3 секунды после записи убирает с носителя в карантин на компьютере. Это не перехват в момент копирования. Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.'
                : policy.channel === 'web'
                  ? 'Block для браузера: файл, который выбирают, перетаскивают или вставляют на сайте (веб-мессенджер, почта, облачный диск), сначала проверяет агент; подошедший под правило файл до сайта не доходит. Нужны агент на компьютере и расширение University DLP в браузере; отдельные программы-мессенджеры так не проверяются. Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.'
                  : 'Block для USB публикуется только с действием запрета, условием «любое событие», без исключений и для явно перечисленных устройств с действующим протоколом физического испытания. Approval можно сохранить в черновике, но опубликовать нельзя.'}
            </Note>
          )}
          {editable && (
            <div>
              <Button appearance="primary" type="submit" disabled={busy}>
                Сохранить черновик
              </Button>
            </div>
          )}
        </form>

        {editable && (
          <>
            <SectionTitle>Проверка правила и области</SectionTitle>
            <Field label="Метаданные тестового события · JSON">
              <Textarea value={sample} resize="vertical" onChange={(_, data) => setSample(data.value)} />
            </Field>
            <div>
              <Button
                onClick={async () => {
                  try {
                    setResult(await api<Row>('/policies/test', 'POST', { policy, event_type: policy.channel + '.test', details: JSON.parse(sample) }));
                  } catch (problem) {
                    notify(problem instanceof SyntaxError ? 'Метаданные должны быть корректным JSON' : (problem as Error).message, 'error');
                  }
                }}
              >
                Тестировать
              </Button>
            </div>
            {result && (
              <Note intent={result.matched ? 'warning' : 'info'}>
                <Text weight="semibold">{result.matched ? 'Правило сработало' : 'Совпадений нет'}</Text>
                <div>Область: {result.scope.length ? result.scope.join(', ') : 'нет подходящих устройств'}.</div>
                <div>{result.note}</div>
              </Note>
            )}
          </>
        )}

        {selected && can('publish') && (
          <>
            <SectionTitle>Проверка версии</SectionTitle>
            <Muted>Критическую или блокирующую версию перед публикацией нужно подтвердить: проверьте условие и область действия, затем нажмите кнопку.</Muted>
            <div>
              <Button
                disabled={busy}
                onClick={() =>
                  run(
                    () =>
                      api('/policies/' + selected.id + '/review', 'POST', {
                        version: selected.version,
                        comment: 'Проверены условия, область применения и результаты контрольного сценария',
                      }),
                    'Версия согласована',
                  )
                }
              >
                Подтвердить проверку этой версии
              </Button>
            </div>
          </>
        )}

        {selected && (
          <>
            <SectionTitle>История версий</SectionTitle>
            {(versions.data ?? []).map((version) => (
              <Actions key={version.version}>
                <Text weight="semibold">Версия {version.version}</Text>
                <Caption1>
                  {version.author} · {formatDateTime(version.created_at)}
                </Caption1>
                {editable && version.version !== selected.version && (
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() => run(() => api('/policies/' + selected.id + '/rollback/' + version.version, 'POST'), 'Версия восстановлена как новый черновик', true)}
                  >
                    Восстановить
                  </Button>
                )}
              </Actions>
            ))}
          </>
        )}
      </Stack>
      {archive && selected && (
        <Confirm
          title="Архивировать политику"
          confirmLabel="Перенести в архив"
          busy={busy}
          onClose={() => setArchive(false)}
          onConfirm={() => setStatus('archived', 'Политика перенесена в архив')}
        >
          Политика «{selected.name}» перестанет доставляться агентам и применяться к событиям. История версий и связанные инциденты сохраняются.
        </Confirm>
      )}
    </SideSheet>
  );
}

/** Manual check of one document against the published file policies. Nothing is stored. */
function InspectDialog({ onClose }: { onClose: () => void }) {
  const [result, setResult] = useState<Row | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title="Проверка содержимого документа"
      onClose={onClose}
      onSubmit={async (target) => {
        setBusy(true);
        setError('');
        try {
          setResult(await api<Row>('/inspection', 'POST', new FormData(target)));
        } catch (problem) {
          setError((problem as Error).message);
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          Проверить содержимое
        </Button>
      }
    >
      <Stack>
        <Muted>TXT, CSV, LOG, PDF, DOCX, XLSX, PPTX до 1 МиБ. Документ и извлечённый текст не сохраняются. Проверяются опубликованные файловые политики.</Muted>
        <FileField label="Документ" name="file" required />
        <ErrorBar message={error} />
        {result && (
          <Note intent={result.status === 'inspected' ? (result.matches.length ? 'warning' : 'success') : 'warning'}>
            <Text weight="semibold">{result.status === 'inspected' ? 'Проверка выполнена' : 'Содержимое не проверено'}</Text>
            <div>{result.reason || result.note}</div>
            {result.matches.map((match: Row) => (
              <div key={match.id}>
                {match.name} · {severityLabel[match.severity]}
              </div>
            ))}
            {result.status === 'inspected' && !result.matches.length && <div>Совпадений с опубликованными правилами нет.</div>}
          </Note>
        )}
      </Stack>
    </Modal>
  );
}

const columns: Column<Row>[] = [
  { key: 'name', title: 'Политика', render: (p) => <Cell primary={p.name} secondary={p.description} truncate />, sort: (p) => p.name },
  { key: 'channel', title: 'Канал', render: (p) => channelLabel[p.channel], sort: (p) => p.channel, width: '170px' },
  { key: 'scope', title: 'Область', render: scope },
  { key: 'severity', title: 'Критичность', render: (p) => <SeverityBadge value={p.severity} />, sort: (p) => severityOrder[p.severity] ?? 9, width: '130px' },
  { key: 'mode', title: 'Режим', render: (p) => <ToneBadge tone={p.mode === 'block' ? 'danger' : 'subtle'}>{String(p.mode).toUpperCase()}</ToneBadge>, sort: (p) => p.mode, width: '110px' },
  {
    key: 'status',
    title: 'Состояние',
    render: (p) => <Cell primary={<StatusBadge value={p.status} labels={policyStatusLabel} tones={policyStatusTone} />} secondary={state(p)} />,
    sort: (p) => p.status,
    width: '230px',
  },
];

const templateStateLabel: Record<string, string> = { ...policyStatusLabel, absent: 'Не включена', removed: 'Удалена' };
const templateStateTone = { ...policyStatusTone, absent: 'warning', removed: 'subtle' } as typeof policyStatusTone;

/**
 * Ready-made policies: the set the server brings, so that protection does not start with composing rules.
 * One button publishes whatever of the set was never switched on here; afterwards they are ordinary policies.
 */
function TemplatesDialog({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const { can, notify } = useApp();
  const templates = useLoader<Row[]>(() => api('/policy-templates'), []);
  const [busy, setBusy] = useState(false);
  const missing = (templates.data ?? []).filter((item) => item.state === 'absent').length;
  return (
    <Modal
      title="Готовые политики"
      onClose={onClose}
      actions={
        can('publish') && missing > 0 ? (
          <Button
            appearance="primary"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                const done = await api<Row>('/policy-templates/apply', 'POST', {});
                notify(done.published.length ? `Включено политик: ${done.published.length}` : 'Все готовые политики уже были включены', 'success');
                await templates.reload();
                onChanged();
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            }}
          >
            {`Включить недостающие (${missing})`}
          </Button>
        ) : undefined
      }
    >
      <Stack>
        <Muted>
          Набор, с которым система защищает сразу после установки. Блокирующие политики убирают файл со съёмного носителя в карантин на компьютере; доверенные носители из раздела «Съёмные
          носители» не затрагиваются. Каждую политику потом можно изменить, приостановить или отправить в архив — заново она сама не включится.
        </Muted>
        <ErrorBar message={templates.error} onRetry={templates.reload} />
        {(templates.data ?? []).map((item) => (
          <div key={item.key}>
            <Actions>
              <Text weight="semibold">{item.policy.name}</Text>
              <StatusBadge value={item.state} labels={templateStateLabel} tones={templateStateTone} />
            </Actions>
            <Muted>{item.why}</Muted>
          </div>
        ))}
      </Stack>
    </Modal>
  );
}

export function PoliciesPage() {
  const { can } = useApp();
  const [search, setSearch] = useState('');
  const [channel, setChannel] = useState('');
  const [status, setStatus] = useState('');
  const [params] = useState(routeParams);
  const [open, setOpen] = useState<Row | null | 'new'>(params.has('new') ? 'new' : null);
  const [inspect, setInspect] = useState(false);
  const [templates, setTemplates] = useState(false);
  const list = useLoader<Row[]>(() => api('/policies'), [], 60);
  // A link from the search names a policy; its card opens as soon as the list has arrived.
  const wanted = useRef(params.get('open'));
  useEffect(() => {
    const found = wanted.current && list.data?.find((policy) => policy.id === wanted.current);
    if (found) {
      wanted.current = null;
      setOpen(found);
    }
  }, [list.data]);
  const matching = (list.data ?? []).filter((policy) => (!search || policy.name.toLowerCase().includes(search.toLowerCase())) && (!channel || policy.channel === channel));
  const rows = matching.filter((policy) => !status || policy.status === status);
  const statusFilters = Object.entries(policyStatusLabel)
    .map(([value, label]) => ({ value, label, count: matching.filter((policy) => policy.status === value).length }))
    .filter((option) => option.count > 0 || option.value === status);
  return (
    <Page
      title="Политики"
      description="Правила обнаружения, область их действия и публикация."
      actions={
        <>
          <RefreshButton onClick={list.reload} />
          <Button icon={<SafetyCertificateOutlined />} onClick={() => setTemplates(true)}>
            Готовые политики
          </Button>
          {can('policies') && (
            <Button icon={<FileSearchOutlined />} onClick={() => setInspect(true)}>
              Проверить документ
            </Button>
          )}
          {can('policies') && (
            <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setOpen('new')}>
              Создать политику
            </Button>
          )}
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        lead={<QuickFilters label="Состояние политики" value={status} onChange={setStatus} options={[{ value: '', label: 'Все', count: matching.length }, ...statusFilters]} />}
        actions={
          <Filters>
            <Search placeholder="Название" value={search} onChange={setSearch} />
            <FilterSelect aria-label="Канал" value={channel} onChange={(_, data) => setChannel(data.value)}>
              <option value="">Все каналы</option>
              {options({ usb: channelLabel.usb, file: channelLabel.file, web: channelLabel.web, email: channelLabel.email, print: channelLabel.print })}
            </FilterSelect>
          </Filters>
        }
      >
        <DataTable
          label="Политики"
          columns={columns}
          rows={rows}
          rowKey={(row) => row.id}
          onOpen={setOpen}
          activeKey={open && open !== 'new' ? open.id : undefined}
          loading={list.loading}
          empty={<EmptyState title="Политик нет" hint="Нажмите «Готовые политики», чтобы включить рекомендуемый набор, или создайте свою." />}
        />
      </Panel>
      {open && <PolicySheet key={open === 'new' ? 'new' : open.id + open.version} selected={open === 'new' ? null : open} onClose={() => setOpen(null)} onChanged={list.reload} onSaved={(id) => (wanted.current = id)} />}
      {inspect && <InspectDialog onClose={() => setInspect(false)} />}
      {templates && <TemplatesDialog onClose={() => setTemplates(false)} onChanged={list.reload} />}
    </Page>
  );
}
