import { useEffect, useRef, useState } from 'react';
import { Icon } from '../components/icons';
import { api, ApiError, isoToLocal, localToIso, withRequestDeadline, type Row } from '../services/api';
import { routeParams, useLoader } from '../services/hooks';
import {
  applicationLabel,
  channelLabel,
  classifierLabel,
  conditionLabel,
  formatDateTime,
  formatLabel,
  unreadReasonLabel,
  locationLabel,
  modeLabel,
  policyChannels,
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
  PlainList,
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
  ListInput,
  MultiSelect,
  Select,
  Text,
  Textarea,
} from '../components/ui';
import { tr } from '../services/i18n';

const siteCategoryLabel: Record<string, string> = {
  cloud: tr("облачные хранилища"),
  webmail: tr("веб-почта"),
  ai: tr("ИИ-сервисы"),
  filesharing: tr("файлообменники"),
  messengers: tr("веб-мессенджеры"),
};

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
  ad_groups: [],
  exceptions: [],
  sites: [],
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

function scope(policy: Row): string {
  const parts = [
    policy.department,
    policy.group && tr("группа ") + policy.group,
    policy.ad_groups?.length && tr("группы AD: {0}", policy.ad_groups.join(', ')),
    policy.endpoint_ids?.length && tr("устройств: {0}", policy.endpoint_ids.length),
  ].filter(Boolean);
  return parts.length ? parts.join(' · ') : tr("Все устройства");
}

/** What is in force for a policy: the published version, or that only a draft exists. */
function state(policy: Row): string {
  if (!policy.published_version) return tr("черновик v{0}", policy.version);
  const scheduled = policy.published_effective_from && new Date(policy.published_effective_from) > new Date();
  const published = tr("действует v{0}", policy.published_version) + (scheduled ? tr(" с {0}", formatDateTime(policy.published_effective_from, true)) : '');
  return policy.published_version === policy.version ? published : tr("{0} · черновик v{1}", published, policy.version);
}

function options(labels: Record<string, string>) {
  return Object.entries(labels).map(([value, label]) => (
    <option key={value} value={value}>
      {label}
    </option>
  ));
}

const channelOptions = () => options(Object.fromEntries(policyChannels.map((channel) => [channel, channelLabel[channel]])));
const clipboardSample = '{"inspection_status": "inspected", "classifications": [{"id": "kz_iin", "count": 1}]}';
const downloadSample = '{"filename": "sample.txt", "domain": "example.org", "inspection_status": "inspected", "classifications": [{"id": "kz_iin", "count": 1}]}';
const clipboardModes = { audit: modeLabel.audit, alert: modeLabel.alert, block: tr("Block — очистка буфера обмена") };
const downloadModes = { audit: modeLabel.audit, alert: modeLabel.alert, block: tr("Block — карантин и предупреждение") };

/** The conditions a channel works with: programs are named by a list, everything else by the other conditions. */
const conditionsOf = (channel: string) =>
  Object.fromEntries(
    Object.entries(conditionLabel).filter(
      ([condition]) =>
        (condition === 'application') === (channel === 'app') &&
        !(['screen', 'clipboard'].includes(channel) && ['extension', 'untrusted', 'uninspected'].includes(condition)) &&
        !(channel === 'download' && condition === 'untrusted'),
    ),
  );

function PolicySheet({ selected, onClose, onChanged, onSaved }: { selected: Row | null; onClose: () => void; onChanged: () => void; onSaved: (id: string) => void }) {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const editable = can('policies');
  const [policy, setPolicy] = useState<Row>(selected ? { ...blank, ...selected } : blank);
  const [sample, setSample] = useState(selected?.channel === 'download' ? downloadSample : selected?.channel === 'clipboard' ? clipboardSample : '{"trusted": false, "serial": "TEST-USB"}');
  const [result, setResult] = useState<Row | null>(null);
  const [simulating, setSimulating] = useState(false);
  const simulation = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [archive, setArchive] = useState(false);
  const download = policy.channel === 'download';
  const versions = useLoader<Row[]>(() => (selected ? api('/policies/' + selected.id + '/versions') : Promise.resolve([])), [selected?.id, selected?.version]);
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  const siteCategories = useLoader<Row[]>(() => (policy.channel === 'web' ? api('/site-categories') : Promise.resolve([])), [policy.channel]);
  // Reference documents and exports for the conditions on them; asked only when such a condition is chosen.
  const sets = useLoader<Row[]>(() => (['fingerprint', 'edm'].includes(policy.condition) ? api('/content-sets') : Promise.resolve([])), [policy.condition]);
  useEffect(() => () => simulation.current?.abort(), []);

  const clearSimulation = () => {
    simulation.current?.abort();
    simulation.current = null;
    setResult(null);
    setSimulating(false);
  };
  const changePolicy = (update: (now: Row) => Row) => {
    clearSimulation();
    setPolicy(update);
  };
  const set = (key: string, value: unknown) => changePolicy((now) => ({ ...now, [key]: value }));
  // The channel of programs has a condition of its own, and its rule has no content or place to inspect.
  const setChannel = (channel: string) => {
    changePolicy((now) => {
      if (channel === 'app') return { ...now, channel, condition: 'application', value: '', inspect_content: false, location: 'any' };
      if (channel === 'clipboard') {
        return {
          ...now,
          channel,
          condition: 'classifier',
          value: now.condition === 'classifier' ? now.value : '',
          inspect_content: true,
          location: 'any',
          usb_action: 'observe',
          sites: [],
          exceptions: [],
          mode: now.mode === 'approval' ? 'alert' : now.mode,
        };
      }
      if (channel === 'download') {
        const keepCondition = now.condition in conditionsOf(channel);
        return {
          ...now,
          channel,
          condition: keepCondition ? now.condition : 'classifier',
          value: keepCondition ? now.value : '',
          inspect_content: true,
          location: 'any',
          usb_action: 'observe',
          sites: [],
          mode: now.mode === 'approval' ? 'alert' : now.mode,
        };
      }
      return now.channel === 'app' ? { ...now, channel, condition: 'any', value: '' } : { ...now, channel };
    });
    if (channel === 'app') setSample('{"application": "telegram", "program": "Telegram.exe"}');
    if (channel === 'screen') setSample('{"how": "clipboard", "program": "SnippingTool.exe", "classifications": [{"id": "kz_iin", "count": 1}]}');
    if (channel === 'clipboard') setSample(clipboardSample);
    if (channel === 'download') setSample(downloadSample);
  };

  const simulate = async () => {
    if (simulation.current) return;
    const request = new AbortController();
    simulation.current = request;
    setSimulating(true);
    setResult(null);
    try {
      const event_type = download ? 'file.download' : policy.channel === 'clipboard' ? 'clipboard.copy' : policy.channel + '.test';
      const details = JSON.parse(sample);
      const answer = await withRequestDeadline(
        (signal) => api<Row>('/policies/test', 'POST', { policy, event_type, details }, { signal }),
        30_000,
        request.signal,
      );
      if (!request.signal.aborted) setResult(answer);
    } catch (problem) {
      if (request.signal.aborted) return;
      if (problem instanceof SyntaxError) notify(tr("Метаданные должны быть корректным JSON"), 'error');
      else notify(problem instanceof ApiError ? problem.message : tr("Не удалось выполнить запрос"), 'error');
    } finally {
      if (simulation.current === request) {
        simulation.current = null;
        setSimulating(false);
      }
    }
  };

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
      tr("Сохранено как черновик. Чтобы политика начала действовать, нажмите «Опубликовать»"),
      true,
    );
  const setStatus = (status: string, done: string) => run(() => api('/policies/' + selected!.id + '/status', 'POST', { status }), done, true);
  // PL-05: the check before publication; what it finds is shown and the officer decides (a repetition or an invalid
  // condition cannot be published at all).
  const [check, setCheck] = useState<{ findings: Row[]; can_publish: boolean; done: string } | null>(null);
  const publish = async (done: string) => {
    setBusy(true);
    try {
      const answer = await api<Row>('/policies/check', 'POST', { id: selected!.id });
      const serious = (answer.findings as Row[]).filter((finding) => finding.kind !== 'overlap');
      if (serious.length === 0) {
        // Rules that only overlap (both register the same data) are told, not asked about.
        const overlaps = (answer.findings as Row[]).map((finding) => finding.policy).join(', ');
        setBusy(false);
        await setStatus('active', overlaps ? done + tr(". Те же данные отмечает: {0}", overlaps) : done);
        return;
      }
      setCheck({ findings: answer.findings, can_publish: answer.can_publish, done });
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  // PL-06: the rule as it is in the form, tried on a set of control documents.
  const [corpus, setCorpus] = useState<Row | null>(null);

  return (
    <SideSheet title={selected ? tr("{0} · версия {1}", selected.name, selected.version) : tr("Новая политика")} size="large" onClose={onClose}>
      <Stack>
        {selected && (
          <Actions>
            <StatusBadge value={selected.status} labels={policyStatusLabel} tones={policyStatusTone} />
            <Caption1>{state(selected)}</Caption1>
            {can('publish') && selected.status !== 'archived' && selected.published_version !== selected.version && (
              <Button appearance="primary" icon={<Icon name="play_arrow" />} disabled={busy} onClick={() => void publish(tr("Политика опубликована"))}>
                {selected.published_version ? tr("Опубликовать v{0}", selected.version) : tr("Опубликовать")}
              </Button>
            )}
            {can('publish') && selected.published_version && (
              <Button icon={<Icon name="pause" />} disabled={busy} onClick={() => setStatus('paused', tr("Политика приостановлена"))}>
                
                {tr("Приостановить")}
              </Button>
            )}
            {can('publish') && selected.status !== 'archived' && (
              <Button icon={<Icon name="archive" />} disabled={busy} onClick={() => setArchive(true)}>
                
                {tr("В архив")}
              </Button>
            )}
            {can('publish') && selected.status === 'archived' && (
              <Button icon={<Icon name="play_arrow" />} disabled={busy} onClick={() => void publish(tr("Политика опубликована снова"))}>
                
                {tr("Опубликовать снова")}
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
            <Field label={tr("Название")} required>
              <Input value={policy.name} minLength={3} required onChange={(_, data) => set('name', data.value)} placeholder={tr("Например, Контроль внешних накопителей")} />
            </Field>
            <Field label={tr("Описание")}>
              <Textarea value={policy.description} resize="vertical" onChange={(_, data) => set('description', data.value)} />
            </Field>
            <FormGrid>
              <Field label={tr("Канал")}>
                <Select value={policy.channel} onChange={(_, data) => setChannel(data.value)}>
                  {channelOptions()}
                </Select>
              </Field>
              <Field label={tr("Категория данных")}>
                <Select value={policy.category} onChange={(_, data) => set('category', data.value)}>
                  {options({ public: tr("Публичная"), internal: tr("Внутренняя"), confidential: tr("Конфиденциальная"), critical: tr("Критически важная") })}
                </Select>
              </Field>
              <Field label={tr("Условие")}>
                <Select value={policy.condition} onChange={(_, data) => set('condition', data.value)}>
                  {options(conditionsOf(policy.channel))}
                </Select>
              </Field>
              {policy.condition === 'application' ? (
                <Field
                  label={tr("Программы")}
                  hint={tr("Мессенджеры и ИИ-приложения из списка. Другую программу укажите именем её файла: введите, например, anydesk.exe и нажмите Enter. До 20 программ.")}
                >
                  <MultiSelect
                    allowNew
                    placeholder={tr("Выберите или введите")}
                    value={String(policy.value || '')
                      .split(',')
                      .filter(Boolean)}
                    onChange={(values) => set('value', values.map((item) => item.trim().toLowerCase()).filter(Boolean).join(','))}
                  >
                    {options(applicationLabel)}
                  </MultiSelect>
                </Field>
              ) : policy.condition === 'fingerprint' || policy.condition === 'edm' ? (
                <Field
                  label={policy.condition === 'fingerprint' ? tr("Эталонный документ") : tr("Выгрузка")}
                  hint={(sets.data ?? []).some((s) => s.kind === policy.condition && s.status === 'active') ? undefined : tr("Сначала добавьте его в разделе «Эталоны и выгрузки».")}
                >
                  <Select value={policy.value} onChange={(_, data) => changePolicy((now) => ({ ...now, value: data.value, inspect_content: true }))}>
                    <option value="">{tr("Выберите")}</option>
                    {(sets.data ?? [])
                      .filter((s) => s.kind === policy.condition && s.status === 'active')
                      .map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name}
                        </option>
                      ))}
                  </Select>
                </Field>
              ) : policy.condition === 'uninspected' ? (
                <Field
                  label={tr("Причины, по которым файл не проверен")}
                  hint={tr("Ничего не выбрано — любая причина. Обычно блокируют только зашифрованные: архив или документ с паролем нельзя проверить.")}
                >
                  <MultiSelect
                    placeholder={tr("Любая причина")}
                    value={String(policy.value || '')
                      .split(',')
                      .filter(Boolean)}
                    onChange={(values) => changePolicy((now) => ({ ...now, value: values.join(','), inspect_content: true }))}
                  >
                    {options(unreadReasonLabel)}
                  </MultiSelect>
                </Field>
              ) : policy.condition === 'classifier' ? (
                <Field label={tr("Классификатор")}>
                  <Select value={policy.value} onChange={(_, data) => changePolicy((now) => ({ ...now, value: data.value, inspect_content: true }))}>
                    <option value="">{tr("Выберите классификатор")}</option>
                    {options(classifierLabel)}
                  </Select>
                </Field>
              ) : (
                <Field
                  label={tr("Значение условия")}
                  hint={
                    policy.condition === 'keyword' ? tr("Слова через запятую") : policy.condition === 'extension' ? tr("Расширения через запятую: xlsx, csv") : undefined
                  }
                >
                  <Input value={policy.value} disabled={['any', 'untrusted'].includes(policy.condition)} onChange={(_, data) => set('value', data.value)} />
                </Field>
              )}
              <Field label={tr("Критичность")}>
                <Select value={policy.severity} onChange={(_, data) => set('severity', data.value)}>
                  {options(severityLabel)}
                </Select>
              </Field>
              <Field label={tr("Режим")}>
                <Select value={policy.mode} onChange={(_, data) => set('mode', data.value)}>
                  {options(download ? downloadModes : policy.channel === 'clipboard' ? clipboardModes : modeLabel)}
                </Select>
              </Field>
              {policy.channel === 'usb' && (
                <Field label={tr("Действие USB")} hint={tr("Запрет применяется только режимом Block и только после испытания.")}>
                  <Select value={policy.usb_action} onChange={(_, data) => set('usb_action', data.value)}>
                    {options(usbActionLabel)}
                  </Select>
                </Field>
              )}
              {policy.channel === 'file' && (
                <Field label={tr("Где применять")}>
                  <Select value={policy.location ?? 'any'} onChange={(_, data) => set('location', data.value)}>
                    {options(locationLabel)}
                  </Select>
                </Field>
              )}
              {(policy.condition === 'fingerprint' || policy.condition === 'edm') && (
                <Field
                  label={policy.condition === 'fingerprint' ? tr("Доля документа, %") : tr("Строк выгрузки, не меньше")}
                  hint={policy.condition === 'fingerprint' ? tr("Сколько процентов эталона должно быть в файле: 100 — полная копия, 20 — заметная выдержка.") : undefined}
                >
                  <Input
                    type="number"
                    min={1}
                    max={policy.condition === 'fingerprint' ? 100 : 100000}
                    value={String(policy.minimum_matches)}
                    onChange={(_, data) => set('minimum_matches', Number(data.value) || 1)}
                  />
                </Field>
              )}
              {policy.condition === 'classifier' && (
                <Field label={tr("Минимум совпадений классификатора")}>
                  <Input type="number" min={1} max={1000} value={String(policy.minimum_matches)} onChange={(_, data) => set('minimum_matches', Number(data.value) || 1)} />
                </Field>
              )}
            </FormGrid>
            <SectionTitle>{tr("Область действия")}</SectionTitle>
            <Muted>{tr("Заполненные поля объединяются по «И». Пустая область — все устройства.")}</Muted>
            <FormGrid>
              <Field label={tr("Подразделение")}>
                <Input value={policy.department} list="policy-departments" placeholder={tr("Все подразделения")} onChange={(_, data) => set('department', data.value)} />
              </Field>
              <Field label={tr("Группа устройств")}>
                <Input value={policy.group} list="policy-groups" placeholder={tr("Все группы")} onChange={(_, data) => set('group', data.value)} />
              </Field>
              <Field label={tr("Группы пользователей AD")} hint={tr("Через запятую: «ДОМЕН\\группа» или «группа». Правило действует, пока за компьютером работает человек из одной из групп; агент сообщает группы при каждом выходе на связь.")}>
                <ListInput value={policy.ad_groups ?? []} placeholder={tr("Все пользователи")} onChange={(items) => set('ad_groups', items)} />
              </Field>
              <Field label={tr("Устройства: UUID через запятую")} hint={download || policy.channel === 'clipboard' ? undefined : tr("Режим Block требует явный список испытанных устройств.")}>
                <ListInput value={policy.endpoint_ids ?? []} onChange={(items) => set('endpoint_ids', items)} />
              </Field>
              {policy.channel === 'web' && (
                <Field label={tr("Сайты")} hint={tr("Пусто — все сайты. Категория или домен: правило действует на этих сайтах и их поддоменах. Правило для ИИ-сервиса действует и на его настольное приложение (ChatGPT, Claude, Copilot): агент проверяет буфер обмена.")}>
                  <MultiSelect
                    allowNew
                    placeholder={tr("Категория или домен")}
                    value={policy.sites ?? []}
                    onChange={(values) => set('sites', values.map((item) => item.trim().toLowerCase()).filter(Boolean))}
                  >
                    {(siteCategories.data ?? []).map((category) => (
                      <option key={category.key} value={'category:' + category.key}>
                        {tr("Категория: {0}", siteCategoryLabel[category.key] ?? category.name)}
                      </option>
                    ))}
                  </MultiSelect>
                </Field>
              )}
              {policy.channel !== 'clipboard' && (
                <Field label={tr("Исключения")} hint={tr("Подстроки пути, имени файла, домена или серийного номера через запятую.")}>
                  <ListInput value={policy.exceptions ?? []} onChange={(items) => set('exceptions', items)} />
                </Field>
              )}
              <Field label={tr("Дата начала действия")} hint={tr("Пусто — сразу после публикации.")}>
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
            {(policy.channel === 'file' || policy.channel === 'web' || download) && (
              <Checkbox
                label={tr("Разрешить агенту проверять содержимое файлов этой политикой")}
                checked={Boolean(policy.inspect_content)}
                onChange={(_, data) => set('inspect_content', Boolean(data.checked))}
              />
            )}
            <Checkbox label={tr("Создавать инцидент при совпадении")} checked={Boolean(policy.create_incident)} onChange={(_, data) => set('create_incident', Boolean(data.checked))} />
            {(!download || policy.mode !== 'block') && (
              <Checkbox
                label={tr("Показывать пользователю компьютера уведомление при срабатывании")}
                checked={Boolean(policy.notify_user)}
                onChange={(_, data) => set('notify_user', Boolean(data.checked))}
              />
            )}
          </fieldset>
          {download && (
            <Note intent={policy.mode === 'block' ? 'warning' : 'info'}>
              {tr("Агент Windows проверяет завершённые загрузки Chrome и Edge в папках, настроенных при установке агента. При совпадении в режиме Block агент помещает файл в карантин и показывает предупреждение на компьютере.")}
            </Note>
          )}
          {!download && ['block', 'approval'].includes(policy.mode) && (
            <Note intent="warning">
              {policy.channel === 'clipboard'
                ? tr("Агент Windows версии 0.9.12 и новее проверяет текст после копирования и очищает буфер обмена при совпадении. Пустая область действия охватывает все устройства с поддержкой этой политики.")
                : policy.channel === 'web' && policy.mode === 'approval'
                ? tr("Approval для браузера: файл или текст, подошедший под правило, не уходит на сайт, а человек может прямо в окне, которое об этом сообщает, запросить разрешение и написать, зачем нужна отправка. Запрос приходит в раздел «Согласования отправки»; после разрешения то же содержимое на тот же сайт с этого компьютера проходит до конца срока. Нужны агент 0.9.10 и новее и расширение University DLP 0.5.6 и новее. В настольных приложениях содержимое убирается из буфера обмена без запроса. Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.")
                : policy.channel === 'email'
                ? tr("Block и Approval для почты выполняет почтовый сервер, подключённый в разделе «Почтовые сервисы»: Block — отказ принять письмо, Approval — задержка письма до решения в разделе «Почта». Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.")
                : policy.channel === 'screen'
                ? tr("Block для снимков экрана: каждую картинку, попавшую в буфер обмена (PrintScreen, Win+Shift+S, «Ножницы», любая программа), и каждый файл в папке «Снимки экрана» агент 0.9.6 и новее читает распознаванием текста; подошедший под правило снимок он убирает — из буфера обмена навсегда, файл удаляет — и показывает человеку причину. Сторонние программы снимков (Lightshot, Gyazo и другие) закрывает готовая политика канала «Программы». Фото экрана телефоном так не остановить: для этого водяной знак. Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.")
                : policy.channel === 'app'
                ? tr("Block для программ: программу из списка агент закрывает через 1–2 секунды после запуска, каждый запуск попадает в события. Это не запрет самого запуска. Укажите подразделения, группы или компьютеры: без области запрет действует везде. Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.")
                : policy.channel === 'file' && policy.location === 'cloud'
                ? tr("Block для папок облачных дисков: файл, подошедший под правило, агент 0.9.10 и новее через несколько секунд после записи убирает из папки OneDrive, Google Диска, Dropbox или Яндекс Диска в карантин на компьютере. Программа облака после этого удалит файл и из облака (обычно в его корзину); если она успела отправить файл раньше, он побывал в облаке. Правило действует и на файлы, которые пришли в папку из облака с другого устройства. Начните с режима Alert и посмотрите события «Запись в папку облачного диска». Вернуть файл — «Съёмные носители → Карантин». Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.")
                : policy.channel === 'file'
                ? tr("Block для файлов действует на съёмных носителях (выберите «Только запись на съёмный носитель» или «…на недоверенный носитель»): файл, подошедший под правило, агент через 1–3 секунды после записи убирает с носителя в карантин на компьютере. Это не перехват в момент копирования. Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.")
                : policy.channel === 'web'
                  ? tr("Block для браузера: файл, который выбирают, перетаскивают или вставляют на сайте (веб-мессенджер, почта, облачный диск), сначала проверяет агент; подошедший под правило файл до сайта не доходит. Нужны агент на компьютере и расширение University DLP в браузере; отдельные программы-мессенджеры так не проверяются. В настольных ИИ-приложениях (ChatGPT, Claude, Copilot и другие) то же правило действует через буфер обмена: текст, скопированный файл или снимок экрана агент убирает из буфера, пока приложение открыто перед человеком. Перед публикацией подтвердите версию в разделе «Проверка версии» ниже.")
                  : tr("Block для USB публикуется только с действием запрета, условием «любое событие», без исключений и для явно перечисленных устройств с действующим протоколом физического испытания. Approval можно сохранить в черновике, но опубликовать нельзя.")}
            </Note>
          )}
          {editable && (
            <div>
              <Button appearance="primary" type="submit" disabled={busy}>
                
                {tr("Сохранить черновик")}
              </Button>
            </div>
          )}
        </form>

        {editable && (
          <>
            <SectionTitle>{tr("Проверка правила и области")}</SectionTitle>
            <Field label={tr("Метаданные тестового события · JSON")}>
              <Textarea
                value={sample}
                resize="vertical"
                onChange={(_, data) => {
                  clearSimulation();
                  setSample(data.value);
                }}
              />
            </Field>
            <div>
              <Button loading={simulating} disabled={simulating} onClick={() => void simulate()}>
                {tr("Тестировать")}
              </Button>
            </div>
            {result && (
              <Note intent={result.matched ? 'warning' : 'info'}>
                <Text weight="semibold">{result.matched ? tr("Правило сработало") : tr("Совпадений нет")}</Text>
                <div>{tr("Область:")} {result.scope.length ? result.scope.join(', ') : tr("нет подходящих устройств")}.</div>
                <div>{result.note}</div>
              </Note>
            )}
            <SectionTitle>{tr("Тест на контрольном наборе документов")}</SectionTitle>
            <Muted>{tr("Загрузите до 50 документов: правило из формы проверит каждый теми же средствами, что и агент, и покажет, сколько совпало. Документы не сохраняются.")}</Muted>
            <form
              className={form}
              onSubmit={async (event) => {
                event.preventDefault();
                const data = new FormData(event.currentTarget);
                data.set('policy', JSON.stringify(policy));
                setBusy(true);
                try {
                  setCorpus(await api<Row>('/policies/corpus-test', 'POST', data));
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                } finally {
                  setBusy(false);
                }
              }}
            >
              <FileField label={tr("Документы")} name="files" multiple required />
              <div>
                <Button type="submit" disabled={busy}>
                  {tr("Проверить на наборе")}
                </Button>
              </div>
            </form>
            {corpus && (
              <Stack>
                <Note intent={corpus.matched ? 'warning' : 'info'}>
                  <Text weight="semibold">{tr("Совпало {0} из {1}", corpus.matched, corpus.documents)}</Text>
                  {corpus.unread > 0 && <div>{tr("Не прочитано: {0}", corpus.unread)}</div>}
                  <div>{corpus.note}</div>
                </Note>
                <PlainList
                  items={corpus.items.map(
                    (item: Row) =>
                      (item.matched ? '\u2713 ' : '\u2014 ') +
                      item.filename +
                      (item.classifications.length ? ' · ' + item.classifications.map((c: Row) => c.id + ': ' + c.count).join(', ') : '') +
                      (item.status !== 'inspected' ? tr(" · не прочитан") : ''),
                  )}
                />
              </Stack>
            )}
          </>
        )}

        {selected && can('publish') && (
          <>
            <SectionTitle>{tr("Проверка версии")}</SectionTitle>
            <Muted>{tr("Критическую или блокирующую версию перед публикацией нужно подтвердить: проверьте условие и область действия, затем нажмите кнопку.")}</Muted>
            <div>
              <Button
                disabled={busy}
                onClick={() =>
                  run(
                    () =>
                      api('/policies/' + selected.id + '/review', 'POST', {
                        version: selected.version,
                        comment: tr("Проверены условия, область применения и результаты контрольного сценария"),
                      }),
                    tr("Версия согласована"),
                  )
                }
              >
                
                {tr("Подтвердить проверку этой версии")}
              </Button>
            </div>
          </>
        )}

        {selected && (
          <>
            <SectionTitle>{tr("История версий")}</SectionTitle>
            {(versions.data ?? []).map((version) => (
              <Actions key={version.version}>
                <Text weight="semibold">{tr("Версия")} {version.version}</Text>
                <Caption1>
                  {version.author} · {formatDateTime(version.created_at)}
                </Caption1>
                {editable && version.version !== selected.version && (
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() => run(() => api('/policies/' + selected.id + '/rollback/' + version.version, 'POST'), tr("Версия восстановлена как новый черновик"), true)}
                  >
                    
                    {tr("Восстановить")}
                  </Button>
                )}
              </Actions>
            ))}
          </>
        )}
      </Stack>
      {check && selected && (
        <Modal
          title={check.can_publish ? tr("Проверка перед публикацией") : tr("Публикация невозможна")}
          onClose={() => setCheck(null)}
          actions={
            check.can_publish && (
              <Button
                appearance="primary"
                disabled={busy}
                onClick={() => {
                  const done = check.done;
                  setCheck(null);
                  void setStatus('active', done);
                }}
              >
                {tr("Опубликовать всё равно")}
              </Button>
            )
          }
        >
          <Stack>
            <Muted>{check.can_publish ? tr("Найдено при сравнении с действующими политиками:") : tr("Исправьте и сохраните политику:")}</Muted>
            <PlainList items={check.findings.map((finding) => (finding.policy ? '\u00ab' + finding.policy + '\u00bb: ' : '') + finding.message)} />
          </Stack>
        </Modal>
      )}
      {archive && selected && (
        <Confirm
          title={tr("Архивировать политику")}
          confirmLabel={tr("Перенести в архив")}
          busy={busy}
          onClose={() => setArchive(false)}
          onConfirm={() => setStatus('archived', tr("Политика перенесена в архив"))}
        >
          
          {tr("Политика «")}{selected.name}{tr("» перестанет доставляться агентам и применяться к событиям. История версий и связанные инциденты сохраняются.")}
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
      title={tr("Проверка содержимого документа")}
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
          
          {tr("Проверить содержимое")}
        </Button>
      }
    >
      <Stack>
        <Muted>
          
          {tr("Документы TXT, CSV, PDF, DOCX, XLSX, PPTX, RTF, ODT, изображения и архивы ZIP, RAR, 7z, tar, gzip до 25 МиБ. Тип определяется по содержимому, а не по расширению. Документ и извлечённый текст не сохраняются. Проверяются опубликованные политики.")}
        </Muted>
        <FileField label={tr("Документ")} name="file" required />
        <ErrorBar message={error} />
        {result && (
          <Note intent={result.status === 'inspected' ? (result.matches.length ? 'warning' : 'success') : 'warning'}>
            <Text weight="semibold">{result.status === 'inspected' ? tr("Проверка выполнена") : tr("Содержимое не проверено")}</Text>
            <div>{result.reason ? tr("Причина: ") + (unreadReasonLabel[result.reason] ?? result.reason) : result.note}</div>
            {result.format && <div>{tr("Тип по содержимому:")} {formatLabel[result.format] ?? result.format}</div>}
            {typeof result.archive_members === 'number' && (
              <div>
                
                {tr("В архиве файлов:")} {result.archive_members}{tr(", прочитано документов:")} {result.archive_documents ?? 0}
                {result.partial ? tr(" (часть не прочитана)") : ''}
              </div>
            )}
            {result.ocr && <div>{tr("Текст прочитан на картинках")}{result.ocr_languages ? ` (${result.ocr_languages})` : ''}</div>}
            {result.matches.map((match: Row) => (
              <div key={match.id}>
                {match.name} · {severityLabel[match.severity]}
              </div>
            ))}
            {result.status === 'inspected' && !result.matches.length && <div>{tr("Совпадений с опубликованными правилами нет.")}</div>}
          </Note>
        )}
      </Stack>
    </Modal>
  );
}

const columns: Column<Row>[] = [
  { key: 'name', title: tr("Политика"), render: (p) => <Cell primary={p.name} secondary={p.description} truncate />, sort: (p) => p.name },
  { key: 'channel', title: tr("Канал"), render: (p) => channelLabel[p.channel], sort: (p) => p.channel, width: '190px' },
  { key: 'scope', title: tr("Область"), render: scope, width: '24%' },
  { key: 'severity', title: tr("Критичность"), render: (p) => <SeverityBadge value={p.severity} />, sort: (p) => severityOrder[p.severity] ?? 9, width: '168px' },
  { key: 'mode', title: tr("Режим"), render: (p) => <ToneBadge tone={p.mode === 'block' ? 'danger' : 'subtle'}>{String(p.mode).toUpperCase()}</ToneBadge>, sort: (p) => p.mode, width: '110px' },
  {
    key: 'status',
    title: tr("Состояние"),
    render: (p) => <Cell primary={<StatusBadge value={p.status} labels={policyStatusLabel} tones={policyStatusTone} />} secondary={state(p)} />,
    sort: (p) => p.status,
    width: '230px',
  },
];

const templateStateLabel: Record<string, string> = { ...policyStatusLabel, absent: tr("Не включена"), removed: tr("Удалена") };
const templateStateTone = { ...policyStatusTone, absent: 'warning', removed: 'subtle' } as typeof policyStatusTone;

/**
 * Ready-made policies: the set the server brings, so that protection does not start with composing rules.
 * One button publishes whatever of the set was never switched on here; afterwards they are ordinary policies.
 * An optional policy is not part of the set: it is added on request as a draft, to be given a scope and published.
 */
function TemplatesDialog({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const { can, notify } = useApp();
  const templates = useLoader<Row[]>(() => api('/policy-templates'), []);
  const [busy, setBusy] = useState(false);
  const missing = (templates.data ?? []).filter((item) => item.state === 'absent' && !item.optional).length;
  const addDraft = async (key: string) => {
    setBusy(true);
    try {
      await api('/policy-templates/apply', 'POST', { keys: [key] });
      notify(tr("Добавлена черновиком: укажите область действия, подтвердите версию и опубликуйте"), 'success');
      await templates.reload();
      onChanged();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      title={tr("Готовые политики")}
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
                notify(done.published.length ? tr("Включено политик: {0}", done.published.length) : tr("Все готовые политики уже были включены"), 'success');
                await templates.reload();
                onChanged();
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            }}
          >
            {tr("Включить недостающие ({0})", missing)}
          </Button>
        ) : undefined
      }
    >
      <Stack>
        <Muted>
          
          {tr("Набор, с которым система защищает сразу после установки. Блокирующие политики убирают файл со съёмного носителя в карантин на компьютере; доверенные носители из раздела «Съёмные носители» не затрагиваются. Каждую политику потом можно изменить, приостановить или отправить в архив — заново она сама не включится.")}
        </Muted>
        <ErrorBar message={templates.error} onRetry={templates.reload} />
        {(templates.data ?? []).map((item) => (
          <div key={item.key} role="group" aria-label={tr(item.policy.name)}>
            <Actions>
              <Text weight="semibold">{tr(item.policy.name)}</Text>
              {item.optional && item.state === 'absent' ? (
                <>
                  <ToneBadge tone="subtle">{tr("Дополнительная")}</ToneBadge>
                  {can('publish') && (
                    <Button size="small" disabled={busy} onClick={() => void addDraft(item.key)}>
                      {tr("Добавить черновиком")}
                    </Button>
                  )}
                </>
              ) : (
                <StatusBadge value={item.state} labels={templateStateLabel} tones={templateStateTone} />
              )}
            </Actions>
            <Muted>{tr(item.why)}</Muted>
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
      title={tr("Политики")}
      description={tr("Правила обнаружения, область их действия и публикация.")}
      actions={
        <>
          <RefreshButton onClick={list.reload} />
          <Button icon={<Icon name="verified_user" />} onClick={() => setTemplates(true)}>
            
            {tr("Готовые политики")}
          </Button>
          {can('policies') && (
            <Button icon={<Icon name="find_in_page" />} onClick={() => setInspect(true)}>
              
              {tr("Проверить документ")}
            </Button>
          )}
          {can('policies') && (
            <Button appearance="primary" icon={<Icon name="add" />} onClick={() => setOpen('new')}>
              
              {tr("Создать политику")}
            </Button>
          )}
        </>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Panel
        flush
        lead={<QuickFilters label={tr("Состояние политики")} value={status} onChange={setStatus} options={[{ value: '', label: tr("Все"), count: matching.length }, ...statusFilters]} />}
        actions={
          <Filters>
            <Search placeholder={tr("Название")} value={search} onChange={setSearch} />
            <FilterSelect aria-label={tr("Канал")} value={channel} onChange={(_, data) => setChannel(data.value)}>
              <option value="">{tr("Все каналы")}</option>
              {channelOptions()}
            </FilterSelect>
          </Filters>
        }
      >
        <DataTable
          label={tr("Политики")}
          columns={columns}
          rows={rows}
          rowKey={(row) => row.id}
          onOpen={setOpen}
          activeKey={open && open !== 'new' ? open.id : undefined}
          loading={list.loading}
          empty={<EmptyState title={tr("Политик нет")} hint={tr("Нажмите «Готовые политики», чтобы включить рекомендуемый набор, или создайте свою.")} />}
        />
      </Panel>
      {open && <PolicySheet key={open === 'new' ? 'new' : open.id + open.version} selected={open === 'new' ? null : open} onClose={() => setOpen(null)} onChanged={list.reload} onSaved={(id) => (wanted.current = id)} />}
      {inspect && <InspectDialog onClose={() => setInspect(false)} />}
      {templates && <TemplatesDialog onClose={() => setTemplates(false)} onChanged={list.reload} />}
    </Page>
  );
}
