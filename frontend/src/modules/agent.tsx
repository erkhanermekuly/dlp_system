import { useState } from 'react';
import { api, formValues, localToIso, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatBytes, formatDateTime, policyDeliveryLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  CopyButton,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  FileField,
  FormGrid,
  KeyValues,
  Modal,
  Mono,
  MultiSelect,
  Note,
  Panel,
  RefreshButton,
  SectionTitle,
  Stack,
  ToneBadge,
  useFormStyles,
  type Column,
  Button,
  Field,
  Input,
  NewPassword,
  Select,
  Textarea,
} from '../components/ui';
import { tr } from '../services/i18n';

const mechanismLabel: Record<string, string> = {
  'windows.removable_storage.deny_write': tr("Запрет записи на съёмные диски"),
  'windows.removable_storage.deny_all': tr("Полный запрет съёмных дисков (чтение и запись)"),
};

function Versions() {
  const { can, notify } = useApp();
  const versions = useLoader<Row>(() => api('/agent-versions'), []);
  const columns: Column<Row>[] = [
    { key: 'version', title: tr("Версия"), render: (v) => <Mono>v{v.version}</Mono> },
    {
      key: 'status',
      title: tr("Состояние"),
      render: (v) => (
        <ToneBadge tone={v.status === 'target' ? 'success' : v.status === 'outdated' ? 'warning' : 'informative'}>
          {{ target: tr("Целевая"), outdated: tr("Устарела"), newer: tr("Новее целевой") }[v.status as string] ?? v.status}
        </ToneBadge>
      ),
    },
    { key: 'endpoints', title: tr("Устройств"), render: (v) => v.endpoints },
    { key: 'release', title: tr("Релиз"), render: (v) => (v.release_uploaded ? (v.release_rollout ? tr("Выдаётся агентам") : tr("Загружен")) : '—') },
    {
      key: 'actions',
      title: '',
      width: '170px',
      render: (v) =>
        can('updates') &&
        v.status !== 'target' && (
          <Button
            size="small"
            onClick={async () => {
              try {
                await api('/agent-versions/target', 'PUT', { version: v.version });
                await versions.reload();
                notify(tr("Целевая версия изменена"), 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              }
            }}
          >
            
            {tr("Сделать целевой")}
          </Button>
        ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={versions.error} onRetry={versions.reload} />
      <Panel flush title={tr("Версии агента")} description={tr("Целевая версия: {0}. Версии ниже целевой считаются устаревшими в реестре и отчётах.", versions.data?.target ?? '—')}>
        <DataTable label={tr("Версии агента")} columns={columns} rows={versions.data?.versions ?? []} rowKey={(row) => row.version} loading={versions.loading} empty={<EmptyState title={tr("Версий пока нет")} />} />
      </Panel>
    </Stack>
  );
}

/** What an agent said became of an update that did not take. */
const updateProblemLabel: Record<string, string> = {
  failed: tr("обновление не установилось"),
  rolled_back: tr("новая версия не запустилась, возвращена прежняя"),
};

/**
 * The stage of a rollout (AG-07): the device groups the release is offered to — the officer adds groups stage by
 * stage — and how many failing computers make the server stop the rollout by itself.
 */
function RolloutDialog({ release, onClose, onSaved }: { release: Row; onClose: () => void; onSaved: () => Promise<void> }) {
  const { notify } = useApp();
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  const [chosen, setChosen] = useState<string[]>(release.groups ?? []);
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title={tr("Раскатка релиза v{0}", release.version)}
      onClose={onClose}
      onSubmit={async (target) => {
        setBusy(true);
        try {
          await api('/agent-releases/' + release.id, 'PATCH', { groups: chosen, failure_threshold: Number(formValues(target).failure_threshold) });
          await onSaved();
          notify(tr("Область раскатки сохранена"), 'success');
          onClose();
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          {tr("Сохранить")}
        </Button>
      }
    >
      <Stack>
        <Field label={tr("Группы устройств этапа")} hint={tr("Релиз выдаётся только компьютерам этих групп. Ничего не выбрано — всем компьютерам. Добавляйте группы этап за этапом.")}>
          <MultiSelect placeholder={tr("Все компьютеры")} value={chosen} onChange={setChosen}>
            {(groups.data ?? []).map((group) => (
              <option key={group.id} value={group.name}>
                {group.name}
              </option>
            ))}
          </MultiSelect>
        </Field>
        <Field label={tr("Порог остановки, компьютеров")} required hint={tr("Столько компьютеров со сбоем обновления или возвратом к прежней версии останавливают выдачу.")}>
          <Input name="failure_threshold" type="number" min={1} max={1000} defaultValue={release.failure_threshold} required />
        </Field>
        {release.problems.length > 0 && (
          <>
            <SectionTitle>{tr("Компьютеры со сбоем обновления")}</SectionTitle>
            <KeyValues
              items={release.problems.map((problem: Row) => [
                problem.hostname,
                `${updateProblemLabel[problem.status] ?? problem.status} · ${formatDateTime(problem.reported_at, true)}${problem.message ? ' · ' + problem.message : ''}`,
              ])}
            />
          </>
        )}
      </Stack>
    </Modal>
  );
}

function Releases() {
  const form = useFormStyles();
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/agent-releases'), [], 60);
  const [busy, setBusy] = useState(false);
  const [rollout, setRollout] = useState<Row | null>(null);
  const columns: Column<Row>[] = [
    { key: 'version', title: tr("Версия"), render: (r) => <Cell primary={'v' + r.version} secondary={`${r.manifest.platform} · ${formatBytes(r.manifest.size)}`} /> },
    { key: 'sha', title: 'SHA-256', render: (r) => <Mono>{r.sha256}</Mono> },
    {
      key: 'scope',
      title: tr("Область и ход раскатки"),
      render: (r) => (
        <Cell
          primary={r.groups.length ? r.groups.join(', ') : tr("Все компьютеры")}
          secondary={tr("в области {0} · установлено {1} · сбой {2} · откат {3}", r.rollout.in_scope, r.rollout.installed, r.rollout.failed, r.rollout.rolled_back)}
        />
      ),
    },
    {
      key: 'state',
      title: tr("Выдача"),
      render: (r) =>
        r.paused_at ? (
          <Cell
            primary={<ToneBadge tone="danger">{tr("Остановлена сервером")}</ToneBadge>}
            secondary={tr("сбои обновления достигли порога {0} · {1}", r.failure_threshold, formatDateTime(r.paused_at, true))}
          />
        ) : (
          <ToneBadge tone={r.enabled ? 'success' : 'subtle'}>{r.enabled ? tr("Выдаётся") : tr("Остановлена")}</ToneBadge>
        ),
    },
    {
      key: 'actions',
      title: '',
      width: '330px',
      render: (r) => (
        <Actions>
          <Button
            size="small"
            onClick={async () => {
              try {
                await api('/agent-releases/' + r.id, 'PATCH', { enabled: !r.enabled });
                await list.reload();
              } catch (problem) {
                notify((problem as Error).message, 'error');
              }
            }}
          >
            {r.enabled ? tr("Остановить выдачу") : r.paused_at ? tr("Возобновить выдачу") : tr("Начать выдачу")}
          </Button>
          <Button size="small" onClick={() => setRollout(r)}>
            {tr("Область и порог…")}
          </Button>
        </Actions>
      ),
    },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note>{tr("Релиз принимается только с подписью ECDSA доверенного ключа, размером и SHA-256. Область пилота и разрешение отката входят в подписанный манифест.")}</Note>
      <Note>
        {tr("Раскатка идёт по этапам: выберите группы устройств, которым выдаётся релиз, и добавляйте следующие. Когда обновление не установилось или новая версия не запустилась и агент вернул прежнюю на стольких компьютерах, сколько задано порогом, сервер сам останавливает выдачу и поднимает оперативную тревогу. «Возобновить выдачу» начинает счёт сбоев заново.")}
      </Note>
      <Panel flush title={tr("Подписанные релизы агента")} count={list.data?.length} actions={<RefreshButton onClick={list.reload} />}>
        <DataTable label={tr("Релизы агента")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Релизов пока нет")} />} />
      </Panel>
      {rollout && <RolloutDialog key={rollout.id} release={rollout} onClose={() => setRollout(null)} onSaved={list.reload} />}
      <Panel title={tr("Загрузить подписанный релиз")}>
        <form
          className={form}
          onSubmit={async (event) => {
            event.preventDefault();
            const target = event.currentTarget;
            setBusy(true);
            try {
              await api('/agent-releases', 'POST', new FormData(target));
              target.reset();
              await list.reload();
              notify(tr("Релиз проверен и сохранён"), 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          <FileField label={tr("Подписанный пакет: EXE или CAB")} name="file" accept=".exe,.cab" required />
          <Field label={tr("Манифест JSON")} required>
            <Textarea name="manifest" required resize="vertical" />
          </Field>
          <Field label={tr("Подпись ECDSA, Base64")} required>
            <Textarea name="signature" required resize="vertical" />
          </Field>
          <div>
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Проверить и сохранить")}
            </Button>
          </div>
        </form>
      </Panel>
    </Stack>
  );
}

function EnforcementTests() {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const list = useLoader<Row[]>(() => api('/enforcement-tests'), [], 60);
  const endpoints = useLoader<Row[]>(() => api('/endpoints'), [], 60);
  const hostname = (id: string) => (endpoints.data ?? []).find((endpoint) => endpoint.id === id)?.hostname ?? id;
  const stateLabel: Record<string, string> = {
    current_protocol: tr("Условия протокола совпадают"),
    expired: tr("Срок протокола истёк"),
    environment_changed: tr("ОС или версия агента изменились"),
    agent_unavailable: policyDeliveryLabel.agent_unavailable,
    usb_capability_unreported: policyDeliveryLabel.usb_capability_unreported,
  };
  const columns: Column<Row>[] = [
    { key: 'endpoint', title: tr("Устройство"), render: (t) => <Cell primary={hostname(t.endpoint_id)} secondary={tr("{0} · агент {1}", t.os, t.agent_version)} /> },
    { key: 'mechanism', title: tr("Механизм"), render: (t) => mechanismLabel[t.mechanism] ?? t.mechanism },
    { key: 'tester', title: tr("Проверил"), render: (t) => <Cell primary={t.tester} secondary={formatDateTime(t.tested_at)} /> },
    {
      key: 'state', title: tr("Состояние протокола"), render: (t) => {
        const state = list.error ? '' : t.state;
        return <Cell primary={<ToneBadge tone={state === 'current_protocol' ? 'informative' : 'warning'}>{stateLabel[state] ?? tr("Состояние неизвестно")}</ToneBadge>} secondary={formatDateTime(t.expires_at)} />;
      },
    },
    { key: 'notes', title: tr("Сценарий и результат"), render: (t) => t.notes },
  ];
  return (
    <Stack>
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note intent="warning">
        
        {tr("Выполните физическое испытание запрета, повторного подключения и отката на отдельном компьютере. Приложите протокол к инциденту этого устройства. Протокол фиксирует результат испытания, а текущая работа запрета проверяется отдельно.")}
      </Note>
      <Panel flush title={tr("Протоколы фактического запрета")} count={list.data?.length}>
        <DataTable label={tr("Протоколы испытаний")} columns={columns} rows={list.data ?? []} rowKey={(row) => row.id} loading={list.loading} empty={<EmptyState title={tr("Протоколов нет")} hint={tr("Без действующего протокола политика Block не публикуется.")} />} />
      </Panel>
      {can('settings') && (
        <Panel title={tr("Зафиксировать испытание")}>
          <form
            className={form}
            onSubmit={async (event) => {
              event.preventDefault();
              const target = event.currentTarget;
              const values = formValues(target);
              try {
                await api('/enforcement-tests', 'POST', { ...values, expires_at: localToIso(values.expires_at) });
                target.reset();
                await list.reload();
                notify(tr("Испытание зафиксировано"), 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              }
            }}
          >
            <FormGrid>
              <Field label={tr("Испытанное устройство")} required>
                <Select name="endpoint_id" required defaultValue="">
                  <option value="">{tr("Выберите устройство")}</option>
                  {(endpoints.data ?? []).map((endpoint) => (
                    <option key={endpoint.id} value={endpoint.id}>
                      {endpoint.hostname}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label={tr("Механизм")} required>
                <Select name="mechanism">
                  {Object.entries(mechanismLabel).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label={tr("ID доказательства с протоколом")} required hint={tr("Показан в карточке инцидента этого устройства.")}>
                <Input name="evidence_id" required />
              </Field>
              <Field label={tr("Действителен до")} required hint={tr("Не более 30 дней.")}>
                <Input name="expires_at" type="datetime-local" required />
              </Field>
            </FormGrid>
            <Field label={tr("Сценарий, результат и способ отката")} required>
              <Textarea name="notes" minLength={30} required resize="vertical" />
            </Field>
            <Field label={tr("Подтверждение")} required hint={tr("Введите PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED")}>
              <Input name="confirmation" pattern="PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED" required />
            </Field>
            <div>
              <Button appearance="primary" type="submit">
                
                {tr("Зафиксировать испытание")}
              </Button>
            </div>
          </form>
        </Panel>
      )}
    </Stack>
  );
}

const mtlsLabel: Record<string, string> = {
  off: tr("Выключена: сертификаты не проверяются"),
  optional: tr("Если предъявлен: сертификат должен быть своего агента"),
  required: tr("Обязательна: без сертификата агент не обслуживается"),
};

/** Mutual TLS of the agents (ТЗ 2.1, AG-03): the mode, how many agents have a certificate, the authority for a gateway. */
function AgentCertificates() {
  const { notify } = useApp();
  const state = useLoader<Row>(() => api('/settings/agent-mtls'), []);
  const [busy, setBusy] = useState(false);
  const data = state.data;
  return (
    <Panel title={tr("Взаимная проверка сертификатов (mTLS)")}>
      <Stack>
        <ErrorBar message={state.error} onRetry={state.reload} />
        <Note>
          {tr("После регистрации агент создаёт ключ — в TPM компьютера, если он есть, — и получает сертификат от сервера. По HTTPS он предъявляет его при каждом соединении и продлевает за 30 дней до конца срока. Агент на этом же компьютере по адресу 127.0.0.1 работает без сертификата.")}
        </Note>
        {data && (
          <>
            <Field label={tr("Режим")}>
              <Select
                value={data.mode}
                onChange={async (_, choice) => {
                  setBusy(true);
                  try {
                    await api('/settings/agent-mtls', 'PUT', { mode: choice.value });
                    notify(tr("Режим сохранён"), 'success');
                    await state.reload();
                  } catch (problem) {
                    notify((problem as Error).message, 'error');
                  } finally {
                    setBusy(false);
                  }
                }}
                disabled={busy}
              >
                {Object.entries(mtlsLabel).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </Select>
            </Field>
            <div>{tr("Агентов с действующим сертификатом: {0} из {1}", data.with_certificate, data.agents)}</div>
            {data.mode === 'required' && data.with_certificate < data.agents && (
              <Note intent="warning">{tr("Не у всех агентов есть сертификат: агенты без него, подключённые по HTTPS, получат отказ, пока не получат сертификат.")}</Note>
            )}
            <Field label={tr("Сертификат центра сертификации агентов — для шлюза nginx (ssl_client_certificate)")}>
              <Stack>
                <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, fontSize: 12 }}>{String(data.ca)}</pre>
                <div>
                  <CopyButton value={String(data.ca)} label={tr("Копировать")} />
                </div>
              </Stack>
            </Field>
          </>
        )}
      </Stack>
    </Panel>
  );
}

/** Self-protection of the agents (ТЗ 2.1, SP-01 … SP-05, AG-08): the uninstall password of the DLP administrator. */
function AgentProtection() {
  const { notify } = useApp();
  const form = useFormStyles();
  const state = useLoader<Row>(() => api('/settings/agent-protection'), []);
  const [busy, setBusy] = useState(false);
  const data = state.data;
  return (
    <Panel title={tr("Самозащита агента")}>
      <Stack>
        <ErrorBar message={state.error} onRetry={state.reload} />
        <Note>
          {tr("Служба агента не останавливается и не удаляется обычными средствами, в том числе администратором компьютера. Остановить или удалить её можно только с паролем администратора DLP или после разрешения на этом компьютере из карточки устройства. Попытки остановить, завершить, изменить файлы или параметры службы, заблокировать связь брандмауэром приходят событиями высокой важности и открывают инцидент.")}
        </Note>
        {data && (
          <div>
            {data.has_password ? tr("Пароль задан: {0}, {1}", data.set_by, formatDateTime(data.set_at)) : tr("Пароль не задан: остановить и удалить агент можно только по разрешению из консоли.")}
          </div>
        )}
        <form
          className={form}
          onSubmit={async (event) => {
            event.preventDefault();
            const target = event.currentTarget;
            const values = formValues(target);
            if (values.password !== values.repeat) {
              notify(tr("Пароли не совпадают"), 'error');
              return;
            }
            setBusy(true);
            try {
              await api('/settings/agent-protection', 'PUT', { password: values.password });
              target.reset();
              notify(tr("Пароль сохранён: агенты получат его с политиками"), 'success');
              await state.reload();
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          <FormGrid>
            <Field label={tr("Новый пароль удаления агента")} required hint={tr("Не короче 12 символов. Агент хранит только хеш и проверяет пароль без сервера.")}>
              <NewPassword name="password" minLength={12} />
            </Field>
            <Field label={tr("Повторите пароль")} required>
              <Input name="repeat" type="password" autoComplete="new-password" minLength={12} required />
            </Field>
          </FormGrid>
          <div>
            <Button type="submit" appearance="primary" disabled={busy}>
              {tr("Сохранить пароль")}
            </Button>
          </div>
        </form>
        <Note>{tr("На компьютере: «dlp-agent.exe --stop <пароль>» или удаление программы запросят этот пароль.")}</Note>
      </Stack>
    </Panel>
  );
}

/** «Устройства → Обновления агента»: versions in use with the target one, and signed releases rolled out by stages (AG-07). */
export function AgentUpdates() {
  const { can } = useApp();
  return (
    <Stack>
      <Versions />
      {can('updates') && <Releases />}
    </Stack>
  );
}

/** «Устройства → Испытания запрета USB»: the protocols without which Block for USB is not published (PL-03, US-04). */
export { EnforcementTests };

/** «Устройства → Настройки агента»: the uninstall password (AG-08, SP-01) and the client certificates of agents (AG-03). */
export function AgentSettings() {
  return (
    <Stack>
      <AgentProtection />
      <AgentCertificates />
    </Stack>
  );
}
