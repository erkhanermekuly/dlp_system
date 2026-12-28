import { useMemo, useRef, useState, type ReactNode } from 'react';
import { Icon } from '../components/icons';
import { api, ApiError, formValues, query, withRequestDeadline, type Row } from '../services/api';
import { routeParams, useDebounced, useLoader, useReportDownload } from '../services/hooks';
import {
  endpointStatusLabel,
  endpointStatusTone,
  eventSubject,
  eventTypeName,
  formatDateTime,
  formatNumber,
  outcomeLabel,
  outcomeTone,
  policyDeliveryLabel,
  relativeTime,
  screenRecordingLabel,
  screenRecordingTone,
  watchPermissions,
  type Tone,
} from '../services/labels';
import { useApp } from '../components/app-context';
import { PlaceWatchDialog } from '../modules/watch-place';
import { AgentSettings, AgentUpdates, EnforcementTests } from '../modules/agent';
import { LookSettings } from '../modules/look';
import { LicenseTab } from '../modules/license';
import {
  Actions,
  Busy,
  Cell,
  Checkbox,
  Confirm,
  CopyButton,
  DataTable,
  EmptyState,
  ErrorBar,
  EventOutcomeBadge,
  Filters,
  FormGrid,
  KeyValues,
  MenuButton,
  Modal,
  Mono,
  Muted,
  Note,
  Page,
  Panel,
  QuickFilters,
  Search,
  Secret,
  SectionTitle,
  SideSheet,
  Stack,
  StatusBadge,
  Tab,
  TabList,
  Timeline,
  ToneBadge,
  rowStep,
  useFormStyles,
  type Column,
  type SheetStepper,
  FilterSelect,
  RefreshButton,
  Button,
  Field,
  Input,
  Link,
  Select,
} from '../components/ui';
import { tr } from '../services/i18n';

const updateStatusLabel: Record<string, string> = {
  downloaded: tr("загружено"),
  verified: tr("подпись и хеш проверены"),
  installed: tr("установлено"),
  failed: tr("ошибка"),
  unsupported: tr("не поддерживается"),
  rolled_back: tr("новая версия не запустилась, возвращена прежняя"),
};

const recordingRefreshSeconds = 15;
const endpointRequestMilliseconds = 10_000;

const agentContacts = {
  online: { label: tr("На связи"), tone: 'success', order: 0 },
  rejected: { label: tr("Недавний запрос отклонён"), tone: 'warning', order: 1 },
  stopped: { label: tr("Сообщено об остановке"), tone: 'severe', order: 2 },
  offline: { label: tr("Нет недавней связи"), tone: 'subtle', order: 3 },
  unknown: { label: tr("Нет данных о связи"), tone: 'subtle', order: 4 },
} satisfies Record<string, { label: string; tone: Tone; order: number }>;

type AgentContactState = keyof typeof agentContacts;

function agentContactState(endpoint: Row): AgentContactState {
  const state = endpoint.agent_contact_state as AgentContactState;
  if (Object.hasOwn(agentContacts, state)) return state;
  // A console that was already open during an update may still talk to an older server.
  if (endpoint.agent_reachable === true && endpoint.registered && endpoint.enabled) return 'online';
  if (endpoint.status === 'offline') return 'offline';
  return 'unknown';
}

function lastAgentContact(endpoint: Row): string | null | undefined {
  return endpoint.agent_last_contact_at === undefined ? endpoint.last_seen : endpoint.agent_last_contact_at;
}

function registrationState(endpoint: Row) {
  if (!endpoint.registered) return 'unregistered';
  return endpoint.enabled ? 'registered' : 'disabled';
}

function RegistrationBadge({ endpoint }: { endpoint: Row }) {
  const state = registrationState(endpoint);
  return state === 'registered'
    ? <ToneBadge tone="subtle">{tr("Зарегистрирован")}</ToneBadge>
    : <StatusBadge value={state} labels={endpointStatusLabel} tones={endpointStatusTone} />;
}

function AgentContactBadge({ endpoint, unavailable = false }: { endpoint: Row; unavailable?: boolean }) {
  if (unavailable) return <ToneBadge tone="subtle">{tr("Данные о связи недоступны")}</ToneBadge>;
  const state = agentContactState(endpoint);
  if (state === 'online' && (!endpoint.registered || !endpoint.enabled)) {
    return <ToneBadge tone="subtle">{tr("Был на связи недавно")}</ToneBadge>;
  }
  const { label, tone } = agentContacts[state];
  return <ToneBadge tone={tone}>{label}</ToneBadge>;
}

// How far an ordered removal of the agent has come (core.RemovalState on the server).
const removals = {
  waiting: { label: tr("Ждёт удаления"), tone: 'informative' },
  needs_update: { label: tr("Удаление после обновления"), tone: 'warning' },
  unsupported: { label: tr("Удаление не поддерживается"), tone: 'warning' },
  running: { label: tr("Удаляется"), tone: 'informative' },
  removed: { label: tr("Агент удалён"), tone: 'subtle' },
  failed: { label: tr("Удаление не завершилось"), tone: 'danger' },
} satisfies Record<string, { label: string; tone: Tone }>;

function removalOf(endpoint: Row): keyof typeof removals | undefined {
  return Object.hasOwn(removals, endpoint.removal_state ?? '') ? endpoint.removal_state : undefined;
}

/** The badge of the agent: its removal once one is ordered, its contact otherwise. */
function AgentBadge({ endpoint, unavailable = false }: { endpoint: Row; unavailable?: boolean }) {
  const removal = removalOf(endpoint);
  return removal && !unavailable
    ? <ToneBadge tone={removals[removal].tone}>{removals[removal].label}</ToneBadge>
    : <AgentContactBadge endpoint={endpoint} unavailable={unavailable} />;
}

/** What became of the order to remove the agent, in words, with what is left to do. */
function RemovalNote({ endpoint, actions }: { endpoint: Row; actions?: ReactNode }) {
  const until = formatDateTime(endpoint.uninstall_allowed_until);
  const taken = formatDateTime(endpoint.uninstall_claimed_at);
  switch (removalOf(endpoint)) {
    case 'waiting':
      return (
        <Note title={tr("Команда на удаление отправлена")} actions={actions}>
          {tr("Агент удалится, как только свяжется с сервером. Если компьютер выключен, команда ждёт его до {0}.", until)}
        </Note>
      );
    case 'needs_update':
      return (
        <Note intent="warning" title={tr("Сначала агент обновится, затем удалится")} actions={actions}>
          {tr("Версия {0} не умеет удаляться по команде из консоли. Запустите релиз 0.9.25 или новее на вкладке «Обновления агента»: сервер предложит его этому компьютеру вне очереди. Команда ждёт до {1}.", endpoint.agent_version || '—', until)}
        </Note>
      );
    case 'unsupported':
      return (
        <Note intent="warning" title={tr("Этот агент не принимает команду удаления")} actions={actions}>
          {tr("Он установлен не из пакета MSI, или на компьютере не закреплён сертификат сервера. Команда ждёт до {0}.", until)}
        </Note>
      );
    case 'running':
      return <Note title={tr("Агент удаляется")}>{tr("Агент принял команду {0}. Удаление занимает несколько минут.", taken)}</Note>;
    case 'removed':
      return <Note intent="success" title={tr("Агент удалён")}>{tr("Агент принял команду {0} и больше не выходил на связь. Запись и журнал событий сохранены.", taken)}</Note>;
    case 'failed':
      return (
        <Note intent="error" title={tr("Удаление не завершилось")}>
          {tr("Агент принял команду {0}, но остался на связи. Отправьте команду ещё раз. Причина записана на компьютере в файле console-uninstall.log в папке данных агента.", taken)}
        </Note>
      );
  }
  return null;
}

interface AgentDiagnostics {
  heartbeat_state: 'fresh' | 'stale' | 'missing';
  last_heartbeat_at: string | null;
  last_rejected_at: string | null;
  timeout_seconds: number;
}

const heartbeatLabels = {
  fresh: tr("Отчёт получен недавно"),
  stale: tr("Отчёт устарел"),
  missing: tr("Отчёт ещё не получен"),
};

const heartbeatTones = { fresh: 'success', stale: 'warning', missing: 'subtle' } as const;
const agentStatusCommand = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\agent-status.ps1';

function diagnosticTime(value?: string | null) {
  return value ? <time dateTime={value}>{formatDateTime(value)}</time> : '—';
}

function AgentConnectionDiagnostics({ endpoint, unavailable }: { endpoint: Row; unavailable: boolean }) {
  const diagnostics = endpoint.agent_diagnostics as AgentDiagnostics | undefined;
  const lastContact: [string, ReactNode] = [tr("Последний контакт агента"), diagnosticTime(lastAgentContact(endpoint))];
  if (!diagnostics) return <KeyValues items={[lastContact]} />;

  const items: [string, ReactNode][] = [lastContact, [tr("Последний принятый отчёт агента"), diagnosticTime(diagnostics.last_heartbeat_at)]];
  if (!unavailable) {
    items.push(
      [tr("Свежесть отчёта"), <StatusBadge value={diagnostics.heartbeat_state} labels={heartbeatLabels} tones={heartbeatTones} />],
      [tr("Порог устаревания отчёта"), tr("{0} с", formatNumber(diagnostics.timeout_seconds))],
    );
  }
  if (diagnostics.last_rejected_at) items.push([tr("Последний отказ в доступе"), diagnosticTime(diagnostics.last_rejected_at)]);

  const contact = agentContactState(endpoint);
  const needsCheck = !unavailable && endpoint.registered && endpoint.enabled &&
    (diagnostics.heartbeat_state !== 'fresh' || contact === 'stopped');
  const contactWithoutHeartbeat = needsCheck && contact === 'online';
  const windowsCheck = needsCheck && String(endpoint.os ?? '').toLowerCase().includes('windows');

  return (
    <>
      <SectionTitle>{tr("Диагностика связи")}</SectionTitle>
      <KeyValues items={items} />
      {(contactWithoutHeartbeat || windowsCheck) && (
        <Note intent="warning" title={windowsCheck ? tr("Проверка на компьютере") : undefined}>
          <Stack>
            {contactWithoutHeartbeat && (
              <span>{tr("Сервер недавно получил запрос агента. Свежий отчёт о состоянии пока не поступил.")}</span>
            )}
            {windowsCheck && (
              <>
                <span>{tr("Запустите команду из папки комплекта агента, чтобы проверить службы Windows и доступность сервера.")}</span>
                <Actions>
                  <Mono>{agentStatusCommand}</Mono>
                  {typeof navigator.clipboard?.writeText === 'function' && <CopyButton value={agentStatusCommand} label={tr("Скопировать команду")} />}
                </Actions>
              </>
            )}
          </Stack>
        </Note>
      )}
    </>
  );
}

function ScreenRecordingStatus({ recording, unavailable }: { recording: Row; unavailable?: boolean }) {
  const status = !unavailable && Object.hasOwn(screenRecordingLabel, recording.status) ? recording.status : 'unconfirmed';
  return <StatusBadge value={status} labels={screenRecordingLabel} tones={screenRecordingTone} />;
}

/** Device card: registry fields, groups, policies, history and the administrative operations. */
export function EndpointSheet({ endpointId, onClose, onChanged, step }: { endpointId: string; onClose: () => void; onChanged?: () => void; step?: SheetStepper }) {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const showRecording = can(watchPermissions);
  const canUninstall = can('agent_uninstall');
  const detail = useLoader<Row>(
    (owner) => withRequestDeadline(async (signal) => {
      const path = '/endpoints/' + endpointId;
      const [endpoint, history] = await Promise.all([api<Row>(path, 'GET', undefined, { signal }), api<Row>(path + '/history', 'GET', undefined, { signal })]);
      return { ...endpoint, history };
    }, endpointRequestMilliseconds, owner),
    [endpointId],
    showRecording ? recordingRefreshSeconds : 60,
  );
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  const [confirm, setConfirm] = useState<'' | 'access' | 'unregister'>('');
  const [removeToo, setRemoveToo] = useState(true);
  const [watch, setWatch] = useState(false);
  // Orders of special control placed on this computer, for those who may know about them.
  const orders = useLoader<Row[]>(() => (showRecording ? api('/watch/orders' + query({ endpoint_id: endpointId, status: 'active' })) : Promise.resolve([])), [endpointId, showRecording]);
  const [busy, setBusy] = useState(false);
  // While moving between records the previous answer must not stay on screen: the buttons below act on what it shows.
  const data = detail.data?.id === endpointId ? detail.data : undefined;
  const capabilities: string[] = data?.capabilities ?? [];
  const removal = data && removalOf(data);
  const removalPending = removal === 'waiting' || removal === 'needs_update' || removal === 'unsupported';
  const removable = canUninstall && data !== undefined && (removal === undefined || removal === 'failed');
  const securityDetails: Array<[string, string]> = [];
  if (data?.agent_reachable && !detail.error) {
    if (capabilities.includes('defender.events')) {
      securityDetails.push(
        [tr("Журнал Microsoft Defender"), capabilities.includes('defender.events_live') ? tr("Доступен") : tr("Доступ не подтверждён")],
        [tr("Защита Microsoft Defender в реальном времени"), capabilities.includes('defender.realtime') ? tr("Подтверждена") : tr("Не подтверждена")],
      );
      if (capabilities.includes('defender.cfa_block')) {
        securityDetails.push([tr("Контролируемый доступ к папкам"), tr("Блокировка")]);
      } else if (capabilities.includes('defender.cfa_audit')) {
        securityDetails.push([tr("Контролируемый доступ к папкам"), tr("Аудит")]);
      }
    }
    if (capabilities.includes('ransomware.behavior')) {
      securityDetails.push([tr("Наблюдение за изменениями документов"), capabilities.includes('ransomware.behavior_live') ? tr("Ведётся") : tr("Не подтверждено")]);
    }
  }
  const recording = showRecording ? data?.screen_recording : undefined;
  const recordingDetails: Array<[string, string]> = [];
  if (recording?.last_reported_at) recordingDetails.push([tr("Последний отчёт о записи"), formatDateTime(recording.last_reported_at)]);
  if (recording?.last_frame_at) recordingDetails.push([tr("Последний кадр в архиве"), formatDateTime(recording.last_frame_at)]);
  if (recording?.hourly_snapshots) recordingDetails.push([tr("Часовые снимки"), tr("Включены")]);

  const act = async (work: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await work();
      setConfirm('');
      await detail.reload();
      onChanged?.();
      notify(done, 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  // One click: the order needs no form, waits for a computer that is away, and is taken back until the agent takes it.
  const orderRemoval = async (body: { minutes?: number; reason?: string } = {}) => {
    try {
      await api('/endpoints/' + endpointId + '/allow-uninstall', 'POST', body);
    } catch (problem) {
      // Ordered, taken back or taken by the agent meanwhile: the card shows what is true now.
      if (problem instanceof ApiError && problem.status === 409) void detail.reload();
      throw problem;
    }
  };

  return (
    <SideSheet title={data?.hostname ?? tr("Устройство")} size="large" onClose={onClose} step={step}>
      <ErrorBar message={detail.error} onRetry={detail.reload} />
      {!data && !detail.error && <Busy />}
      {data && (
        <Stack>
          <div className="dlp-sheet-head">
            <Actions>
              <RegistrationBadge endpoint={data} />
              <AgentBadge endpoint={data} unavailable={Boolean(detail.error)} />
              {data.status === 'attention' && <StatusBadge value="attention" labels={endpointStatusLabel} tones={endpointStatusTone} />}
              {recording && <ScreenRecordingStatus recording={recording} unavailable={Boolean(detail.error)} />}
              {recording?.order_id && recording.expires_at && (
                <Link href={'#/watch?open=' + recording.order_id}>
                  {tr("Особый контроль до")} {formatDateTime(recording.expires_at, true)}
                </Link>
              )}
              {(orders.data ?? []).filter((order) => order.endpoint_id === endpointId && order.id !== recording?.order_id && Date.parse(order.expires_at) > Date.now()).map((order) => (
                <Link key={order.id} href={'#/watch?open=' + order.id}>
                  {tr("Особый контроль до")} {formatDateTime(order.expires_at, true)}
                </Link>
              ))}
            </Actions>
            <Actions>
              {can('watch') && data.registered && <Button onClick={() => setWatch(true)}>{tr("Особый контроль…")}</Button>}
              {removable && (
                <Button appearance="danger" disabled={busy || Boolean(detail.error)} onClick={() => void act(() => orderRemoval(), tr("Команда на удаление агента отправлена"))}>
                  {tr("Удалить агент")}
                </Button>
              )}
            </Actions>
          </div>
          <RemovalNote
            endpoint={data}
            actions={canUninstall && removalPending && (
              <Button size="small" disabled={busy || Boolean(detail.error)} onClick={() => void act(() => orderRemoval({ minutes: 0 }), tr("Удаление агента отменено"))}>
                {tr("Отменить удаление")}
              </Button>
            )}
          />
          {recording?.hourly_snapshots && data.agent_reachable && !capabilities.includes('watch.hourly') && (
            <Note intent="warning">{tr("Агент пока не подтвердил поддержку часовых снимков. Для этой функции нужна актуальная версия агента.")}</Note>
          )}
          {(!data.registered || !data.enabled) && (removal === undefined || removal === 'failed') && (
            <Note
              intent="warning"
              title={data.registered ? tr("Доступ отозван, но агент на компьютере не выключен") : tr("Регистрация отозвана, но агент на компьютере не выключен")}
            >
              {tr("Он применяет последние полученные политики: флешки, сайты и файлы остаются под запретами. Чтобы снять их, удалите агент.")}
            </Note>
          )}
          <KeyValues
            items={[
              ...recordingDetails,
              ...securityDetails,
              [tr("ID устройства"), <Mono key="id">{data.id}</Mono>],
              [tr("Пользователь"), data.username],
              [tr("IP-адрес"), data.ip],
              [tr("Операционная система"), data.os],
              [tr("Последняя известная версия агента"), data.agent_version],
              [
                tr("Сертификат агента (mTLS)"),
                data.certificate?.issued ? tr("действует до {0}", formatDateTime(data.certificate.expires_at)) : tr("не выдан"),
              ],
              [tr("Подразделение"), data.department],
              [tr("Группы устройств"), (data.groups ?? []).join(', ')],
              [tr("Зарегистрировано"), formatDateTime(data.enrolled_at)],
              [tr("Возможности агента"), !detail.error && data.agent_reachable ? capabilities.join(', ') : policyDeliveryLabel.agent_unavailable],
              [
                tr("Обновление агента"),
                data.update_state
                  ? `${data.update_state.version}: ${updateStatusLabel[data.update_state.status] ?? data.update_state.status} · ${formatDateTime(data.update_state.at)}` +
                    (data.update_state.message ? ` · ${data.update_state.message}` : '')
                  : '',
              ],
            ]}
          />
          <AgentConnectionDiagnostics endpoint={data} unavailable={Boolean(detail.error)} />
          {can('devices') && data.registered && (
            <form
              className={form}
              key={(data.groups ?? []).join()}
              onSubmit={(event) => {
                event.preventDefault();
                const names = formValues(event.currentTarget)
                  .groups.split(',')
                  .map((name) => name.trim())
                  .filter(Boolean);
                void act(async () => {
                  await api('/endpoints/' + data.id + '/groups', 'PUT', { groups: names });
                  await groups.reload();
                }, tr("Группы устройства изменены"));
              }}
            >
              <Field label={tr("Состав групп, через запятую")} hint={tr("Устройство может входить в несколько групп; первая считается основной.")}>
                <Input name="groups" defaultValue={(data.groups ?? []).join(', ')} list="known-groups" required />
              </Field>
              <datalist id="known-groups">
                {(groups.data ?? []).map((group) => (
                  <option key={group.id} value={group.name} />
                ))}
              </datalist>
              <div>
                <Button type="submit" disabled={busy}>
                  
                  {tr("Сохранить группы")}
                </Button>
              </div>
            </form>
          )}

          <SectionTitle>{tr("Назначенные политики")}</SectionTitle>
          {data.policies.length ? (
            <KeyValues
              items={data.policies.map((policy: Row) => [
                `${policy.name} · v${policy.version}`,
                <StatusBadge
                  key={policy.id}
                  value={detail.error ? 'agent_unavailable' : policy.delivery_state ?? 'not_reported'}
                  labels={policyDeliveryLabel}
                  tones={{ ...outcomeTone, audit: 'success' }}
                />,
              ])}
            />
          ) : (
            <Muted>{tr("Действующих политик для этого устройства нет.")}</Muted>
          )}

          <SectionTitle>{tr("История изменений статуса")}</SectionTitle>
          {data.history.status_changes.length ? (
            <Timeline
              items={data.history.status_changes.map((change: Row, index: number) => ({
                key: String(index),
                title: change.change,
                meta: `${formatDateTime(change.at)} · ${change.actor}`,
                body: (change.details?.reason || change.details?.after) && <Muted>{change.details.reason ?? change.details.after.join(', ')}</Muted>,
              }))}
            />
          ) : (
            <Muted>{tr("Изменений статуса не зафиксировано.")}</Muted>
          )}

          <SectionTitle>
            
            {tr("История событий · последние")} {data.history.events.length} {tr("из")} {data.history.events_total}
          </SectionTitle>
          {data.history.events.length ? (
            <Timeline
              items={data.history.events.slice(0, 20).map((event: Row) => ({
                key: event.id,
                title: eventTypeName(event.event_type),
                meta: `${formatDateTime(event.occurred_at)} · ${eventSubject(event.details, event.event_type)}`,
                body: <EventOutcomeBadge event={event} />,
              }))}
            />
          ) : (
            <Muted>{tr("Событий от устройства пока нет.")}</Muted>
          )}

          {can('devices') && (
            <>
              <SectionTitle>{tr("Управление доступом")}</SectionTitle>
              {data.registered ? (
                <Actions>
                  <Button onClick={() => setConfirm('access')}>{data.enabled ? tr("Отозвать доступ агента") : tr("Включить устройство")}</Button>
                  <Button onClick={() => setConfirm('unregister')}>{tr("Отозвать регистрацию")}</Button>
                  {data.certificate?.issued && (
                    <Button onClick={() => act(() => api('/endpoints/' + data.id + '/certificate/reset', 'POST'), tr("Сертификат сброшен: агент получит новый"))}>
                      {tr("Сбросить сертификат")}
                    </Button>
                  )}
                </Actions>
              ) : (
                <Note intent="warning">{tr("Регистрация отозвана. Чтобы вернуть компьютер, выпустите новый токен и установите агент заново.")}</Note>
              )}
            </>
          )}
        </Stack>
      )}
      {confirm === 'access' && data && (
        <Confirm
          title={tr("Изменение доступа агента")}
          confirmLabel={tr("Подтвердить")}
          busy={busy}
          onClose={() => setConfirm('')}
          onConfirm={() => act(() => api('/endpoints/' + data.id, 'PATCH', { enabled: !data.enabled }), tr("Доступ агента изменён"))}
        >
          {data.enabled ? tr("Агент перестанет передавать события и получать политики, но не выключится: на компьютере останутся последние полученные запреты. Доступ можно вернуть.") : tr("Устройству будет возвращён доступ к серверу.")}
        </Confirm>
      )}
      {confirm === 'unregister' && data && (
        <Modal
          title={tr("Отзыв регистрации")}
          onClose={() => setConfirm('')}
          onSubmit={(target) =>
            act(async () => {
              const { reason } = formValues(target);
              // The order goes first: refused, it leaves the registration as it is.
              if (removable && removeToo) await orderRemoval({ reason });
              await api('/endpoints/' + data.id + '/unregister', 'POST', { reason });
            }, tr("Регистрация отозвана"))
          }
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              
              {tr("Отозвать регистрацию")}
            </Button>
          }
        >
          <Stack>
            <span>
              {tr("Сервер перестанет принимать агента компьютера {0}: события от него больше не придут, новые политики он не получит. Запись останется в реестре со статусом «Не зарегистрирован»; вернуть компьютер можно только новой регистрацией.", data.hostname)}
            </span>
            {removable && <Checkbox label={tr("Удалить агент с компьютера")} checked={removeToo} onChange={(_, state) => setRemoveToo(state.checked)} />}
            {(removable ? !removeToo : !removalPending) && removal !== 'running' && removal !== 'removed' && (
              <Note intent="warning">
                {tr("Отзыв регистрации не выключает агент: он останется на компьютере с последними полученными запретами, в том числе для флешек.")}
              </Note>
            )}
            <Field label={tr("Основание")} required>
              <Input name="reason" minLength={5} maxLength={500} required placeholder={tr("Например, компьютер списан или переустановлен")} />
            </Field>
          </Stack>
        </Modal>
      )}
      {data && watch && (
        <PlaceWatchDialog
          preset={{ endpointId: data.id }}
          onClose={() => setWatch(false)}
          onSaved={() => {
            void orders.reload();
            void detail.reload();
            onChanged?.();
          }}
        />
      )}
    </SideSheet>
  );
}

/**
 * Enrollment tokens for installing the agent. The one-time token of an hour registers one computer and is the
 * default; a deployment token goes into a package rolled out by group policy, which cannot carry a token per
 * computer, and registers a number of computers within its term. The tokens in force are listed on the page
 * (PendingDevices), without their values.
 */
function EnrollDialog({ onClose }: { onClose: () => void }) {
  const { notify } = useApp();
  const [issued, setIssued] = useState<Row | null>(null);
  const [kind, setKind] = useState('single');
  if (issued) {
    return (
      <Modal title={tr("Токен регистрации")} onClose={onClose} actions={<CopyButton value={issued.token} label={tr("Копировать токен")} />}>
        <Stack>
          <Note intent="warning">
            {issued.single_use
              ? tr("Одноразовый токен действует 1 час и больше не будет показан.")
              : tr("Токен регистрирует до {0} компьютеров, действует до {1} и больше не будет показан.", issued.max_uses, formatDateTime(Date.now() + issued.expires_in * 1000))}
          </Note>
          <Secret>{issued.token}</Secret>
          <Muted>
            {issued.single_use
              ? tr("Вставьте его при установке агента на компьютере. Пока агент не установлен, компьютер виден в списке «Ждут установки агента»; после регистрации он появится в списке компьютеров сам.")
              : tr("Укажите его при установке агента или в пакете, который раскатывается групповой политикой. Компьютеры появятся в списке сами. Токен виден в списке «Ждут установки агента», там же его можно отозвать.")}
          </Muted>
        </Stack>
      </Modal>
    );
  }
  return (
    <Modal
      title={tr("Подключить устройство")}
      onClose={onClose}
      onSubmit={async (target) => {
        const values = formValues(target);
        const body: Row = { department: values.department, group: values.group };
        if (kind === 'deployment') Object.assign(body, { max_uses: Number(values.max_uses), valid_hours: Number(values.valid_hours) });
        try {
          setIssued(await api<Row>('/enrollment-tokens', 'POST', body));
        } catch (problem) {
          notify((problem as Error).message, 'error');
        }
      }}
      actions={
        <Button appearance="primary" type="submit">
          
          {tr("Создать токен регистрации")}
        </Button>
      }
    >
      <Stack>
        <Field label={tr("Подразделение")} required>
          <Input name="department" required placeholder={tr("Например, Бухгалтерия")} />
        </Field>
        <Field label={tr("Группа устройств")} required>
          <Input name="group" defaultValue={tr("Общая")} required />
        </Field>
        <Field label={tr("Вид токена")}>
          <Select value={kind} onChange={(_, data) => setKind(data.value)}>
            <option value="single">{tr("Одноразовый: один компьютер, действует 1 час")}</option>
            <option value="deployment">{tr("Для раскатки через групповую политику")}</option>
          </Select>
        </Field>
        {kind === 'deployment' && (
          <FormGrid>
            <Field label={tr("Сколько компьютеров")} required hint={tr("От 2 до 1000: столько регистраций примет токен.")}>
              <Input name="max_uses" type="number" min={2} max={1000} defaultValue={50} required />
            </Field>
            <Field label={tr("Срок действия, часов")} required hint={tr("До 720 часов (30 дней).")}>
              <Input name="valid_hours" type="number" min={1} max={720} defaultValue={72} required />
            </Field>
          </FormGrid>
        )}
      </Stack>
    </Modal>
  );
}

/**
 * Computers that were added and have no agent yet: a token was issued for them and nobody has registered with it. A
 * computer has no name before its agent registers, so the row says where it will belong and until when the token
 * holds. A deployment token stays here while it still has registrations left.
 */
function PendingDevices({ tokens, onChanged }: { tokens: Row[]; onChanged: () => Promise<unknown> }) {
  const { notify } = useApp();
  const revoke = async (id: string) => {
    try {
      await api('/enrollment-tokens/' + id + '/revoke', 'POST');
      await onChanged();
      notify(tr("Токен отозван: новых компьютеров он не зарегистрирует"), 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };
  const pending: Column<Row>[] = [
    { key: 'place', title: tr("Подразделение"), render: (token) => <Cell primary={token.department} secondary={token.group} /> },
    {
      key: 'state',
      title: tr("Статус"),
      render: (token) => (
        <Cell
          primary={tr("Ждёт установки агента")}
          secondary={token.single_use ? tr("одноразовый токен: один компьютер") : tr("для раскатки: осталось {0} из {1}", token.uses_left, token.max_uses)}
        />
      ),
    },
    { key: 'until', title: tr("Токен действует до"), render: (token) => formatDateTime(token.expires_at, true), width: '190px' },
    { key: 'by', title: tr("Добавил"), render: (token) => <Cell primary={token.created_by} secondary={formatDateTime(token.created_at, true)} />, width: '190px' },
    {
      key: 'revoke',
      title: '',
      render: (token) => (
        <Button size="small" onClick={() => void revoke(token.id)}>
          {tr("Отозвать")}
        </Button>
      ),
      width: '120px',
    },
  ];
  return (
    <Panel
      flush
      title={tr("Ждут установки агента")}
      count={tokens.length}
      description={tr("Добавлены, но агент на компьютере ещё не установлен. После установки компьютер сам перейдёт в список ниже; если токен истёк, добавьте устройство заново.")}
    >
      <DataTable label={tr("Ждут установки агента")} columns={pending} rows={tokens} rowKey={(token) => token.id} />
    </Panel>
  );
}

const columns = (unavailable: boolean): Column<Row>[] => [
  { key: 'host', title: tr("Устройство"), render: (e) => <Cell primary={e.hostname} secondary={e.username || tr("пользователь не определён")} />, sort: (e) => e.hostname },
  { key: 'department', title: tr("Подразделение"), render: (e) => <Cell primary={e.department} secondary={(e.groups ?? [e.group]).join(', ')} />, sort: (e) => e.department },
  {
    key: 'status',
    title: tr("Регистрация"),
    render: (e) => (
      <Cell
        primary={<RegistrationBadge endpoint={e} />}
        secondary={
          e.status === 'attention'
            ? <StatusBadge value="attention" labels={endpointStatusLabel} tones={endpointStatusTone} />
            : (!e.registered || !e.enabled) && !removalOf(e) ? tr("агент не удалён") : undefined
        }
        plain
      />
    ),
    sort: registrationState,
    width: '180px',
  },
  {
    key: 'agent',
    title: tr("Агент"),
    render: (e) => (
      <Cell
        primary={<AgentBadge endpoint={e} unavailable={unavailable} />}
        secondary={e.agent_version ? <span className="dlp-mono" title={tr("Последняя известная версия агента")}>v{e.agent_version}</span> : undefined}
        plain
      />
    ),
    sort: (e) => agentContacts[agentContactState(e)].order,
    width: '212px',
  },
  {
    key: 'seen',
    title: tr("Последний контакт агента"),
    render: (e) => {
      const value = lastAgentContact(e);
      return value ? <time dateTime={value} title={formatDateTime(value)}>{relativeTime(value)}</time> : '—';
    },
    sort: (e) => lastAgentContact(e) ?? '',
    width: '160px',
  },
];

export function EndpointsPage() {
  const { can } = useApp();
  const showRecording = can(watchPermissions);
  const [search, setSearch] = useState('');
  const [params] = useState(routeParams);
  const [status, setStatus] = useState(params.get('status') ?? '');
  const [department, setDepartment] = useState('');
  const [group, setGroup] = useState('');
  const [open, setOpen] = useState(params.get('open') ?? '');
  const [enroll, setEnroll] = useState(params.has('enroll'));
  // Tabs of the agent: its versions and updates (AG-07), the protocols of USB enforcement tests (PL-03, US-04), the
  // self-protection and client certificates (AG-08, AG-03).
  const tabs = ['devices', 'updates', 'tests', ...(can('settings') ? ['agent', 'look'] : []), 'license'];
  const [tab, setTab] = useState(tabs.includes(params.get('tab') ?? '') ? String(params.get('tab')) : 'devices');
  const order = useRef<Row[]>([]);
  const q = useDebounced(search);
  const files = useReportDownload();
  const exportQuery = query({ q: search.trim(), department, group, status });
  // The status is applied here rather than on the server, so that every quick filter can show its count.
  const list = useLoader<Row[]>(
    (owner) => withRequestDeadline((signal) => api('/endpoints' + query({ q, department, group }), 'GET', undefined, { signal }), endpointRequestMilliseconds, owner),
    [q, department, group, showRecording],
    showRecording ? recordingRefreshSeconds : 60,
  );
  // Added and not installed yet: the tokens in force nobody has registered with.
  const waiting = useLoader<Row[]>(() => (can('devices') ? api('/enrollment-tokens') : Promise.resolve([])), [], 60);
  const reload = () => Promise.all([list.reload(), waiting.reload()]);
  const all = list.data ?? [];
  const rows = useMemo(() => (list.data ?? []).filter((endpoint) => !status || endpoint.status === status), [list.data, status]);
  const statusFilters = Object.entries(endpointStatusLabel)
    .map(([value, label]) => ({ value, label, count: all.filter((endpoint) => endpoint.status === value).length }))
    .filter((option) => option.count > 0 || option.value === status);
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  const visibleColumns = columns(Boolean(list.error));
  if (showRecording) visibleColumns.push(
    {
      key: 'recording',
      title: tr("Запись экрана"),
      width: '180px',
      render: (endpoint: Row) => endpoint.screen_recording
        ? <ScreenRecordingStatus recording={endpoint.screen_recording} unavailable={Boolean(list.error)} />
        : <Muted>—</Muted>,
    },
  );
  return (
    <Page
      title={tr("Устройства")}
      description={tr("Защищаемые компьютеры и состояние агентов.")}
      actions={
        tab === 'devices' && (
        <>
          {can('export') && (
            <MenuButton
              label={tr("Экспорт")}
              icon={<Icon name="download" />}
              loading={files.pending}
              items={[
                { key: 'csv', label: tr("Таблица CSV"), onClick: () => files.download('/reports/endpoints.csv' + exportQuery) },
                { key: 'pdf', label: tr("Документ PDF"), onClick: () => files.download('/reports/endpoints.pdf' + exportQuery) },
              ]}
            />
          )}
          <RefreshButton onClick={reload} />
          {can('devices') && (
            <Button appearance="primary" icon={<Icon name="add" />} onClick={() => setEnroll(true)}>
              
              {tr("Подключить устройство")}
            </Button>
          )}
        </>
        )
      }
    >
      <TabList selectedValue={tab} onTabSelect={(_, data) => setTab(String(data.value))}>
        <Tab value="devices">{tr("Компьютеры")}</Tab>
        <Tab value="updates">{tr("Обновления агента")}</Tab>
        <Tab value="tests">{tr("Испытания запрета USB")}</Tab>
        {can('settings') && <Tab value="agent">{tr("Настройки агента")}</Tab>}
        {can('settings') && <Tab value="look">{tr("Уведомления и водяной знак")}</Tab>}
        <Tab value="license">{tr("Лицензия")}</Tab>
      </TabList>
      {tab === 'updates' && <AgentUpdates />}
      {tab === 'tests' && <EnforcementTests />}
      {tab === 'agent' && <AgentSettings />}
      {tab === 'look' && <LookSettings />}
      {tab === 'license' && <LicenseTab />}
      {tab === 'devices' && <ErrorBar message={list.error} onRetry={list.reload} />}
      {tab === 'devices' && <ErrorBar message={files.error} />}
      {/* Above the list: what was just added is seen at once, however long the list of computers is. */}
      {tab === 'devices' && (waiting.data ?? []).length > 0 && <PendingDevices tokens={waiting.data ?? []} onChanged={waiting.reload} />}
      {tab === 'devices' && (
      <Panel
        flush
        lead={<QuickFilters label={tr("Статус устройства")} value={status} onChange={setStatus} options={[{ value: '', label: tr("Все"), count: all.length }, ...statusFilters]} />}
        actions={
          <Filters>
            <Search placeholder={tr("Имя компьютера")} value={search} onChange={setSearch} />
            <FilterSelect aria-label={tr("Подразделение")} value={department} onChange={(_, data) => setDepartment(data.value)}>
              <option value="">{tr("Все подразделения")}</option>
              {(departments.data ?? []).map((item) => (
                <option key={item.id} value={item.name}>
                  {item.name}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect aria-label={tr("Группа устройств")} value={group} onChange={(_, data) => setGroup(data.value)}>
              <option value="">{tr("Все группы")}</option>
              {(groups.data ?? []).map((item) => (
                <option key={item.id} value={item.name}>
                  {item.name}
                </option>
              ))}
            </FilterSelect>
          </Filters>
        }
      >
        <DataTable
          label={tr("Устройства")}
          columns={visibleColumns}
          rows={rows}
          rowKey={(row) => row.id}
          onOpen={(row) => setOpen(row.id)}
          activeKey={open}
          orderRef={order}
          loading={list.loading}
          empty={<EmptyState title={tr("Устройств не найдено")} hint={tr("Подключите компьютер или измените фильтры.")} />}
        />
      </Panel>
      )}
      {open && (
        <EndpointSheet
          endpointId={open}
          onClose={() => setOpen('')}
          onChanged={list.reload}
          step={() => rowStep(order.current, (row) => row.id === open, (row) => setOpen(row.id))}
        />
      )}
      {enroll && (
        <EnrollDialog
          onClose={() => {
            setEnroll(false);
            void waiting.reload();
          }}
        />
      )}
    </Page>
  );
}
