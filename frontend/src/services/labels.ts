/** Russian wording for the codes the server uses, and shared formatters. */

export type Tone = 'success' | 'warning' | 'danger' | 'important' | 'informative' | 'subtle' | 'brand' | 'severe';

export const severityLabel: Record<string, string> = {
  critical: 'Критический',
  high: 'Высокий',
  medium: 'Средний',
  low: 'Низкий',
};
export const severityTone: Record<string, Tone> = { critical: 'danger', high: 'severe', medium: 'warning', low: 'success' };
export const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export const incidentStatusLabel: Record<string, string> = {
  new: 'Новый',
  assigned: 'Назначен',
  investigating: 'В расследовании',
  waiting: 'Ожидает информации',
  confirmed: 'Подтверждён',
  false_positive: 'Ложное срабатывание',
  closed: 'Закрыт',
};
export const incidentStatusTone: Record<string, Tone> = {
  new: 'danger',
  assigned: 'brand',
  investigating: 'informative',
  waiting: 'warning',
  confirmed: 'severe',
  false_positive: 'subtle',
  closed: 'success',
};

export const endpointStatusLabel: Record<string, string> = {
  active: 'Активен',
  offline: 'Не в сети',
  attention: 'Требует внимания',
  disabled: 'Отключён администратором',
  unregistered: 'Не зарегистрирован',
};
export const endpointStatusTone: Record<string, Tone> = {
  active: 'success',
  offline: 'subtle',
  attention: 'warning',
  disabled: 'danger',
  unregistered: 'important',
};

export const policyStatusLabel: Record<string, string> = {
  draft: 'Черновик',
  active: 'Действует',
  paused: 'Приостановлена',
  archived: 'В архиве',
};
export const policyStatusTone: Record<string, Tone> = { draft: 'informative', active: 'success', paused: 'warning', archived: 'subtle' };

export const channelLabel: Record<string, string> = {
  usb: 'USB-устройства',
  file: 'Файловые операции',
  web: 'Веб и облака',
  email: 'Электронная почта',
  print: 'Печать',
  agent: 'Агент',
};

export const outcomeLabel: Record<string, string> = {
  audit: 'Зарегистрировано',
  allowed: 'Разрешено',
  failed: 'Ошибка',
  unverified: 'Блокировка не подтверждена',
  unsupported: 'Не поддерживается',
  configured_pending_test: 'Настроено, ждёт испытания',
  blocked: 'Заблокировано',
  quarantine: 'Действует: карантин на съёмных носителях',
  browser: 'Действует: расширение браузера',
  eject: 'Действует: носители без разрешения извлекаются',
  no_browser_extension: 'Не действует: в браузере нет расширения',
};
export const outcomeTone: Record<string, Tone> = {
  audit: 'informative',
  allowed: 'success',
  failed: 'danger',
  unverified: 'warning',
  unsupported: 'subtle',
  configured_pending_test: 'warning',
  blocked: 'success',
  quarantine: 'success',
  browser: 'success',
  eject: 'success',
  no_browser_extension: 'danger',
};

export const roleLabel: Record<string, string> = {
  admin: 'Администратор',
};

export const modeLabel: Record<string, string> = {
  audit: 'Audit — только регистрация',
  alert: 'Alert — регистрация и предупреждение',
  block: 'Block — запрет (носители: карантин; браузер: расширение; USB: после испытания)',
  approval: 'Approval — не публикуется',
};

export const conditionLabel: Record<string, string> = {
  untrusted: 'Носитель не в списке доверенных',
  any: 'Любое событие канала',
  keyword: 'Ключевые слова',
  regex: 'Регулярное выражение',
  extension: 'Расширение файла',
  classifier: 'Классификатор данных',
};

export const classifierLabel: Record<string, string> = {
  kz_iin: 'ИИН (12 цифр с контрольным разрядом)',
  iban_kz: 'Банковский счёт KZ IBAN',
  payment_card: 'Номер платёжной карты',
  credentials: 'Пароли и приватные ключи',
  student_records: 'Учебные ведомости',
  confidential_marker: 'Гриф конфиденциальности',
  eds_key: 'Ключи ЭЦП и закрытые ключи (.p12, .pfx, JKS, PEM) — по содержимому файла',
};

export const locationLabel: Record<string, string> = {
  any: 'Везде в наблюдаемых каталогах и на носителях',
  removable: 'Только запись на съёмный носитель',
  untrusted_removable: 'Только запись на недоверенный носитель',
};

export const usbActionLabel: Record<string, string> = {
  observe: 'Наблюдать',
  deny_write: 'Запретить запись на съёмные диски',
  deny_all: 'Запретить чтение и запись (полный запрет)',
};

export const eventTypeLabel: Record<string, string> = {
  'usb.volume_connected': 'Подключён съёмный носитель',
  'usb.device_connected': 'Подключено USB-устройство',
  'usb.volume_removed': 'Носитель отключён',
  'file.created': 'Файл создан',
  'file.modified': 'Файл изменён',
  'file.deleted': 'Файл удалён',
  'file.renamed': 'Файл переименован или перемещён',
  'file.inspected': 'Содержимое файла проверено',
  'file.inspection_failed': 'Содержимое не проверено',
  'file.removable_write': 'Запись на съёмный носитель',
  'web.request_observed': 'Веб-запрос (журнал прокси)',
  'web.upload': 'Отправка файла через браузер',
  'web.message': 'Отправка письма через браузер',
  'usb.media_blocked': 'Съёмный носитель заблокирован',
  'usb.access_requested': 'Запрошен доступ к носителю',
  'email.delivery_observed': 'Отправка почты (журнал сервера)',
  'agent.queue_overflow': 'Переполнение очереди агента',
  'agent.inspection_overflow': 'Переполнение очереди проверки',
  'agent.quarantine_purged': 'Карантин агента: удалены файлы с истёкшим сроком',
  'agent.watcher_error': 'Сбой наблюдателя каталогов',
  'agent.enforcement_failed': 'Сбой применения запрета',
  'agent.policy_error': 'Ошибка политики на агенте',
  'agent.capability_error': 'Возможность агента недоступна',
  'agent.update_failed': 'Сбой обновления агента',
};

/** Event type in plain words. Synthetic fixture events are named as such; an unknown code is shown as is. */
export function eventTypeName(type: string): string {
  if (eventTypeLabel[type]) return eventTypeLabel[type];
  const [channel, kind] = type.split('.');
  if (kind === 'demo_observation') return `Демонстрационное событие · ${channelLabel[channel] ?? channel}`;
  return type;
}

export const auditActionLabel: Record<string, string> = {
  'auth.login': 'Вход в систему',
  'auth.logout': 'Выход',
  'auth.failed': 'Неудачная попытка входа',
  'auth.mfa_setup': 'Начата настройка MFA',
  'auth.mfa_enabled': 'MFA включена',
  'auth.password_changed': 'Пароль изменён',
  'auth.recovery_codes_regenerated': 'Выпущены резервные коды',
  'auth.recovery_used': 'Использован резервный код',
  'auth.session_revoked': 'Сессия завершена',
  'user.created': 'Создан пользователь',
  'user.enabled': 'Пользователь включён',
  'user.disabled': 'Пользователь отключён',
  'user.access_changed': 'Изменены роли пользователя',
  'user.password_reset': 'Сброшен пароль пользователя',
  'policy.created': 'Создана политика',
  'policy.updated': 'Изменён черновик политики',
  'policy.active': 'Политика опубликована',
  'policy.paused': 'Политика приостановлена',
  'policy.archived': 'Политика перенесена в архив',
  'policy.rollback': 'Восстановлена версия политики',
  'policy.reviewed': 'Версия политики согласована',
  'agent.token_created': 'Выпущен токен регистрации',
  'agent.enrolled': 'Зарегистрирован агент',
  'agent.revoked': 'Доступ агента отозван',
  'agent.enabled': 'Доступ агента возвращён',
  'agent.unregistered': 'Регистрация отозвана',
  'agent.groups_changed': 'Изменены группы устройства',
  'agent.update_status': 'Отчёт агента об обновлении',
  'agent.target_version_changed': 'Изменена целевая версия агента',
  'incident.action': 'Действие по инциденту',
  'evidence.added': 'Добавлено доказательство',
  'evidence.downloaded': 'Скачано доказательство',
  'evidence.hold_changed': 'Изменён запрет автоудаления',
  'report.exported': 'Выгружен отчёт',
  'content.inspected': 'Проверен документ',
  'usb.trust_granted': 'Носитель добавлен в доверенные',
  'usb.trust_changed': 'Изменено доверие носителю',
  'approval.requested': 'Запрошено разрешение носителя',
  'approval.approved': 'Разрешение согласовано',
  'approval.rejected': 'Разрешение отклонено',
  'integration.created': 'Подключён источник событий',
  'integration.changed': 'Изменён источник событий',
  'retention.updated': 'Изменены сроки хранения',
  'retention.purged': 'Удалены просроченные данные',
  'release.uploaded': 'Загружен релиз агента',
  'release.rollout_changed': 'Изменена выдача релиза',
  'enforcement.test_attested': 'Зафиксировано испытание запрета',
  'operations.alert_acknowledged': 'Тревога принята в работу',
  'operations.alerts_changed': 'Изменились оперативные тревоги',
  'operations.targets_changed': 'Изменены пороги контроля',
  'operations.readiness_exported': 'Выгружен снимок покрытия',
  'department.created': 'Создано подразделение',
  'group.created': 'Создана группа устройств',
  'system.initialized': 'Система инициализирована',
  'watch.procedure_updated': 'Особый контроль: изменены правила',
  'watch.requested': 'Особый контроль: подана постановка',
  'watch.approved': 'Особый контроль: постановка утверждена',
  'watch.rejected': 'Особый контроль: постановка отклонена',
  'watch.cancelled': 'Особый контроль: постановка отозвана',
  'watch.ended': 'Особый контроль: снят досрочно',
  'watch.expired': 'Особый контроль: срок истёк',
  'watch.expiry_reminder': 'Особый контроль: напоминание о сроке',
  'watch.incident_attached': 'Особый контроль: привязан инцидент',
  'watch.recordings_opened': 'Особый контроль: открыты записи экрана',
  'watch.recordings_purged': 'Особый контроль: записи удалены по сроку',
  'live.control_on': 'Контроль: компьютер поставлен на контроль',
  'live.control_off': 'Контроль: компьютер снят с контроля',
  'live.view_started': 'Контроль: начат просмотр экрана',
  'live.view_ended': 'Контроль: просмотр экрана завершён',
  'live.recording_started': 'Контроль: начата запись экрана',
  'live.recording_stopped': 'Контроль: запись экрана завершена',
  'live.recording_opened': 'Контроль: открыта запись экрана',
  'live.recording_deleted': 'Контроль: запись экрана удалена по сроку хранения',
  'watch.sessions_settings_updated': 'Сеансы на серверах: изменены правила',
  'watch.server_added': 'Сеансы на серверах: сервер взят под запись',
  'watch.server_removed': 'Сеансы на серверах: сервер снят с записи',
  'watch.account_added': 'Сеансы на серверах: учётная запись внесена в перечень',
  'watch.account_removed': 'Сеансы на серверах: учётная запись исключена из перечня',
  'watch.session_started': 'Вход на защищаемый сервер',
  'watch.session_resumed': 'Запись сеанса возобновлена',
  'watch.session_lost': 'Запись сеанса прервана',
  'watch.session_unrecorded': 'Вход на сервер мимо записи',
  'rbac.single_role': 'Роли сведены к одной: Администратор',
  'outbound.created': 'Добавлен получатель (SIEM, веб-хук, Telegram)',
  'outbound.changed': 'Изменён получатель',
  'outbound.deleted': 'Удалён получатель',
  'outbound.tested': 'Проверка связи с получателем',
  'policy.templates_applied': 'Включены готовые политики',
  'policy.template_updated': 'Готовая политика обновлена поставкой',
  'media.access_requested': 'Запрошен доступ к съёмному носителю',
  'media.access_granted': 'Открыт доступ к съёмному носителю',
  'media.access_revoked': 'Доступ к съёмному носителю закрыт досрочно',
  'directory.settings_updated': 'Изменены настройки каталога',
  'directory.tested': 'Проверка подключения к каталогу',
  'directory.synced': 'Сверка с каталогом',
  'directory.sync_failed': 'Сверка с каталогом не выполнена',
  'auth.directory_user_created': 'Первый вход доменной учётной записи',
  'auth.directory_unavailable': 'Каталог недоступен при входе',
  'sso.settings_updated': 'Изменены настройки единого входа',
  'sso.tested': 'Проверка подключения к Keycloak',
  'auth.sso_user_created': 'Первый вход через Keycloak',
  'auth.sso_conflict': 'Единый вход: логин занят учётной записью консоли',
  'auth.sso_failed': 'Единый вход: ответ Keycloak не принят',
  'auth.sso_refused': 'Единый вход отменён',
  'auth.sso_unavailable': 'Keycloak недоступен при входе',
  'watch.session_recording_opened': 'Открыта запись сеанса на сервере',
  'watch.session_incident_attached': 'К сеансу привязан инцидент',
  'watch.session_recording_purged': 'Запись сеанса удалена по сроку',
};

/* Special control (specification 7.18). */
export const watchPermissions = 'watch|watch_approve|recordings|watch_audit';
export const watchStatusLabel: Record<string, string> = {
  pending: 'Ждёт утверждения',
  active: 'Действует',
  rejected: 'Отклонена',
  cancelled: 'Отозвана',
  ended: 'Снята досрочно',
  expired: 'Срок истёк',
};
export const watchStatusTone: Record<string, Tone> = { pending: 'warning', active: 'brand', rejected: 'subtle', cancelled: 'subtle', ended: 'success', expired: 'success' };
export const watchBasisLabel: Record<string, string> = { internal_review: 'Служебная проверка', open_incident: 'Открытый инцидент', dismissal: 'Предстоящее увольнение' };
export const watchTriggerLabel: Record<string, string> = {
  interval: 'по интервалу',
  window: 'смена окна',
  policy: 'срабатывание политики',
  media: 'подключение носителя',
  print: 'печать',
};
export const watchActivityLabel: Record<string, string> = {
  started: 'Запись начата',
  stopped: 'Запись остановлена',
  app: 'Программа',
  window: 'Окно',
  paused: 'Пауза: программа из списка исключений',
  resumed: 'Запись продолжена',
  throttled: 'Интервал увеличен из-за нагрузки',
};
/* Sessions on protected servers (specification 7.17). */
export const sessionStatusLabel: Record<string, string> = { open: 'Идёт сейчас', closed: 'Завершён', lost: 'Запись прервана' };
export const sessionStatusTone: Record<string, Tone> = { open: 'brand', closed: 'success', lost: 'danger' };
export const sessionProtocolLabel: Record<string, string> = { rdp: 'RDP', console: 'Консоль', ssh: 'SSH' };
export const sessionEndLabel: Record<string, string> = {
  logoff: 'выход из системы',
  disconnect: 'отключение',
  agent_stop: 'остановка агента',
  policy_off: 'запись выключена',
  no_contact: 'нет связи с сервером',
};

export const watchHistoryLabel: Record<string, string> = {
  requested: 'Постановка подана',
  approved: 'Утверждена',
  rejected: 'Отклонена',
  cancelled: 'Отозвана',
  ended: 'Снята досрочно',
  expired: 'Срок истёк',
  incident_attached: 'Привязан инцидент',
  recordings_purged: 'Записи удалены',
};

export const alertKindLabel: Record<string, string> = {
  agent_offline: 'Нет связи с агентом',
  agent_error: 'Ошибка агента',
  policy_delivery: 'Политика не подтверждена',
  policy_missing: 'Политики не назначены',
  observation_missing: 'Наблюдатель не подтверждён',
  integration_missing: 'Нет внешнего источника',
  incident_overdue: 'Просрочено расследование',
  backup_stale: 'Нет свежей резервной копии',
  backup_failed: 'Ошибка резервирования',
  enforcement_review: 'Нужно повторное испытание Block',
  duplicate_hostname: 'Повторная регистрация компьютера',
};

export const alertStatusLabel: Record<string, string> = { open: 'Новая', acknowledged: 'Принята в работу', resolved: 'Условие исчезло' };
export const alertStatusTone: Record<string, Tone> = { open: 'danger', acknowledged: 'informative', resolved: 'success' };

const dateTime = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const shortDateTime = new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

export function formatDateTime(value?: string | number | null, short = false): string {
  if (value === undefined || value === null || value === '') return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : (short ? shortDateTime : dateTime).format(date);
}

export const formatNumber = (value?: number | null) => (value ?? 0).toLocaleString('ru-RU');

/** «5 минут назад» for recent moments, a date otherwise. */
export function relativeTime(value?: string | null): string {
  if (!value) return '—';
  const seconds = Math.round((Date.now() - new Date(value).getTime()) / 1000);
  if (Number.isNaN(seconds)) return '—';
  if (seconds < 60) return 'только что';
  if (seconds < 3600) return `${Math.floor(seconds / 60)} мин назад`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} ч назад`;
  return formatDateTime(value, true);
}

export const formatBytes = (bytes: number) =>
  bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + ' МиБ' : bytes >= 1024 ? Math.round(bytes / 1024) + ' КиБ' : bytes + ' байт';

/** The most telling detail of an event for a one-line summary. */
export function eventSubject(details: Record<string, unknown>): string {
  if (typeof details?.subject === 'string' && typeof details?.domain === 'string' && details.domain) {
    const recipients = Array.isArray(details.recipients) ? (details.recipients as unknown[]).filter((r) => typeof r === 'string') : [];
    const to = recipients.length ? ` → ${recipients.slice(0, 3).join(', ')}${recipients.length > 3 ? ` +${recipients.length - 3}` : ''}` : ` → ${details.domain}`;
    return `${details.subject ? `«${details.subject}»` : 'Письмо без темы'}${to}`;
  }
  if (typeof details?.filename === 'string' && typeof details?.domain === 'string' && details.filename && details.domain) return `${details.filename} → ${details.domain}`;
  for (const key of ['path', 'filename', 'serial', 'model', 'domain', 'reason']) {
    const value = details?.[key];
    if (typeof value === 'string' && value) return value;
  }
  return 'Метаданные события';
}
