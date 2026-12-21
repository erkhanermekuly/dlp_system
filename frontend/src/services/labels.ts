import { locale, tr } from './i18n';
/** Russian wording for the codes the server uses, and shared formatters. */

export type Tone = 'success' | 'warning' | 'danger' | 'important' | 'informative' | 'subtle' | 'brand' | 'severe';

export const severityLabel: Record<string, string> = {
  critical: tr("Критический"),
  high: tr("Высокий"),
  medium: tr("Средний"),
  low: tr("Низкий"),
};
export const severityTone: Record<string, Tone> = { critical: 'danger', high: 'severe', medium: 'warning', low: 'success' };
export const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export const incidentStatusLabel: Record<string, string> = {
  new: tr("Новый"),
  assigned: tr("Назначен"),
  investigating: tr("В расследовании"),
  waiting: tr("Ожидает информации"),
  confirmed: tr("Подтверждён"),
  false_positive: tr("Ложное срабатывание"),
  closed: tr("Закрыт"),
};
export const incidentStatusTone: Record<string, Tone> = {
  // The severity beside it carries the alarm; a new incident is marked calmly, as the picture of the console has it.
  new: 'brand',
  assigned: 'important',
  investigating: 'informative',
  waiting: 'warning',
  confirmed: 'severe',
  false_positive: 'subtle',
  closed: 'success',
};

export const endpointStatusLabel: Record<string, string> = {
  active: tr("Активен"),
  offline: tr("Не в сети"),
  agent_stopped: tr("Агент удалён или остановлен"),
  attention: tr("Требует внимания"),
  disabled: tr("Отключён администратором"),
  unregistered: tr("Не зарегистрирован"),
};
export const endpointStatusTone: Record<string, Tone> = {
  active: 'success',
  offline: 'subtle',
  agent_stopped: 'severe',
  attention: 'warning',
  disabled: 'danger',
  unregistered: 'important',
};

export const policyStatusLabel: Record<string, string> = {
  draft: tr("Черновик"),
  active: tr("Действует"),
  paused: tr("Приостановлена"),
  archived: tr("В архиве"),
};
export const policyStatusTone: Record<string, Tone> = { draft: 'informative', active: 'success', paused: 'warning', archived: 'subtle' };

export const channelLabel: Record<string, string> = {
  usb: tr("USB-устройства"),
  file: tr("Файловые операции"),
  web: tr("Веб и облака"),
  download: tr("Загрузки браузера"),
  email: tr("Электронная почта"),
  print: tr("Печать"),
  app: tr("Программы и мессенджеры"),
  screen: tr("Снимки экрана"),
  clipboard: tr("Буфер обмена"),
  command: tr("Команды администраторов"),
  device: tr("Телефоны, Bluetooth, диски"),
  defender: 'Microsoft Defender',
  ransomware: tr("Подозрение на шифрование"),
  agent: tr("Агент"),
};

/** The channels a policy may be written for, in the order the forms and filters offer them. */
export const policyChannels = ['usb', 'file', 'web', 'download', 'email', 'print', 'app', 'screen', 'clipboard'];

/**
 * Desktop messengers and desktop applications of AI services a policy of the channel «app» names by identifier; any
 * other program is named by its file.
 */
export const applicationLabel: Record<string, string> = {
  telegram: 'Telegram',
  whatsapp: 'WhatsApp',
  viber: 'Viber',
  signal: 'Signal',
  discord: 'Discord',
  skype: 'Skype',
  wechat: 'WeChat',
  chatgpt: 'ChatGPT',
  codex: 'Codex (OpenAI)',
  claude: 'Claude',
  copilot: 'Microsoft Copilot',
  perplexity: 'Perplexity',
  deepseek: 'DeepSeek',
};

/** Clipboard enforcement for text copied in Windows or for a desktop AI application. */
const clipboardMechanism = 'agent.clipboard';

/** The AI application an event about the clipboard names. */
const aiApplicationName = (details: Record<string, unknown>) =>
  String(details?.application_name || applicationLabel[String(details?.application ?? '')] || details?.application || details?.domain || '');

export const outcomeLabel: Record<string, string> = {
  audit: tr("Зарегистрировано"),
  allowed: tr("Разрешено"),
  failed: tr("Ошибка"),
  unverified: tr("Блокировка не подтверждена"),
  unsupported: tr("Не поддерживается"),
  configured_pending_test: tr("Настроено, ждёт испытания"),
  blocked: tr("Заблокировано"),
  quarantine: tr("Действует: карантин на съёмных носителях"),
  browser: tr("Действует: расширение браузера"),
  download: tr("Действует: загрузки браузера проверяются"),
  eject: tr("Действует: носители без разрешения извлекаются"),
  program: tr("Действует: запрещённые программы закрываются"),
  screen: tr("Действует: снимки экрана проверяются"),
  clipboard: tr("Действует: буфер обмена проверяется"),
  mail: tr("Действует: почтовый сервер"),
  held: tr("Задержано до решения"),
  no_browser_extension: tr("Работа расширения подтверждена не во всех браузерах"),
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
  download: 'success',
  download_capability_unreported: 'warning',
  eject: 'success',
  program: 'success',
  screen: 'success',
  clipboard: 'success',
  clipboard_capability_unreported: 'warning',
  mail: 'success',
  held: 'warning',
  no_browser_extension: 'danger',
};

export const defenderOutcomeLabel: Record<string, string> = {
  detected: tr("Угроза обнаружена"),
  quarantined: tr("Угроза помещена в карантин"),
  removed: tr("Угроза удалена"),
  cleaned: tr("Очистка выполнена"),
  blocked: tr("Угроза заблокирована"),
  allowed: tr("Угроза разрешена антивирусом"),
  failed: tr("Не удалось устранить угрозу"),
  action_taken: tr("Действие антивируса выполнено"),
  folder_write_blocked: tr("Запись в папку заблокирована"),
  folder_write_audited: tr("Запись в папку зафиксирована"),
  sector_write_blocked: tr("Запись на диск заблокирована"),
  sector_write_audited: tr("Запись на диск зафиксирована"),
  unverified: tr("Сообщение антивируса не подтверждено"),
};
export const defenderOutcomeTone: Record<string, Tone> = {
  detected: 'danger', quarantined: 'success', removed: 'success', cleaned: 'success', blocked: 'success',
  allowed: 'warning', failed: 'danger', action_taken: 'informative', unverified: 'warning',
  folder_write_blocked: 'success', folder_write_audited: 'informative', sector_write_blocked: 'success', sector_write_audited: 'informative',
};

export const policyDeliveryLabel: Record<string, string> = {
  ...outcomeLabel,
  audit: tr("Подтверждена агентом"),
  agent_unavailable: tr("Нет актуальной связи с агентом"),
  configured_pending_test: tr("Настройка USB подтверждена агентом"),
  not_reported: tr("нет подтверждения от агента"),
  unexpected_receipt: tr("Агент сообщил неожиданный статус"),
  usb_capability_unreported: tr("Агент не подтвердил локальное включение запрета USB"),
  clipboard_capability_unreported: tr("Агент не подтвердил поддержку проверки буфера обмена"),
  download_capability_unreported: tr("Агент не подтвердил поддержку проверки загрузок"),
  version_mismatch: tr("Агент не подтвердил текущую версию"),
};

export const roleLabel: Record<string, string> = {
  admin: tr("Администратор"),
};

export const modeLabel: Record<string, string> = {
  audit: tr("Audit — только регистрация"),
  alert: tr("Alert — регистрация и предупреждение"),
  block: tr("Block — запрет (носители: карантин; браузер: расширение; программы: закрытие; USB: после испытания)"),
  approval: tr("Approval — задержка до решения ИБ (почта, браузер)"),
};

export const conditionLabel: Record<string, string> = {
  untrusted: tr("Носитель не в списке доверенных"),
  any: tr("Любое событие канала"),
  keyword: tr("Ключевые слова"),
  regex: tr("Регулярное выражение"),
  extension: tr("Расширение файла"),
  classifier: tr("Классификатор данных"),
  uninspected: tr("Содержимое не проверено (зашифровано, повреждено…)"),
  fingerprint: tr("Фрагмент эталонного документа"),
  edm: tr("Данные из выгрузки (EDM)"),
  application: tr("Программы из списка"),
};

/** Why the content of a file could not be read (condition «Содержимое не проверено», CI-09). */
export const unreadReasonLabel: Record<string, string> = {
  encrypted: tr("Зашифрован или защищён паролем"),
  damaged: tr("Повреждён"),
  unsupported_format: tr("Формат не поддерживается"),
  size_limit: tr("Слишком большой"),
  archive_limit: tr("Слишком много файлов в архиве"),
  archive_depth: tr("Слишком глубокая вложенность архивов"),
  time_limit: tr("Проверка не уложилась во время"),
  timeout: tr("Проверка не уложилась во время"),
  page_limit: tr("Слишком много страниц"),
  no_extractable_text: tr("Нет текста"),
  ocr_unavailable: tr("Нет распознавания текста на картинках"),
  unread_picture: tr("Фото или скан не прочитан"),
  parser_failed: tr("Ошибка разбора"),
  empty_archive: tr("Пустой архив"),
  unreadable: tr("Файл не открылся"),
  access_denied: tr("Нет доступа к файлу"),
};

/** The type of a file as told by its bytes. */
export const formatLabel: Record<string, string> = {
  text: tr("Текст"),
  pdf: 'PDF',
  docx: 'Word (DOCX)',
  xlsx: 'Excel (XLSX)',
  pptx: 'PowerPoint (PPTX)',
  odt: tr("OpenDocument, текст"),
  ods: tr("OpenDocument, таблица"),
  odp: tr("OpenDocument, презентация"),
  rtf: 'RTF',
  picture: tr("Изображение"),
  zip: tr("Архив ZIP"),
  rar: tr("Архив RAR"),
  '7z': tr("Архив 7z"),
  tar: tr("Архив tar"),
  gzip: tr("Сжатый файл gzip"),
  bzip2: tr("Сжатый файл bzip2"),
  xz: tr("Сжатый файл xz"),
  ms_office_97: 'Office 97–2003 (DOC, XLS)',
  ms_office_encrypted: tr("Office с паролем"),
  program: tr("Программа"),
  unknown: tr("Неизвестный формат"),
};

/** What the reading of a file found out: its type by content, the reason it could not be read, the archive. */
export function inspectionSummary(details: Record<string, unknown>): [string, string][] {
  const rows: [string, string][] = [];
  const status = details?.inspection_status;
  if (status === 'inspected') rows.push([tr("Содержимое"), tr("Проверено")]);
  else if (status === 'not_inspected' && details?.reason) rows.push([tr("Содержимое"), tr("Не проверено: ") + (unreadReasonLabel[String(details.reason)] ?? String(details.reason))]);
  const format = details?.detected_format;
  if (typeof format === 'string' && format) rows.push([tr("Тип по содержимому"), formatLabel[format] ?? format]);
  if (typeof details?.archive_members === 'number')
    rows.push([tr("Архив"), tr("файлов: {0}, прочитано документов: {1}", details.archive_members, details.archive_documents ?? 0)]);
  if (details?.partial) {
    const parts = [
      details.unread_encrypted ? tr("с паролем: {0}", details.unread_encrypted) : '',
      details.unread_damaged ? tr("повреждено: {0}", details.unread_damaged) : '',
      details.unread_limit ? tr("пропущено по пределам: {0}", details.unread_limit) : '',
    ].filter(Boolean);
    rows.push([tr("Не прочитано"), parts.join(', ') || tr("часть файла")]);
  }
  if (details?.ocr) rows.push([tr("Распознавание текста"), tr("Текст прочитан на картинках")]);
  return rows;
}

export const classifierLabel: Record<string, string> = {
  kz_iin: tr("ИИН (12 цифр с контрольным разрядом)"),
  iban_kz: tr("Банковский счёт KZ IBAN"),
  payment_card: tr("Номер платёжной карты"),
  credentials: tr("Пароли и приватные ключи"),
  student_records: tr("Учебные ведомости"),
  confidential_marker: tr("Гриф конфиденциальности"),
  eds_key: tr("Ключи ЭЦП и закрытые ключи (.p12, .pfx, JKS, PEM) — по содержимому файла"),
  kz_bin: tr("БИН (12 цифр с контрольным разрядом)"),
  kz_phone: tr("Номер телефона РК"),
  kz_id_document: tr("Удостоверение личности или паспорт РК"),
  personal_data_marker: tr("Упоминание персональных данных"),
  medical_data: tr("Медицинские сведения"),
};

export const locationLabel: Record<string, string> = {
  any: tr("Везде в наблюдаемых каталогах и на носителях"),
  removable: tr("Только запись на съёмный носитель"),
  untrusted_removable: tr("Только запись на недоверенный носитель"),
  cloud: tr("Только папки облачных дисков (OneDrive, Google Диск, Dropbox, Яндекс Диск)"),
};

/** The clients of cloud storage whose folders the agent knows, as it names them in events. */
export const cloudProviderLabel: Record<string, string> = {
  onedrive: 'OneDrive',
  google_drive: tr("Google Диск"),
  dropbox: 'Dropbox',
  yandex_disk: tr("Яндекс Диск"),
  mailru_cloud: tr("Облако Mail.ru"),
  icloud: 'iCloud Drive',
};

/** The client of cloud storage a file was in; '' for a file that was in no folder of cloud storage. */
export function cloudProviderName(provider: unknown): string {
  if (typeof provider !== 'string' || !provider) return '';
  return cloudProviderLabel[provider] ?? tr("облачный диск");
}

export const usbActionLabel: Record<string, string> = {
  observe: tr("Наблюдать"),
  deny_write: tr("Запретить запись на съёмные диски"),
  deny_all: tr("Запретить чтение и запись (полный запрет)"),
};

export const eventTypeLabel: Record<string, string> = {
  'usb.volume_connected': tr("Подключён съёмный носитель"),
  'usb.device_connected': tr("Подключено USB-устройство"),
  'usb.volume_removed': tr("Носитель отключён"),
  'file.created': tr("Файл создан"),
  'file.modified': tr("Файл изменён"),
  'file.deleted': tr("Файл удалён"),
  'file.renamed': tr("Файл переименован или перемещён"),
  'file.inspected': tr("Содержимое файла проверено"),
  'file.download': tr("Скачивание файла через браузер"),
  'file.inspection_failed': tr("Содержимое не проверено"),
  'file.removable_write': tr("Запись на съёмный носитель"),
  'file.quarantine_released': tr("Возврат файла из карантина"),
  'file.cloud_write': tr("Запись в папку облачного диска"),
  'bulk.export': tr("Массовая выгрузка"),
  'file.bulk_taken': tr("Файл убран при массовой выгрузке"),
  'agent.cloud_folders': tr("Агент нашёл папки облачных дисков"),
  'web.request_observed': tr("Веб-запрос (журнал прокси)"),
  'web.upload': tr("Отправка файла через браузер"),
  'web.message': tr("Отправка письма или текста через браузер"),
  'web.approval_requested': tr("Запрошено разрешение на отправку через браузер"),
  'agent.tamper.browser_extension': tr("Браузер работает без расширения DLP"),
  'web.extension_restored': tr("Расширение DLP снова работает в браузере"),
  'usb.media_blocked': tr("Съёмный носитель заблокирован"),
  'usb.access_requested': tr("Запрошен доступ к носителю"),
  'email.delivery_observed': tr("Отправка почты (журнал сервера)"),
  'agent.queue_overflow': tr("Переполнение очереди агента"),
  'agent.inspection_overflow': tr("Переполнение очереди проверки"),
  'agent.quarantine_purged': tr("Карантин агента: удалены файлы с истёкшим сроком"),
  'agent.watcher_error': tr("Сбой наблюдателя каталогов"),
  'agent.enforcement_failed': tr("Сбой применения запрета"),
  'agent.policy_error': tr("Ошибка политики на агенте"),
  'agent.capability_error': tr("Возможность агента недоступна"),
  'agent.update_failed': tr("Сбой обновления агента"),
  'app.launch_blocked': tr("Запуск программы заблокирован"),
  'screen.capture': tr("Снимок экрана"),
  'clipboard.copy': tr("Копирование текста в буфер обмена"),
  'app.launched': tr("Запуск программы"),
  'app.file_transfer': tr("Приложение открыло файл"),
  'print.document': tr("Печать документа"),
  'command.executed': tr("Команда привилегированной учётной записи"),
  'device.connected': tr("Подключено устройство: телефон, Bluetooth или привод дисков"),
  'device.disconnected': tr("Отключено устройство: телефон, Bluetooth или привод дисков"),
  'defender.threat': tr("Событие из журнала Microsoft Defender"),
  'defender.folder_access': tr("Контролируемый доступ Microsoft Defender"),
  'ransomware.suspected': tr("Признаки массового шифрования"),
  'agent.stop_authorized': tr("Агент остановлен или удалён с разрешения"),
  'agent.tamper.stopped': tr("Служба агента остановлена без разрешения"),
  'agent.tamper.killed': tr("Процесс агента завершён без разрешения"),
  'agent.tamper.guard_stopped': tr("Служба-наблюдатель агента остановлена"),
  'agent.tamper.integrity': tr("Изменены файлы агента"),
  'agent.tamper.service_config': tr("Изменены параметры службы агента"),
  'agent.tamper.firewall': tr("Брандмауэр блокирует связь агента"),
  'agent.tamper.uninstall_denied': tr("Попытка удалить агент без разрешения ИБ"),
  'agent.tamper.unlock_denied': tr("Попытка отключить самозащиту агента"),
  'email.message': tr("Отправка письма (проверка почтовым сервером)"),
  'email.attachment': tr("Вложение письма (проверка почтовым сервером)"),
  'agent.certificate_received': tr("Агент получил сертификат"),
  'agent.certificate_failed': tr("Агент не получил сертификат"),
  'agent.content_sets_failed': tr("Агент не получил эталоны и выгрузки"),
  'agent.discovery_unreported': tr("Итог поиска данных в покое не передан серверу"),
  'agent.queue_reset': tr("Очередь событий агента повреждена и создана заново"),
  'watch.shadow_failed': tr("Особый контроль: копия отправленного файла не сохранена"),
};

/** Event type in plain words. Synthetic fixture events are named as such; an unknown code is shown as is. */
export function eventTypeName(type: string): string {
  if (eventTypeLabel[type]) return eventTypeLabel[type];
  const [channel, kind] = type.split('.');
  if (kind === 'demo_observation') return tr("Демонстрационное событие · {0}", channelLabel[channel] ?? channel);
  return type;
}

export function isSecurityEvidenceEvent(type: string): boolean {
  return type === 'defender.threat' || type === 'defender.folder_access' || type === 'ransomware.suspected';
}

export const auditActionLabel: Record<string, string> = {
  'auth.login': tr("Вход в систему"),
  'auth.logout': tr("Выход"),
  'auth.failed': tr("Неудачная попытка входа"),
  'auth.mfa_setup': tr("Начата настройка MFA"),
  'auth.mfa_enabled': tr("MFA включена"),
  'auth.password_changed': tr("Пароль изменён"),
  'auth.recovery_codes_regenerated': tr("Выпущены резервные коды"),
  'auth.recovery_used': tr("Использован резервный код"),
  'auth.session_revoked': tr("Сессия завершена"),
  'user.created': tr("Создан пользователь"),
  'user.enabled': tr("Пользователь включён"),
  'user.disabled': tr("Пользователь отключён"),
  'user.access_changed': tr("Изменены роли пользователя"),
  'user.password_reset': tr("Сброшен пароль пользователя"),
  'policy.created': tr("Создана политика"),
  'policy.updated': tr("Изменён черновик политики"),
  'policy.active': tr("Политика опубликована"),
  'policy.paused': tr("Политика приостановлена"),
  'policy.archived': tr("Политика перенесена в архив"),
  'policy.rollback': tr("Восстановлена версия политики"),
  'policy.reviewed': tr("Версия политики согласована"),
  'agent.token_created': tr("Выпущен токен регистрации"),
  'agent.token_revoked': tr("Токен регистрации отозван"),
  'agent.enrolled': tr("Зарегистрирован агент"),
  'agent.revoked': tr("Доступ агента отозван"),
  'agent.enabled': tr("Доступ агента возвращён"),
  'agent.unregistered': tr("Регистрация отозвана"),
  'agent.groups_changed': tr("Изменены группы устройства"),
  'agent.update_status': tr("Отчёт агента об обновлении"),
  'agent.target_version_changed': tr("Изменена целевая версия агента"),
  'incident.action': tr("Действие по инциденту"),
  'evidence.added': tr("Добавлено доказательство"),
  'evidence.downloaded': tr("Скачано доказательство"),
  'db.direct_access': tr("Прямое обращение к базе данных"),
  'db.service_access': tr("Обращение к базе резервного копирования"),
  'db.audit_disabled': tr("Отключено наблюдение за базой данных"),
  'emergency.request': tr("Обращение аварийной учётной записи"),
  'user.emergency_changed': tr("Изменён признак аварийной учётной записи"),
  'user.emergency_assigned': tr("Учётная запись назначена аварийной"),
  'oversight.security_head_changed': tr("Изменены получатели оповещений ИБ"),
  'report.privileged_roles_kept': tr("Сохранён квартальный отчёт о привилегированных ролях"),
  'incident.breach_notice_saved': tr("Сохранены сведения для уполномоченного органа"),
  'incident.breach_notice_exported': tr("Выгружены сведения для уполномоченного органа"),
  'api_token.created': tr("Выдан токен API внешней системы"),
  'api_token.revoked': tr("Отозван токен API внешней системы"),
  'evidence.hold_changed': tr("Изменён запрет автоудаления"),
  'report.exported': tr("Выгружен отчёт"),
  'content.inspected': tr("Проверен документ"),
  'usb.trust_granted': tr("Носитель добавлен в доверенные"),
  'usb.trust_changed': tr("Изменено доверие носителю"),
  'approval.requested': tr("Запрошено разрешение носителя"),
  'approval.approved': tr("Разрешение согласовано"),
  'approval.rejected': tr("Разрешение отклонено"),
  'integration.created': tr("Подключён источник событий"),
  'integration.changed': tr("Изменён источник событий"),
  'retention.updated': tr("Изменены сроки хранения"),
  'retention.purged': tr("Удалены просроченные данные"),
  'release.uploaded': tr("Загружен релиз агента"),
  'release.rollout_changed': tr("Изменена выдача релиза"),
  'release.paused': tr("Выдача релиза остановлена сервером: сбои обновления"),
  'enforcement.test_attested': tr("Зафиксировано испытание запрета"),
  'operations.alert_acknowledged': tr("Тревога принята в работу"),
  'operations.alerts_changed': tr("Изменились оперативные тревоги"),
  'operations.targets_changed': tr("Изменены пороги контроля"),
  'operations.readiness_exported': tr("Выгружен снимок покрытия"),
  'department.created': tr("Создано подразделение"),
  'group.created': tr("Создана группа устройств"),
  'system.initialized': tr("Система инициализирована"),
  'watch.procedure_updated': tr("Особый контроль: изменены правила"),
  'watch.requested': tr("Особый контроль: подана постановка"),
  'watch.approved': tr("Особый контроль: постановка утверждена"),
  'watch.rejected': tr("Особый контроль: постановка отклонена"),
  'watch.cancelled': tr("Особый контроль: постановка отозвана"),
  'watch.ended': tr("Особый контроль: снят досрочно"),
  'watch.expired': tr("Особый контроль: срок истёк"),
  'watch.expiry_reminder': tr("Особый контроль: напоминание о сроке"),
  'watch.incident_attached': tr("Особый контроль: привязан инцидент"),
  'watch.recordings_opened': tr("Особый контроль: открыты записи экрана"),
  'watch.recordings_purged': tr("Особый контроль: записи удалены по сроку"),
  'live.control_on': tr("Контроль: компьютер поставлен на контроль"),
  'live.control_off': tr("Контроль: компьютер снят с контроля"),
  'live.view_started': tr("Контроль: начат просмотр экрана"),
  'live.view_ended': tr("Контроль: просмотр экрана завершён"),
  'live.recording_started': tr("Контроль: начата запись экрана"),
  'live.recording_stopped': tr("Контроль: запись экрана завершена"),
  'live.recording_opened': tr("Контроль: открыта запись экрана"),
  'live.recording_deleted': tr("Контроль: запись экрана удалена по сроку хранения"),
  'watch.sessions_settings_updated': tr("Сеансы на серверах: изменены правила"),
  'watch.server_added': tr("Сеансы на серверах: сервер взят под запись"),
  'watch.server_removed': tr("Сеансы на серверах: сервер снят с записи"),
  'watch.account_added': tr("Сеансы на серверах: учётная запись внесена в перечень"),
  'watch.account_removed': tr("Сеансы на серверах: учётная запись исключена из перечня"),
  'watch.session_started': tr("Вход на защищаемый сервер"),
  'watch.session_resumed': tr("Запись сеанса возобновлена"),
  'watch.session_lost': tr("Запись сеанса прервана"),
  'watch.session_unrecorded': tr("Вход на сервер мимо записи"),
  'rbac.single_role': tr("Роли сведены к одной: Администратор"),
  'privileged.account_added': tr("Учётная запись внесена в перечень привилегированных"),
  'privacy.restricted': tr("Ограничена обработка данных человека"),
  'web.approval_requested': tr("Запрошено разрешение на отправку через браузер"),
  'web.approval_approved': tr("Отправка через браузер разрешена"),
  'web.approval_rejected': tr("В отправке через браузер отказано"),
  'web.approval_revoked': tr("Разрешение на отправку через браузер отозвано"),
  'quarantine.release_requested': tr("Решено вернуть файл из карантина"),
  'quarantine.release_cancelled': tr("Решение о возврате файла из карантина отменено"),
  'quarantine.released': tr("Файл возвращён из карантина"),
  'quarantine.release_failed': tr("Файл не удалось вернуть из карантина"),
  'license.installed': tr("Установлена лицензия"),
  'auth.confirmed': tr("Действие подтверждено паролем"),
  'auth.confirm_failed': tr("Неверный пароль при подтверждении действия"),
  'privacy.lifted': tr("Снято ограничение обработки данных"),
  'policy.exception_proposed': tr("По ложному срабатыванию предложено исключение в правило"),
  'privileged.account_removed': tr("Учётная запись исключена из перечня привилегированных"),
  'outbound.created': tr("Добавлен получатель (SIEM, веб-хук, Telegram)"),
  'outbound.changed': tr("Изменён получатель"),
  'outbound.deleted': tr("Удалён получатель"),
  'outbound.tested': tr("Проверка связи с получателем"),
  'policy.templates_applied': tr("Включены готовые политики"),
  'policy.template_updated': tr("Готовая политика обновлена поставкой"),
  'media.access_requested': tr("Запрошен доступ к съёмному носителю"),
  'media.access_granted': tr("Открыт доступ к съёмному носителю"),
  'media.access_revoked': tr("Доступ к съёмному носителю закрыт досрочно"),
  'directory.settings_updated': tr("Изменены настройки каталога"),
  'directory.tested': tr("Проверка подключения к каталогу"),
  'directory.synced': tr("Сверка с каталогом"),
  'directory.sync_failed': tr("Сверка с каталогом не выполнена"),
  'auth.directory_user_created': tr("Первый вход доменной учётной записи"),
  'auth.directory_unavailable': tr("Каталог недоступен при входе"),
  'sso.settings_updated': tr("Изменены настройки единого входа"),
  'sso.tested': tr("Проверка подключения к Keycloak"),
  'auth.sso_user_created': tr("Первый вход через Keycloak"),
  'auth.sso_conflict': tr("Единый вход: логин занят учётной записью консоли"),
  'auth.sso_failed': tr("Единый вход: ответ Keycloak не принят"),
  'auth.sso_refused': tr("Единый вход отменён"),
  'auth.sso_unavailable': tr("Keycloak недоступен при входе"),
  'watch.session_recording_opened': tr("Открыта запись сеанса на сервере"),
  'watch.session_incident_attached': tr("К сеансу привязан инцидент"),
  'watch.session_recording_purged': tr("Запись сеанса удалена по сроку"),
  'agent.certificate_issued': tr("Агенту выдан сертификат"),
  'agent.certificate_renewed': tr("Сертификат агента продлён"),
  'agent.certificate_reset': tr("Сертификат агента сброшен"),
  'agent.uninstall_allowed': tr("Отправлена команда удаления агента"),
  'agent.uninstall_cancelled': tr("Отменена команда удаления агента"),
  'agent.uninstall_claimed': tr("Агент принял команду удаления"),
  'auth.break_glass': tr("Аварийное восстановление учётной записи"),
  'content_set.created': tr("Добавлен эталонный документ или выгрузка"),
  'content_set.archived': tr("Эталонный документ или выгрузка перенесены в архив"),
  'content_set.key_read': tr("Прочитан ключ хеширования выгрузок"),
  'demo.seeded': tr("Загружены демонстрационные данные"),
  'discovery.task_created': tr("Создано задание поиска данных в покое"),
  'discovery.task_changed': tr("Изменено задание поиска данных в покое"),
  'discovery.run_requested': tr("Запрошен внеочередной поиск данных в покое"),
  'discovery.findings_exported': tr("Выгружены находки поиска данных в покое"),
  'incident.document_issued': tr("Сформирован акт об инциденте"),
  'incident.review_recorded': tr("Код итога рассмотрения записан в журнал учёта"),
  'incident.document_downloaded': tr("Скачан акт об инциденте"),
  'incident.document_sent': tr("Акт об инциденте поставлен на отправку"),
  'incident.document_verified': tr("Проверена подлинность акта"),
  'mail.gateway_created': tr("Проверка почты: подключён почтовый сервер"),
  'mail.gateway_changed': tr("Проверка почты: изменено подключение почтового сервера"),
  'mail.gateway_token_renewed': tr("Проверка почты: выпущен новый токен почтового сервера"),
  'mail.held': tr("Письмо задержано до решения"),
  'mail.held_viewed': tr("Открыто задержанное письмо"),
  'mail.released': tr("Задержанное письмо выпущено"),
  'mail.refused': tr("Задержанное письмо отклонено"),
  'mail.delivered': tr("Выпущенное письмо передано почтовому серверу"),
  'mail.expired': tr("Срок решения по задержанному письму истёк"),
  'policy.corpus_tested': tr("Политика проверена на наборе документов"),
  'settings.agent_mtls': tr("Изменён режим проверки сертификатов агентов (mTLS)"),
  'settings.agent_uninstall_password': tr("Изменён пароль удаления агента"),
  'settings.incident_documents_changed': tr("Изменены настройки актов об инцидентах"),
  'settings.mail_server_changed': tr("Изменён почтовый сервер для отправки актов и оповещений"),
  'settings.mail_server_tested': tr("Проверка почтового сервера для отправки актов и оповещений"),
  'settings.mail_relay_changed': tr("Изменён сервер для отправки выпущенных писем"),
  'settings.mail_relay_checked': tr("Проверка сервера для отправки выпущенных писем"),
  'settings.user_notice_changed': tr("Изменено окно о запрете"),
  'settings.watermark_changed': tr("Изменён водяной знак на экране"),
  'settings.bulk_export_changed': tr("Изменено правило массовой выгрузки"),
  'watch.shadow_copy_downloaded': tr("Особый контроль: скачана копия отправленного файла"),
  'backup.backup.succeeded': tr("Резервная копия создана"),
  'backup.backup.failed': tr("Резервное копирование не выполнено"),
  'backup.restore.succeeded': tr("Проверка восстановления из резервной копии выполнена"),
  'backup.restore.failed': tr("Проверка восстановления из резервной копии не выполнена"),
};

/* Special control (specification 7.18). */
export const watchPermissions = 'watch|watch_approve|recordings|watch_audit';
export const screenRecordingLabel: Record<string, string> = {
  recording: tr("Идёт запись экрана"),
  paused: tr("Запись экрана приостановлена"),
  locked: tr("Экран заблокирован"),
  failed: tr("Сбой записи экрана"),
  waiting: tr("Ожидает начала записи"),
  offline: tr("Устройство вне сети"),
  unconfirmed: tr("Запись экрана не подтверждена"),
};
export const screenRecordingTone: Record<string, Tone> = {
  recording: 'success',
  paused: 'warning',
  locked: 'warning',
  failed: 'danger',
  waiting: 'subtle',
  offline: 'warning',
  unconfirmed: 'warning',
};
export const watchStatusLabel: Record<string, string> = {
  pending: tr("Ждёт утверждения"),
  active: tr("Действует"),
  rejected: tr("Отклонена"),
  cancelled: tr("Отозвана"),
  ended: tr("Снята досрочно"),
  expired: tr("Срок истёк"),
};
export const watchStatusTone: Record<string, Tone> = { pending: 'warning', active: 'brand', rejected: 'subtle', cancelled: 'subtle', ended: 'success', expired: 'success' };
export const watchBasisLabel: Record<string, string> = { internal_review: tr("Служебная проверка"), open_incident: tr("Открытый инцидент"), dismissal: tr("Предстоящее увольнение") };
export const watchTriggerLabel: Record<string, string> = {
  hourly: tr("часовой снимок"),
  interval: tr("по интервалу"),
  window: tr("смена окна"),
  policy: tr("срабатывание политики"),
  media: tr("подключение носителя"),
  print: tr("печать"),
};
export const watchActivityLabel: Record<string, string> = {
  started: tr("Запись начата"),
  stopped: tr("Запись остановлена"),
  app: tr("Программа"),
  window: tr("Окно"),
  paused: tr("Пауза: программа из списка исключений"),
  resumed: tr("Запись продолжена"),
  throttled: tr("Интервал увеличен из-за нагрузки"),
  url: tr("Открыт сайт"),
};
/* Sessions on protected servers (specification 7.17). */
export const sessionStatusLabel: Record<string, string> = { open: tr("Идёт сейчас"), closed: tr("Завершён"), lost: tr("Запись прервана") };
export const sessionStatusTone: Record<string, Tone> = { open: 'brand', closed: 'success', lost: 'danger' };
export const sessionProtocolLabel: Record<string, string> = { rdp: 'RDP', console: tr("Консоль"), ssh: 'SSH' };
export const sessionEndLabel: Record<string, string> = {
  logoff: tr("выход из системы"),
  disconnect: tr("отключение"),
  agent_stop: tr("остановка агента"),
  policy_off: tr("запись выключена"),
  no_contact: tr("нет связи с сервером"),
};

export const watchHistoryLabel: Record<string, string> = {
  requested: tr("Постановка подана"),
  approved: tr("Утверждена"),
  rejected: tr("Отклонена"),
  cancelled: tr("Отозвана"),
  ended: tr("Снята досрочно"),
  expired: tr("Срок истёк"),
  incident_attached: tr("Привязан инцидент"),
  recordings_purged: tr("Записи удалены"),
};

export const alertKindLabel: Record<string, string> = {
  agent_offline: tr("Нет связи с агентом"),
  agent_error: tr("Ошибка агента"),
  endpoint_protection_degraded: tr("Пропало подтверждение защиты"),
  policy_delivery: tr("Политика не подтверждена"),
  policy_missing: tr("Политики не назначены"),
  observation_missing: tr("Наблюдатель не подтверждён"),
  integration_missing: tr("Нет внешнего источника"),
  incident_overdue: tr("Просрочено расследование"),
  backup_stale: tr("Нет свежей резервной копии"),
  backup_failed: tr("Ошибка резервирования"),
  enforcement_review: tr("Нужно повторное испытание Block"),
  duplicate_hostname: tr("Повторная регистрация компьютера"),
  release_paused: tr("Раскатка обновления остановлена"),
  disk_low: tr("Мало места на диске"),
  quarantine_storage_low: tr("Мало места для карантина"),
  event_delay: tr("Задержка событий"),
  recipient_failing: tr("Получатель не принимает данные"),
  parsers_unavailable: tr("Разбор документов недоступен"),
  volume_anomaly: tr("Необычный объём у пользователя"),
  behavior_anomaly: tr("Отклонение от привычной активности"),
  gradual_export: tr("Возможная постепенная выгрузка"),
  license: tr("Лицензия"),
};

export const alertStatusLabel: Record<string, string> = { open: tr("Новая"), acknowledged: tr("Принята в работу"), resolved: tr("Условие исчезло") };
export const alertStatusTone: Record<string, Tone> = { open: 'danger', acknowledged: 'informative', resolved: 'success' };

const dateTime = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const shortDateTime = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

export function formatDateTime(value?: string | number | null, short = false): string {
  if (value === undefined || value === null || value === '') return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : (short ? shortDateTime : dateTime).format(date);
}

const clock = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit' });
const dayOfYear = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit' });
const fullDay = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit', year: 'numeric' });

/** A moment as two lines of a table: the time, and the day as «Сегодня», «Вчера» or its date. */
export function formatMoment(value?: string | number | null): { time: string; day: string } {
  const date = new Date(value ?? '');
  if (value === undefined || value === null || value === '' || Number.isNaN(date.getTime())) return { time: '—', day: '' };
  const midnight = (moment: Date) => new Date(moment.getFullYear(), moment.getMonth(), moment.getDate()).getTime();
  const days = Math.round((midnight(new Date()) - midnight(date)) / 86400000);
  const day = days === 0 ? tr("Сегодня") : days === 1 ? tr("Вчера") : (date.getFullYear() === new Date().getFullYear() ? dayOfYear : fullDay).format(date);
  return { time: clock.format(date), day };
}

export const formatNumber = (value?: number | null) => (value ?? 0).toLocaleString(locale);

/** «5 минут назад» for recent moments, a date otherwise. */
export function relativeTime(value?: string | null): string {
  if (!value) return '—';
  const seconds = Math.round((Date.now() - new Date(value).getTime()) / 1000);
  if (Number.isNaN(seconds)) return '—';
  if (seconds < 60) return tr("только что");
  if (seconds < 3600) return tr("{0} мин назад", Math.floor(seconds / 60));
  if (seconds < 86400) return tr("{0} ч назад", Math.floor(seconds / 3600));
  return formatDateTime(value, true);
}

export const formatBytes = (bytes: number) =>
  bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + tr(" МиБ") : bytes >= 1024 ? Math.round(bytes / 1024) + tr(" КиБ") : bytes + tr(" байт");

/** What an authorised stop of the agent was for, and how it was allowed (event «agent.stop_authorized»). */
const stopPurposeLabel: Record<string, string> = {
  stop: tr("остановка службы агента"),
  uninstall: tr("удаление агента"),
  update: tr("обновление агента"),
  maintenance: tr("обслуживание компьютера"),
};
const stopByLabel: Record<string, string> = {
  password: tr("по паролю администратора DLP"),
  console_permission: tr("по разрешению из консоли"),
  no_password_set: tr("пароль удаления не задан"),
};

/** The program an event of the channel «app» is about: the messenger by its name, another program by its file. */
const programName = (details: Record<string, unknown>) => applicationLabel[String(details?.application ?? '')] ?? String(details?.program ?? '');

/**
 * What an event of the channel «app» or an authorised stop of the agent says, in the words of the console: the
 * program, what the agent did about it, the file a messenger sent.
 */
const commandShellLabel: Record<string, string> = { powershell: 'PowerShell', cmd: tr("Командная строка"), process: tr("Программа из командной строки") };
const deviceKindLabel: Record<string, string> = { phone: tr("Телефон или портативное устройство"), bluetooth: 'Bluetooth', optical: tr("Привод дисков") };

export function eventFacts(type: string, details: Record<string, unknown>): [string, string][] {
  const rows: [string, string][] = [];
  const add = (label: string, value: unknown) => {
    if (value !== undefined && value !== null && value !== '') rows.push([label, String(value)]);
  };
  if (type === 'agent.stop_authorized') {
    add(tr("Что сделано"), stopPurposeLabel[String(details?.purpose)] ?? details?.purpose);
    add(tr("Как разрешено"), stopByLabel[String(details?.by)] ?? details?.by);
    return rows;
  }
  if (type === 'print.document') {
    // PR-01: what the journal of the print service of the computer tells about a printed document.
    add(tr("Документ"), details?.document);
    add(tr("Принтер"), details?.printer);
    add(tr("Страниц"), details?.pages);
    if (typeof details?.size === 'number' && details.size > 0) add(tr("Размер"), formatBytes(details.size));
    add(tr("Чьё задание"), details?.owner);
    add(tr("С компьютера"), details?.client);
    add(tr("Порт принтера"), details?.port);
    add(tr("Номер задания"), details?.job_id);
    return rows;
  }
  if (type === 'command.executed') {
    // PV-07: a command of PowerShell or of the command line of a privileged account; passwords in it are masked.
    add(tr("Оболочка"), commandShellLabel[String(details?.shell)] ?? details?.shell);
    add(tr("Команда"), details?.command);
    add(tr("Программа"), details?.program);
    add(tr("Запущена из"), details?.parent_program);
    add(tr("Учётная запись"), details?.account);
    return rows;
  }
  if (type === 'device.connected' || type === 'device.disconnected') {
    // US-08: a phone, a Bluetooth device (paired or removed) or a disc drive.
    add(tr("Устройство"), deviceKindLabel[String(details?.device_kind)] ?? details?.device_kind);
    add(tr("Название"), details?.device_name);
    add(tr("Идентификатор"), details?.device_id);
    return rows;
  }
  if (type === 'defender.threat') {
    add(tr("Имя угрозы"), details?.threat_name);
    add(tr("Категория угрозы"), details?.ransomware === true ? tr("Программа-вымогатель") : details?.category);
    add(tr("Идентификатор обнаружения"), details?.detection_id);
    add(tr("Идентификатор угрозы"), details?.threat_id);
    if (details?.defender_state === 'failed') add(tr("Код ошибки"), details?.error_code);
    return rows;
  }
  if (type === 'defender.folder_access') {
    add(tr("Программа"), details?.process);
    add(tr("Код события Windows"), details?.windows_event_id);
    return rows;
  }
  if (type === 'ransomware.suspected') {
    add(tr("Программа"), details?.process);
    add(tr("Затронуто файлов"), details?.affected_files);
    add(tr("Затронуто папок"), details?.affected_folders);
    add(tr("Переименовано файлов"), details?.renamed_files);
    add(tr("Перезаписано файлов"), details?.rewritten_files);
    add(tr("Время наблюдения, с"), details?.observation_seconds);
    return rows;
  }
  if (type === 'clipboard.copy') {
    const found = Array.isArray(details?.classifications) ? (details.classifications as Record<string, unknown>[]) : [];
    add(tr("Типы обнаруженных данных"), found.map((item) => `${classifierLabel[String(item.id)] ?? item.id} × ${item.count}`).join(', '));
    if (details?.enforcement_status === 'blocked') add(tr("Что сделал агент"), tr("Очистил буфер обмена"));
    if (details?.enforcement_status === 'failed') add(tr("Что сделал агент"), tr("Очистить буфер обмена не удалось"));
    return rows;
  }
  if (type === 'file.download') {
    add(tr("Файл"), details?.filename);
    add(tr("Путь"), details?.path);
    add(tr("Источник"), details?.domain);
    if (typeof details?.size === 'number') add(tr("Размер"), formatBytes(details.size));
    add(tr("Номер"), details?.reference);
    const found = Array.isArray(details?.classifications) ? (details.classifications as Record<string, unknown>[]) : [];
    add(tr("Типы обнаруженных данных"), found.map((item) => `${classifierLabel[String(item.id)] ?? item.id} × ${item.count}`).join(', '));
    if (details?.enforcement_status === 'quarantined') add(tr("Что сделал агент"), tr("Поместил файл в карантин"));
    if (details?.enforcement_status === 'failed') add(tr("Что сделал агент"), tr("Поместить файл в карантин не удалось"));
    return rows;
  }
  if (details?.enforcement_mechanism === clipboardMechanism) {
    // WB-05: what was about to be pasted into the desktop application of an AI service, judged on the clipboard.
    add(tr("ИИ-приложение"), aiApplicationName(details));
    add(tr("Сервис"), details?.domain);
    add(
      tr("Что проверено"),
      details?.how === 'clipboard_image' ? tr("Изображение из буфера обмена") : type === 'web.upload' ? tr("Файл, скопированный в буфер обмена") : tr("Текст из буфера обмена"),
    );
    if (type === 'web.upload' && details?.how !== 'clipboard_image') add(tr("Файл"), details?.filename);
    if (details?.enforcement_status === 'blocked') add(tr("Что сделал агент"), tr("Убрал содержимое из буфера обмена до вставки в приложение"));
    return rows;
  }
  if (!type.startsWith('app.')) return rows;
  add(tr("Программа"), programName(details));
  add(tr("Файл программы"), details?.program);
  if (type === 'app.file_transfer') {
    add(tr("Файл"), details?.path);
    if (typeof details?.size === 'number') add(tr("Размер"), formatBytes(details.size));
    add('SHA-256', details?.sha256);
    const found = Array.isArray(details?.classifications) ? (details.classifications as Record<string, unknown>[]) : [];
    add(tr("Найдено в файле"), found.map((item) => `${classifierLabel[String(item.id)] ?? item.id} × ${item.count}`).join('; '));
    return rows;
  }
  add(tr("Путь"), details?.path);
  add(tr("Продукт"), details?.product);
  add(tr("Издатель"), details?.company);
  add('PID', details?.pid);
  if (details?.enforcement_status === 'terminated') add(tr("Что сделал агент"), tr("Программа закрыта"));
  if (details?.enforcement_status === 'failed') add(tr("Что сделал агент"), tr("Закрыть программу не удалось: {0}", details?.enforcement_reason ?? tr("причина не указана")));
  return rows;
}

/** The most telling detail of an event for a one-line summary. */
export function eventSubject(details: Record<string, unknown>, type?: string): string {
  if (type === 'clipboard.copy') return tr("Текст из буфера обмена");
  if (type === 'defender.threat') return String(details?.threat_name || 'Microsoft Defender');
  if (type === 'defender.folder_access') return String(details?.process || 'Microsoft Defender');
  if (type === 'ransomware.suspected') return String(details?.process || tr("Изменения документов"));
  if (type === 'file.download') return [details?.filename || details?.path, details?.domain].filter(Boolean).join(' · ') || tr("Метаданные события");
  // A screenshot the agent read (the channel «screen»): from the clipboard or a saved file, and the program that took it.
  if (details?.enforcement_mechanism === 'agent.screen') {
    const taken = details?.how === 'file' ? tr("Файл снимка «{0}»", String(details?.filename ?? '')) : tr("Снимок в буфере обмена");
    return details?.program ? `${taken} · ${details.program}` : taken;
  }
  if (typeof details?.program === 'string' && details.program) {
    // A program that was started, or a file a messenger sent: the program, and the file when it is not the program itself.
    const file = String(details.path ?? '').split(/[\\/]/).pop() ?? '';
    return file && file.toLowerCase() !== details.program.toLowerCase() ? `${programName(details)} · ${file}` : programName(details);
  }
  if (typeof details?.purpose === 'string' && stopPurposeLabel[details.purpose]) return stopPurposeLabel[details.purpose];
  if (typeof details?.printer === 'string' && typeof details?.document === 'string') {
    return tr("{0} → {1}, страниц: {2}", details.document || tr("Документ без названия"), details.printer, details.pages ?? '?');
  }
  // The clipboard, judged for the desktop application of an AI service (WB-05): what it was and for which application.
  if (details?.enforcement_mechanism === clipboardMechanism) {
    const application = aiApplicationName(details);
    if (details?.how === 'clipboard_image') return tr("Изображение из буфера обмена → {0}", application);
    if (typeof details?.filename === 'string' && details.filename) return tr("Файл {0} из буфера обмена → {1}", details.filename, application);
    return tr("Текст из буфера обмена → {0}", application);
  }
  // Text pasted into a messenger or an AI service, or a message sent there (MS-01, WB-05): the site only.
  if (details?.how === 'paste' && typeof details?.domain === 'string') return tr("Вставка текста → {0}", details.domain);
  if (details?.how === 'message' && typeof details?.domain === 'string') return tr("Сообщение → {0}", details.domain);
  if (typeof details?.subject === 'string' && typeof details?.domain === 'string' && details.domain) {
    const recipients = Array.isArray(details.recipients) ? (details.recipients as unknown[]).filter((r) => typeof r === 'string') : [];
    const to = recipients.length ? ` → ${recipients.slice(0, 3).join(', ')}${recipients.length > 3 ? ` +${recipients.length - 3}` : ''}` : ` → ${details.domain}`;
    return `${details.subject ? `«${details.subject}»` : tr("Письмо без темы")}${to}`;
  }
  if (typeof details?.filename === 'string' && typeof details?.domain === 'string' && details.filename && details.domain) return `${details.filename} → ${details.domain}`;
  for (const key of ['path', 'filename', 'serial', 'model', 'domain', 'reason']) {
    const value = details?.[key];
    if (typeof value === 'string' && value) return value;
  }
  return tr("Метаданные события");
}
