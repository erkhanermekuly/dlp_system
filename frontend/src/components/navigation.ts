import { tr } from '../services/i18n';
import { watchPermissions } from '../services/labels';
import type { IconName } from './icons';

export interface NavItem {
  id: string;
  label: string;
  icon: IconName;
  /** Permission required to open the section; several separated by "|" mean "any of them". */
  permission: string;
  description: string;
  /** The section can still be opened through links and search. */
  hiddenFromMenu?: true;
}

export interface NavGroup {
  /** A name of the group for the code: the rail remembers the last section opened in it. */
  id: string;
  title: string;
  /** What the rail writes under the icon of the group. */
  label: string;
  icon: IconName;
  items: NavItem[];
}

/** Sections follow the work: see the state, investigate, configure protection, control, administer. */
export const navigation: NavGroup[] = [
  {
    id: 'home',
    title: '',
    label: tr("Обзор"),
    icon: 'home',
    items: [{ id: 'dashboard', label: tr("Обзор"), icon: 'dashboard', permission: 'reports', description: tr("Состояние защиты и события безопасности за выбранный период.") }],
  },
  {
    id: 'investigation',
    title: tr("Расследование"),
    label: tr("Расследование"),
    icon: 'investigation',
    items: [
      { id: 'incidents', label: tr("Инциденты"), icon: 'warning', permission: 'read', description: tr("Срабатывания правил, требующие проверки, и ход расследований.") },
      { id: 'assistant', label: tr("ИИ-ассистент"), icon: 'find_in_page', permission: 'read', description: tr("Сводка по DLP, приоритеты расследования и разбор инцидентов.") },
      { id: 'events', label: tr("События"), icon: 'bolt', permission: 'read', description: tr("Наблюдаемые действия и результаты проверки политик.") },
      { id: 'file-history', label: tr("История файла"), icon: 'history', permission: 'read', description: tr("Где встречался файл, кто с ним работал и куда его пытались передать.") },
      { id: 'behavior', label: tr("Анализ поведения"), icon: 'pulse', permission: 'read', description: tr("Отклонения от привычной активности и возможная постепенная выгрузка по нескольким каналам.") },
      {
        id: 'people',
        label: tr("Сотрудники"),
        icon: 'person',
        permission: 'read',
        description: tr("Люди, которых называют события: срабатывания правил, инциденты и уровень риска за период."),
        hiddenFromMenu: true,
      },
      {
        id: 'approvals',
        label: tr("Согласования"),
        icon: 'check_circle',
        permission: 'read',
        description: tr("Запросы сотрудников на отправку через браузер того, что задержала политика: разрешить на срок или отклонить."),
        hiddenFromMenu: true,
      },
      { id: 'notifications', label: tr("Уведомления"), icon: 'notifications', permission: 'read', description: tr("Предупреждения о новых инцидентах.") },
      {
        id: 'acts',
        label: tr("Акты об инцидентах"),
        icon: 'task',
        permission: 'read',
        description: tr("Официальные документы системы: акт о каждом инциденте, журнал выданных отчётов и выписок, проверка подлинности, реквизиты."),
      },
      {
        id: 'watch',
        label: tr("Особый контроль"),
        icon: 'visibility',
        permission: watchPermissions,
        description: tr("Запись экрана пользователя или компьютера на срок до 30 дней: постановки, записи, настройки."),
      },
      {
        id: 'control',
        label: tr("Контроль"),
        icon: 'videocam',
        permission: 'watch',
        description: tr("Экран компьютера сотрудника в реальном времени: включите контроль — откроется трансляция."),
      },
      {
        id: 'servers',
        label: tr("Сеансы на серверах"),
        icon: 'dns',
        permission: watchPermissions,
        description: tr("Входы администраторов на защищаемые серверы по RDP и SSH, их записи и настройки записи."),
        hiddenFromMenu: true,
      },
    ],
  },
  {
    id: 'protection',
    title: tr("Защита"),
    label: tr("Защита"),
    icon: 'protection',
    items: [
      { id: 'policies', label: tr("Политики"), icon: 'shield', permission: 'read', description: tr("Правила обнаружения, область их действия и публикация.") },
      {
        id: 'content',
        label: tr("Эталоны и выгрузки"),
        icon: 'file_copy',
        permission: 'policies',
        description: tr("Эталонные документы и выгрузки студентов и сотрудников для точного сравнения. Хранятся только хеши."),
      },
      { id: 'endpoints', label: tr("Устройства"), icon: 'desktop_windows', permission: 'read', description: tr("Защищаемые компьютеры и состояние агентов.") },
      { id: 'media', label: tr("Съёмные носители"), icon: 'usb', permission: 'read', description: tr("Доверенные носители, обнаруженные подключения и согласования.") },
      {
        id: 'bulk',
        label: tr("Массовая выгрузка"),
        icon: 'bulk_export',
        permission: 'read',
        description: tr("Много файлов за короткое время на съёмный носитель, в облачное хранилище или через браузер: кто это сделал, с какого компьютера, куда — и остановлена ли выгрузка."),
      },
      {
        id: 'mail',
        label: tr("Почта"),
        icon: 'mail',
        permission: 'read',
        description: tr("Письма, которые почтовый сервер университета проверяет у DLP-сервера: задержанные до решения, проверенные и правила."),
      },
      {
        id: 'discovery',
        label: tr("Данные в покое"),
        icon: 'folder',
        permission: 'read',
        description: tr("Поиск защищаемых данных на дисках компьютеров и в общих папках: где лежат, кто владелец, кому открыты."),
      },
    ],
  },
  {
    id: 'monitoring',
    title: tr("Мониторинг"),
    label: tr("Мониторинг"),
    icon: 'pulse',
    items: [
      { id: 'alerts', label: tr("Оперативные тревоги"), icon: 'e911_emergency', permission: 'read', description: tr("Сбои защиты: связь, доставка политик, сроки расследований, резервные копии.") },
      { id: 'coverage', label: tr("Покрытие защиты"), icon: 'radar', permission: 'audit', description: tr("Проверяемый снимок: что назначено и что наблюдается по каждому каналу.") },
      { id: 'reports', label: tr("Отчёты"), icon: 'monitoring', permission: 'reports', description: tr("Показатели за период и выгрузки.") },
    ],
  },
  {
    id: 'administration',
    title: tr("Администрирование"),
    label: tr("Администрирование"),
    icon: 'settings',
    items: [
      { id: 'users', label: tr("Пользователи и роли"), icon: 'group', permission: 'users', description: tr("Учётные записи, роли и область доступа.") },
      {
        id: 'mailservices',
        label: tr("Почтовые сервисы"),
        icon: 'alternate_email',
        permission: 'settings',
        description: tr("Подключение системы к почте: через какой сервис уходят акты и оповещения и как проверяются письма сотрудников."),
      },
      { id: 'retention', label: tr("Хранение данных"), icon: 'database', permission: 'settings', description: tr("Сроки хранения и контролируемая очистка.") },
      { id: 'audit', label: tr("Журнал аудита"), icon: 'history', permission: 'audit', description: tr("Действия администраторов и пользователей системы.") },
    ],
  },
];

/** Reached from the user menu rather than from the navigation. */
export const accountSection: NavItem = {
  id: 'account',
  label: tr("Профиль и безопасность"),
  icon: 'person',
  permission: '',
  description: tr("Пароль, двухфакторная аутентификация, резервные коды и сессии."),
};

export const allSections = [...navigation.flatMap((group) => group.items), accountSection];

/** Group title of a section, for the path shown in the top bar. */
export function groupOf(id: string): string {
  return navigation.find((group) => group.items.some((item) => item.id === id))?.title ?? '';
}
