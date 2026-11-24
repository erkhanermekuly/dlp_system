import { tr } from '../services/i18n';
import type { ComponentType } from 'react';
import { watchPermissions } from '../services/labels';
import {
  AlertOutlined,
  BellOutlined,
  CloudServerOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  DesktopOutlined,
  EyeOutlined,
  FileDoneOutlined,
  FileProtectOutlined,
  FolderOpenOutlined,
  HistoryOutlined,
  LineChartOutlined,
  MailOutlined,
  RadarChartOutlined,
  SafetyCertificateOutlined,
  TeamOutlined,
  ThunderboltOutlined,
  UsbOutlined,
  UserOutlined,
  VideoCameraOutlined,
  WarningOutlined,
} from '@ant-design/icons';

export interface NavItem {
  id: string;
  label: string;
  icon: ComponentType;
  /** Permission that makes the section visible; several separated by "|" mean "any of them". */
  permission: string;
  description: string;
}

export interface NavGroup {
  title: string;
  items: NavItem[];
}

/** Sections follow the work: see the state, investigate, configure protection, control, administer. */
export const navigation: NavGroup[] = [
  {
    title: '',
    items: [{ id: 'dashboard', label: tr("Обзор"), icon: DashboardOutlined, permission: 'reports', description: tr("Состояние защиты и события безопасности за выбранный период.") }],
  },
  {
    title: tr("Расследование"),
    items: [
      { id: 'incidents', label: tr("Инциденты"), icon: AlertOutlined, permission: 'read', description: tr("Срабатывания правил, требующие проверки, и ход расследований.") },
      { id: 'events', label: tr("События"), icon: ThunderboltOutlined, permission: 'read', description: tr("Наблюдаемые действия и результаты проверки политик.") },
      { id: 'notifications', label: tr("Уведомления"), icon: BellOutlined, permission: 'read', description: tr("Предупреждения о новых инцидентах.") },
      {
        id: 'acts',
        label: tr("Акты об инцидентах"),
        icon: FileDoneOutlined,
        permission: 'read',
        description: tr("Официальный акт о каждом инциденте: регистрационный номер, отправка специалисту ИБ на почту, проверка подлинности."),
      },
      {
        id: 'watch',
        label: tr("Особый контроль"),
        icon: EyeOutlined,
        permission: watchPermissions,
        description: tr("Запись экрана пользователя или компьютера на срок до 30 дней: постановки, записи, настройки."),
      },
      {
        id: 'control',
        label: tr("Контроль"),
        icon: VideoCameraOutlined,
        permission: 'watch',
        description: tr("Экран компьютера сотрудника в реальном времени: включите контроль — откроется трансляция."),
      },
      {
        id: 'servers',
        label: tr("Сеансы на серверах"),
        icon: CloudServerOutlined,
        permission: watchPermissions,
        description: tr("Входы администраторов на защищаемые серверы по RDP и SSH, их записи и настройки записи."),
      },
    ],
  },
  {
    title: tr("Защита"),
    items: [
      { id: 'policies', label: tr("Политики"), icon: SafetyCertificateOutlined, permission: 'read', description: tr("Правила обнаружения, область их действия и публикация.") },
      {
        id: 'content',
        label: tr("Эталоны и выгрузки"),
        icon: FileProtectOutlined,
        permission: 'policies',
        description: tr("Эталонные документы и выгрузки студентов и сотрудников для точного сравнения. Хранятся только хеши."),
      },
      { id: 'endpoints', label: tr("Устройства"), icon: DesktopOutlined, permission: 'read', description: tr("Защищаемые компьютеры и состояние агентов.") },
      { id: 'media', label: tr("Съёмные носители"), icon: UsbOutlined, permission: 'read', description: tr("Доверенные носители, обнаруженные подключения и согласования.") },
      {
        id: 'mail',
        label: tr("Почта"),
        icon: MailOutlined,
        permission: 'read',
        description: tr("Письма, которые почтовый сервер университета проверяет у DLP-сервера: задержанные до решения, проверенные, почтовые серверы и правила."),
      },
      {
        id: 'discovery',
        label: tr("Данные в покое"),
        icon: FolderOpenOutlined,
        permission: 'read',
        description: tr("Поиск защищаемых данных на дисках компьютеров и в общих папках: где лежат, кто владелец, кому открыты."),
      },
    ],
  },
  {
    title: tr("Мониторинг"),
    items: [
      { id: 'alerts', label: tr("Оперативные тревоги"), icon: WarningOutlined, permission: 'read', description: tr("Сбои защиты: связь, доставка политик, сроки расследований, резервные копии.") },
      { id: 'coverage', label: tr("Покрытие защиты"), icon: RadarChartOutlined, permission: 'audit', description: tr("Проверяемый снимок: что назначено и что наблюдается по каждому каналу.") },
      { id: 'reports', label: tr("Отчёты"), icon: LineChartOutlined, permission: 'reports', description: tr("Показатели за период и выгрузки.") },
    ],
  },
  {
    title: tr("Администрирование"),
    items: [
      { id: 'users', label: tr("Пользователи и роли"), icon: TeamOutlined, permission: 'users', description: tr("Учётные записи, роли и область доступа.") },
      { id: 'retention', label: tr("Хранение данных"), icon: DatabaseOutlined, permission: 'settings', description: tr("Сроки хранения и контролируемая очистка.") },
      { id: 'audit', label: tr("Журнал аудита"), icon: HistoryOutlined, permission: 'audit', description: tr("Действия администраторов и пользователей системы.") },
    ],
  },
];

/** Reached from the user menu rather than from the navigation. */
export const accountSection: NavItem = {
  id: 'account',
  label: tr("Профиль и безопасность"),
  icon: UserOutlined,
  permission: '',
  description: tr("Пароль, двухфакторная аутентификация, резервные коды и сессии."),
};

export const allSections = [...navigation.flatMap((group) => group.items), accountSection];

/** Group title of a section, for the path shown in the top bar. */
export function groupOf(id: string): string {
  return navigation.find((group) => group.items.some((item) => item.id === id))?.title ?? '';
}
