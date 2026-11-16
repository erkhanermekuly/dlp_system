import type { ComponentType } from 'react';
import { watchPermissions } from '../services/labels';
import {
  AlertOutlined,
  ApartmentOutlined,
  ApiOutlined,
  CloudServerOutlined,
  ContactsOutlined,
  KeyOutlined,
  BellOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  DesktopOutlined,
  EyeOutlined,
  HistoryOutlined,
  LineChartOutlined,
  MedicineBoxOutlined,
  RadarChartOutlined,
  RobotOutlined,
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
    items: [{ id: 'dashboard', label: 'Обзор', icon: DashboardOutlined, permission: 'reports', description: 'Состояние защиты и события безопасности за выбранный период.' }],
  },
  {
    title: 'Расследование',
    items: [
      { id: 'incidents', label: 'Инциденты', icon: AlertOutlined, permission: 'read', description: 'Срабатывания правил, требующие проверки, и ход расследований.' },
      { id: 'events', label: 'События', icon: ThunderboltOutlined, permission: 'read', description: 'Наблюдаемые действия и результаты проверки политик.' },
      { id: 'notifications', label: 'Уведомления', icon: BellOutlined, permission: 'read', description: 'Предупреждения о новых инцидентах.' },
      {
        id: 'watch',
        label: 'Особый контроль',
        icon: EyeOutlined,
        permission: watchPermissions,
        description: 'Запись экрана пользователя или компьютера на срок до 30 дней: постановки, записи, настройки.',
      },
      {
        id: 'control',
        label: 'Контроль',
        icon: VideoCameraOutlined,
        permission: 'watch',
        description: 'Экран компьютера сотрудника в реальном времени: включите контроль — откроется трансляция.',
      },
      {
        id: 'servers',
        label: 'Сеансы на серверах',
        icon: CloudServerOutlined,
        permission: watchPermissions,
        description: 'Входы администраторов на защищаемые серверы по RDP и SSH, их записи и настройки записи.',
      },
    ],
  },
  {
    title: 'Защита',
    items: [
      { id: 'policies', label: 'Политики', icon: SafetyCertificateOutlined, permission: 'read', description: 'Правила обнаружения, область их действия и публикация.' },
      { id: 'endpoints', label: 'Устройства', icon: DesktopOutlined, permission: 'read', description: 'Защищаемые компьютеры и состояние агентов.' },
      { id: 'media', label: 'Съёмные носители', icon: UsbOutlined, permission: 'read', description: 'Доверенные носители, обнаруженные подключения и согласования.' },
    ],
  },
  {
    title: 'Мониторинг',
    items: [
      { id: 'alerts', label: 'Оперативные тревоги', icon: WarningOutlined, permission: 'read', description: 'Сбои защиты: связь, доставка политик, сроки расследований, резервные копии.' },
      { id: 'coverage', label: 'Покрытие защиты', icon: RadarChartOutlined, permission: 'audit', description: 'Проверяемый снимок: что назначено и что наблюдается по каждому каналу.' },
      { id: 'reports', label: 'Отчёты', icon: LineChartOutlined, permission: 'reports', description: 'Показатели за период и выгрузки.' },
    ],
  },
  {
    title: 'Администрирование',
    items: [
      { id: 'users', label: 'Пользователи и роли', icon: TeamOutlined, permission: 'users', description: 'Учётные записи, роли и область доступа.' },
      { id: 'directories', label: 'Подразделения и группы', icon: ApartmentOutlined, permission: 'read', description: 'Справочники для области политик, отчётов и доступа.' },
      { id: 'agent', label: 'Агент', icon: RobotOutlined, permission: 'read', description: 'Версии, подписанные релизы и протоколы испытаний запрета.' },
      { id: 'directory', label: 'Каталог (AD/LDAP)', icon: ContactsOutlined, permission: 'settings', description: 'Вход доменной учётной записью, сверка компьютеров, привилегированные группы.' },
      { id: 'sso', label: 'Единый вход (Keycloak)', icon: KeyOutlined, permission: 'settings', description: 'Вход администраторов через Keycloak по OpenID Connect.' },
      { id: 'integrations', label: 'Интеграции', icon: ApiOutlined, permission: 'integrations', description: 'Источники событий и получатели: SIEM, веб-хуки, Telegram.' },
      { id: 'retention', label: 'Хранение данных', icon: DatabaseOutlined, permission: 'settings', description: 'Сроки хранения и контролируемая очистка.' },
      { id: 'diagnostics', label: 'Диагностика', icon: MedicineBoxOutlined, permission: 'settings', description: 'Состояние платформы и целостность журнала аудита.' },
      { id: 'audit', label: 'Журнал аудита', icon: HistoryOutlined, permission: 'audit', description: 'Действия администраторов и пользователей системы.' },
    ],
  },
];

/** Reached from the user menu rather than from the navigation. */
export const accountSection: NavItem = {
  id: 'account',
  label: 'Профиль и безопасность',
  icon: UserOutlined,
  permission: '',
  description: 'Пароль, двухфакторная аутентификация, резервные коды и сессии.',
};

export const allSections = [...navigation.flatMap((group) => group.items), accountSection];

/** Group title of a section, for the path shown in the top bar. */
export function groupOf(id: string): string {
  return navigation.find((group) => group.items.some((item) => item.id === id))?.title ?? '';
}
