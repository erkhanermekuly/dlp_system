import type { FluentIcon } from '@fluentui/react-icons';
import {
  Alert20Regular,
  Bot20Regular,
  ClipboardTaskListLtr20Regular,
  Database20Regular,
  DataTrending20Regular,
  Desktop20Regular,
  History20Regular,
  Home20Regular,
  Organization20Regular,
  People20Regular,
  PlugConnected20Regular,
  Pulse20Regular,
  Shield20Regular,
  ShieldCheckmark20Regular,
  ShieldError20Regular,
  Stethoscope20Regular,
  UsbStick20Regular,
  Warning20Regular,
} from '@fluentui/react-icons';

export interface NavItem {
  id: string;
  label: string;
  icon: FluentIcon;
  /** Permission that makes the section visible. */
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
    items: [{ id: 'dashboard', label: 'Обзор', icon: Home20Regular, permission: 'reports', description: 'Состояние защиты и события безопасности за выбранный период.' }],
  },
  {
    title: 'Расследование',
    items: [
      { id: 'incidents', label: 'Инциденты', icon: ShieldError20Regular, permission: 'read', description: 'Срабатывания правил, требующие проверки, и ход расследований.' },
      { id: 'events', label: 'События', icon: Pulse20Regular, permission: 'read', description: 'Наблюдаемые действия и результаты проверки политик.' },
      { id: 'notifications', label: 'Уведомления', icon: Alert20Regular, permission: 'read', description: 'Предупреждения о новых инцидентах.' },
    ],
  },
  {
    title: 'Защита',
    items: [
      { id: 'policies', label: 'Политики', icon: Shield20Regular, permission: 'read', description: 'Правила обнаружения, область их действия и публикация.' },
      { id: 'endpoints', label: 'Устройства', icon: Desktop20Regular, permission: 'read', description: 'Защищаемые компьютеры и состояние агентов.' },
      { id: 'media', label: 'Съёмные носители', icon: UsbStick20Regular, permission: 'read', description: 'Доверенные носители, обнаруженные подключения и согласования.' },
    ],
  },
  {
    title: 'Контроль',
    items: [
      { id: 'alerts', label: 'Оперативные тревоги', icon: Warning20Regular, permission: 'read', description: 'Сбои защиты: связь, доставка политик, сроки расследований, резервные копии.' },
      { id: 'coverage', label: 'Покрытие защиты', icon: ShieldCheckmark20Regular, permission: 'audit', description: 'Проверяемый снимок: что назначено и что наблюдается по каждому каналу.' },
      { id: 'reports', label: 'Отчёты', icon: DataTrending20Regular, permission: 'reports', description: 'Показатели за период и выгрузки.' },
    ],
  },
  {
    title: 'Администрирование',
    items: [
      { id: 'users', label: 'Пользователи и роли', icon: People20Regular, permission: 'users', description: 'Учётные записи, роли и область доступа.' },
      { id: 'directories', label: 'Подразделения и группы', icon: Organization20Regular, permission: 'read', description: 'Справочники для области политик, отчётов и доступа.' },
      { id: 'agent', label: 'Агент', icon: Bot20Regular, permission: 'read', description: 'Версии, подписанные релизы и протоколы испытаний запрета.' },
      { id: 'integrations', label: 'Интеграции', icon: PlugConnected20Regular, permission: 'integrations', description: 'Источники событий почты, веба и печати.' },
      { id: 'retention', label: 'Хранение данных', icon: Database20Regular, permission: 'settings', description: 'Сроки хранения и контролируемая очистка.' },
      { id: 'diagnostics', label: 'Диагностика', icon: Stethoscope20Regular, permission: 'settings', description: 'Состояние платформы и целостность журнала аудита.' },
      { id: 'audit', label: 'Журнал аудита', icon: History20Regular, permission: 'audit', description: 'Действия администраторов и пользователей системы.' },
    ],
  },
];

/** Reached from the user menu rather than from the navigation. */
export const accountSection: NavItem = {
  id: 'account',
  label: 'Профиль и безопасность',
  icon: ClipboardTaskListLtr20Regular,
  permission: '',
  description: 'Пароль, двухфакторная аутентификация, резервные коды и сессии.',
};

export const allSections = [...navigation.flatMap((group) => group.items), accountSection];
