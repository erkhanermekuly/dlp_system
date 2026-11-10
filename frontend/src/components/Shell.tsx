/** Application frame in the manner of the Microsoft 365 admin centres: brand bar, grouped navigation, content. */
import { useState, type ReactNode } from 'react';
import {
  Avatar,
  Badge,
  Button,
  Caption1,
  CounterBadge,
  DrawerBody,
  Menu,
  MenuDivider,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
  OverlayDrawer,
  Text,
  Tooltip,
  makeStyles,
  mergeClasses,
  tokens,
} from '@fluentui/react-components';
import { Alert20Regular, LockClosed16Regular, Navigation20Regular, Person20Regular, SignOut20Regular, WeatherMoon20Regular, WeatherSunny20Regular } from '@fluentui/react-icons';
import { roleLabel } from '../services/labels';
import { lockMessage, useApp } from './app-context';
import { navigation, type NavItem } from './navigation';

const useStyles = makeStyles({
  // minmax(0, 1fr): the frame is exactly as wide as the window; wide content scrolls inside its own region instead of stretching the frame.
  frame: { display: 'grid', gridTemplateRows: '48px minmax(0, 1fr)', gridTemplateColumns: 'minmax(0, 1fr)', height: '100vh', backgroundColor: tokens.colorNeutralBackground3 },
  header: {
    display: 'flex',
    alignItems: 'center',
    gap: tokens.spacingHorizontalS,
    padding: `0 ${tokens.spacingHorizontalM}`,
    backgroundColor: tokens.colorBrandBackground,
    color: tokens.colorNeutralForegroundOnBrand,
    minWidth: 0,
  },
  headerButton: {
    color: tokens.colorNeutralForegroundOnBrand,
    ':hover': { color: tokens.colorNeutralForegroundOnBrand, backgroundColor: tokens.colorBrandBackgroundHover },
    ':hover:active': { color: tokens.colorNeutralForegroundOnBrand, backgroundColor: tokens.colorBrandBackgroundPressed },
  },
  brand: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalS, minWidth: 0 },
  logo: { width: '28px', height: '28px', borderRadius: tokens.borderRadiusCircular, backgroundColor: tokens.colorNeutralBackground1 },
  brandName: { color: tokens.colorNeutralForegroundOnBrand, whiteSpace: 'nowrap' },
  brandNote: { color: tokens.colorNeutralForegroundOnBrand, opacity: 0.8, whiteSpace: 'nowrap', '@media (max-width: 700px)': { display: 'none' } },
  spacer: { flexGrow: 1 },
  bell: { position: 'relative' },
  bellCount: { position: 'absolute', top: '2px', right: '2px' },
  body: { display: 'flex', minHeight: 0, minWidth: 0 },
  nav: {
    width: '264px',
    flexShrink: 0,
    overflowY: 'auto',
    backgroundColor: tokens.colorNeutralBackground2,
    borderRight: `1px solid ${tokens.colorNeutralStroke2}`,
    padding: `${tokens.spacingVerticalS} ${tokens.spacingHorizontalS}`,
    '@media (max-width: 900px)': { display: 'none' },
  },
  navCollapsed: { width: '52px' },
  navGroupTitle: { display: 'block', padding: `${tokens.spacingVerticalM} ${tokens.spacingHorizontalM} ${tokens.spacingVerticalXS}`, color: tokens.colorNeutralForeground3 },
  navItem: {
    display: 'flex',
    alignItems: 'center',
    gap: tokens.spacingHorizontalM,
    width: '100%',
    minHeight: '36px',
    padding: `0 ${tokens.spacingHorizontalM}`,
    border: 'none',
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground2,
    fontFamily: tokens.fontFamilyBase,
    fontSize: tokens.fontSizeBase300,
    textAlign: 'left',
    cursor: 'pointer',
    position: 'relative',
    ':hover': { backgroundColor: tokens.colorNeutralBackground1Hover, color: tokens.colorNeutralForeground1 },
    ':focus-visible': { outline: `2px solid ${tokens.colorStrokeFocus2}`, outlineOffset: '-2px' },
  },
  navItemSelected: {
    backgroundColor: tokens.colorNeutralBackground1Selected,
    color: tokens.colorNeutralForeground1,
    fontWeight: tokens.fontWeightSemibold,
    '::before': {
      content: '""',
      position: 'absolute',
      left: 0,
      top: '8px',
      bottom: '8px',
      width: '3px',
      borderRadius: tokens.borderRadiusCircular,
      backgroundColor: tokens.colorCompoundBrandBackground,
    },
  },
  navItemClosed: { color: tokens.colorNeutralForegroundDisabled, ':hover': { color: tokens.colorNeutralForeground3 } },
  navIcon: { display: 'flex', flexShrink: 0, color: 'inherit' },
  navLabel: { flexGrow: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
  main: { flexGrow: 1, minWidth: 0, overflowY: 'auto' },
  content: { maxWidth: '1600px', margin: '0 auto', padding: tokens.spacingHorizontalXXL, '@media (max-width: 700px)': { padding: tokens.spacingHorizontalM } },
  footer: { display: 'flex', justifyContent: 'space-between', gap: tokens.spacingHorizontalM, flexWrap: 'wrap', marginTop: tokens.spacingVerticalXXL, color: tokens.colorNeutralForeground3 },
  onlyNarrow: { display: 'none', '@media (max-width: 900px)': { display: 'inline-flex' } },
  onlyWide: { '@media (max-width: 900px)': { display: 'none' } },
});

function NavList({ route, collapsed, onNavigate }: { route: string; collapsed: boolean; onNavigate: (id: string) => void }) {
  const styles = useStyles();
  const { can, counters, locked } = useApp();
  const badge = (item: NavItem) => (item.id === 'incidents' ? counters.openIncidents : item.id === 'notifications' ? counters.unread : 0);
  // A locked account sees its sections with a padlock; a click explains what to do first (see App.open).
  const closed = locked ? lockMessage[locked] : '';
  return (
    <>
      {navigation.map((group) => {
        const items = group.items.filter((item) => can(item.permission));
        if (!items.length) return null;
        return (
          <div key={group.title || 'home'} role="group" aria-label={group.title || 'Главная'}>
            {group.title && !collapsed && <Caption1 className={styles.navGroupTitle}>{group.title}</Caption1>}
            {items.map((item) => {
              const Icon = item.icon;
              const count = badge(item);
              const button = (
                <button
                  key={item.id}
                  type="button"
                  className={mergeClasses(styles.navItem, route === item.id && styles.navItemSelected, closed && styles.navItemClosed)}
                  aria-current={route === item.id ? 'page' : undefined}
                  // Still a working button: the click explains what to do first, so it is not announced as disabled.
                  aria-label={closed ? `${item.label} — закрыто` : item.label}
                  title={closed || undefined}
                  onClick={() => onNavigate(item.id)}
                >
                  <span className={styles.navIcon}>
                    <Icon />
                  </span>
                  {!collapsed && <span className={styles.navLabel}>{item.label}</span>}
                  {!collapsed && closed && <LockClosed16Regular className={styles.navIcon} />}
                  {!collapsed && !closed && count > 0 && <CounterBadge count={count} size="small" color={item.id === 'incidents' ? 'danger' : 'brand'} />}
                </button>
              );
              return collapsed ? (
                <Tooltip key={item.id} content={closed ? `${item.label} — закрыто` : item.label} relationship="label" positioning="after">
                  {button}
                </Tooltip>
              ) : (
                button
              );
            })}
          </div>
        );
      })}
    </>
  );
}

export function Shell({
  route,
  theme,
  onTheme,
  children,
  version,
}: {
  route: string;
  theme: string;
  onTheme: (theme: string) => void;
  children: ReactNode;
  version: string;
}) {
  const styles = useStyles();
  const { me, navigate, counters, signOut, can } = useApp();
  const [collapsed, setCollapsed] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const go = (id: string) => {
    setDrawer(false);
    navigate(id);
  };
  return (
    <div className={styles.frame}>
      <header className={styles.header}>
        <Tooltip content="Навигация" relationship="label">
          <Button
            appearance="transparent"
            className={mergeClasses(styles.headerButton, styles.onlyWide)}
            icon={<Navigation20Regular />}
            aria-expanded={!collapsed}
            onClick={() => setCollapsed(!collapsed)}
          />
        </Tooltip>
        <Button
          appearance="transparent"
          className={mergeClasses(styles.headerButton, styles.onlyNarrow)}
          icon={<Navigation20Regular />}
          aria-label="Открыть навигацию"
          onClick={() => setDrawer(true)}
        />
        <div className={styles.brand}>
          <img className={styles.logo} src="/brand/kaztbu-logo.png" alt="" />
          <Text weight="semibold" size={400} className={styles.brandName}>
            КазУТБ DLP
          </Text>
          <Caption1 className={styles.brandNote}>Центр защиты данных</Caption1>
        </div>
        <div className={styles.spacer} />
        <Badge appearance="outline" color="subtle" className={mergeClasses(styles.headerButton, styles.onlyWide)}>
          Пилот · данные внутри университета
        </Badge>
        {can('read') && (
          <span className={styles.bell}>
            <Tooltip content={counters.unread ? `Непрочитанные уведомления: ${counters.unread}` : 'Уведомления'} relationship="label">
              <Button appearance="transparent" className={styles.headerButton} icon={<Alert20Regular />} onClick={() => navigate('notifications')} />
            </Tooltip>
            {counters.unread > 0 && <CounterBadge className={styles.bellCount} count={counters.unread} size="small" color="danger" />}
          </span>
        )}
        <Tooltip content={theme === 'dark' ? 'Светлая тема' : 'Тёмная тема'} relationship="label">
          <Button
            appearance="transparent"
            className={styles.headerButton}
            icon={theme === 'dark' ? <WeatherSunny20Regular /> : <WeatherMoon20Regular />}
            onClick={() => onTheme(theme === 'dark' ? 'light' : 'dark')}
          />
        </Tooltip>
        <Menu>
          <MenuTrigger disableButtonEnhancement>
            <Button appearance="transparent" className={styles.headerButton} aria-label={`Учётная запись: ${me.name}`}>
              <Avatar name={me.name} size={28} color="colorful" />
            </Button>
          </MenuTrigger>
          <MenuPopover>
            <MenuList>
              <MenuItem disabled>
                <Text weight="semibold">{me.name}</Text>
                <div>
                  <Caption1>{(me.roles ?? [me.role]).map((role: string) => roleLabel[role] ?? role).join(', ')}</Caption1>
                </div>
              </MenuItem>
              <MenuDivider />
              <MenuItem icon={<Person20Regular />} onClick={() => navigate('account')}>
                Профиль и безопасность
              </MenuItem>
              <MenuItem icon={<SignOut20Regular />} onClick={signOut}>
                Выйти
              </MenuItem>
            </MenuList>
          </MenuPopover>
        </Menu>
      </header>
      <div className={styles.body}>
        <nav className={mergeClasses(styles.nav, collapsed && styles.navCollapsed)} aria-label="Разделы консоли">
          <NavList route={route} collapsed={collapsed} onNavigate={go} />
        </nav>
        <OverlayDrawer open={drawer} position="start" onOpenChange={(_, data) => setDrawer(data.open)}>
          <DrawerBody>
            <nav aria-label="Разделы консоли">
              <NavList route={route} collapsed={false} onNavigate={go} />
            </nav>
          </DrawerBody>
        </OverlayDrawer>
        <main className={styles.main}>
          <div className={styles.content}>
            {children}
            <footer className={styles.footer}>
              <Caption1>КазУТБ DLP {version}</Caption1>
              <Caption1>Локальная платформа защиты данных · пилотный релиз</Caption1>
            </footer>
          </div>
        </main>
      </div>
    </div>
  );
}
