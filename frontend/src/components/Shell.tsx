/**
 * Application frame, as Microsoft's portals in Fluent 2 have it: a top bar across the window with the mark and the name
 * of the system, the search and the commands; below it on the left the navigation with its own button to fold it; the
 * page on the canvas, its path above its title.
 */
import { useEffect, useState, type ReactNode } from 'react';
import { Avatar, Button, Drawer, Dropdown, Tooltip } from 'antd';
import { Icon } from './icons';
import { useMediaQuery, useStored } from '../services/hooks';
import { roleLabel } from '../services/labels';
import { lockMessage, useApp } from './app-context';
import { CommandPalette } from './CommandPalette';
import { allSections, groupOf, navigation, type NavItem } from './navigation';
import { NotificationBell } from './NotificationBell';
import { language, languages, setLanguage, tr } from '../services/i18n';

function NavList({ route, collapsed, onNavigate }: { route: string; collapsed: boolean; onNavigate: (id: string) => void }) {
  const { can, counters, locked } = useApp();
  const [closedGroups, setClosedGroups] = useStored('dlp-nav-groups', '');
  const folded = closedGroups.split('|').filter(Boolean);
  const badge = (item: NavItem) => (item.id === 'incidents' ? counters.openIncidents : item.id === 'notifications' ? counters.unread : item.id === 'watch' ? counters.watch : item.id === 'servers' ? counters.sessions : item.id === 'media' ? counters.media : item.id === 'mail' ? counters.mail : item.id === 'approvals' ? counters.approvals : 0);
  // A locked account sees its sections with a padlock; a click explains what to do first (see App.open).
  const closed = locked ? lockMessage[locked] : '';
  return (
    <>
      {navigation.map((group, groupIndex) => {
        const items = group.items.filter((item) => can(item.permission));
        if (!items.length) return null;
        // The open section is never hidden inside a folded group.
        const isFolded = !collapsed && folded.includes(group.title) && !items.some((item) => item.id === route);
        return (
          <div key={group.title || 'home'} role="group" aria-label={group.title || tr("Главная")} className="dlp-nav-group">
            {collapsed && groupIndex > 0 && <div className="dlp-nav-divider" />}
            {group.title && !collapsed && (
              <button
                type="button"
                className="dlp-nav-title"
                aria-expanded={!isFolded}
                onClick={() => setClosedGroups((isFolded ? folded.filter((title) => title !== group.title) : [...folded, group.title]).join('|'))}
              >
                {group.title}
                <Icon name={isFolded ? 'expand_more' : 'expand_less'} />
              </button>
            )}
            {!isFolded &&
              items.map((item) => {
                const count = badge(item);
                const selected = route === item.id;
                const button = (
                  <button
                    key={item.id}
                    type="button"
                    className={['dlp-nav-item', selected && 'is-current', closed && 'is-closed'].filter(Boolean).join(' ')}
                    aria-current={selected ? 'page' : undefined}
                    // Still a working button: the click explains what to do first, so it is not announced as disabled.
                    aria-label={closed ? tr("{0} — закрыто", item.label) : item.label}
                    title={closed || undefined}
                    onClick={() => onNavigate(item.id)}
                  >
                    <span className="dlp-nav-icon">
                      {/* As in Fluent's navigation, the icon of the open section is filled. */}
                      <Icon name={item.icon} filled={selected} />
                    </span>
                    {collapsed && !closed && count > 0 && <span className="dlp-nav-dot" />}
                    {!collapsed && <span className="dlp-nav-label">{item.label}</span>}
                    {!collapsed && closed && <Icon name="lock" />}
                    {!collapsed && !closed && count > 0 && <span className={'dlp-nav-count' + (item.id === 'incidents' ? ' is-strong' : '')}>{count}</span>}
                  </button>
                );
                return collapsed ? (
                  <Tooltip key={item.id} placement="right" title={closed ? tr("{0} — закрыто", item.label) : count ? `${item.label}: ${count}` : item.label}>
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

function Brand() {
  return (
    <div className="dlp-brand">
      <span className="dlp-brand-mark">
        <Icon name="verified_user" filled aria-hidden />
      </span>
      <span>{tr("DLP система")}</span>
    </div>
  );
}

function SideFoot({ version }: { version: string }) {
  return (
    <div className="dlp-side-foot">
      <div>
        <span className="dlp-live" />
        
        {tr("Сервер на связи")} {version && '· ' + version}
      </div>
      <div>{tr("Пилот · данные внутри университета")}</div>
    </div>
  );
}

const isTyping = (target: EventTarget | null) => target instanceof HTMLElement && (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName));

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
  const { me, navigate, signOut, can } = useApp();
  // Until the user chooses, a laptop-width window gives the room to the tables and keeps the navigation as icons.
  const [rail, setRail] = useStored('dlp-nav', 'auto');
  const tight = useMediaQuery('(max-width: 1200px)');
  const collapsed = rail === 'rail' || (rail === 'auto' && tight);
  const [drawer, setDrawer] = useState(false);
  const [palette, setPalette] = useState(false);
  const dark = theme !== 'light';
  const section = allSections.find((item) => item.id === route);
  const go = (id: string) => {
    setDrawer(false);
    navigate(id);
  };

  // Ctrl+K opens the search from anywhere; "/" jumps to the search field of the list on the page.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.code === 'KeyK') {
        event.preventDefault();
        setPalette(true);
      } else if (event.key === '/' && !event.ctrlKey && !event.metaKey && !isTyping(event.target)) {
        const field = document.querySelector<HTMLInputElement>('main input[type="search"]');
        if (field) {
          event.preventDefault();
          field.focus();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  return (
    <div className="dlp-frame">
      <header className="dlp-top">
        <div className="dlp-top-side">
          <Button type="text" className="dlp-only-narrow" aria-label={tr("Открыть навигацию")} icon={<Icon name="menu" />} onClick={() => setDrawer(true)} />
          <Brand />
        </div>
        <button type="button" className="dlp-search-button" aria-keyshortcuts="Control+K" onClick={() => setPalette(true)}>
            <Icon name="search" aria-hidden />
            <span>{tr("Поиск и команды")}</span>
            <kbd className="dlp-kbd">Ctrl K</kbd>
          </button>
          <div className="dlp-top-side is-end">
            <Tooltip title={tr("Поиск и команды")}>
              <Button type="text" className="dlp-only-phone" aria-label={tr("Поиск и команды")} icon={<Icon name="search" />} onClick={() => setPalette(true)} />
            </Tooltip>
            {can('read') && <NotificationBell />}
            <Dropdown
              trigger={['click']}
              placement="bottomRight"
              menu={{
                selectable: true,
                selectedKeys: [language],
                items: languages.map((item) => ({ key: item.value, label: item.label })),
                onClick: ({ key }) => key !== language && setLanguage(key as typeof language),
              }}
            >
              <Button type="text" aria-label={tr("Язык")} icon={<Icon name="language" />}>
                <span className="dlp-hide-phone">{language.toUpperCase()}</span>
              </Button>
            </Dropdown>
            <Tooltip title={dark ? tr("Светлая тема") : tr("Тёмная тема")}>
              <Button type="text" aria-label={dark ? tr("Светлая тема") : tr("Тёмная тема")} icon={dark ? <Icon name="light_mode" /> : <Icon name="dark_mode" />} onClick={() => onTheme(dark ? 'light' : 'dark')} />
            </Tooltip>
            <Dropdown
              trigger={['click']}
              placement="bottomRight"
              menu={{
                items: [
                  {
                    key: 'who',
                    disabled: true,
                    label: (
                      <span>
                        <b>{me.name}</b>
                        <br />
                        <small>{(me.roles ?? [me.role]).map((role: string) => roleLabel[role] ?? role).join(', ')}</small>
                      </span>
                    ),
                  },
                  { type: 'divider' },
                  { key: 'account', icon: <Icon name="person" aria-hidden />, label: tr("Профиль и безопасность"), onClick: () => navigate('account') },
                  { key: 'out', icon: <Icon name="logout" aria-hidden />, label: tr("Выйти"), onClick: signOut },
                ],
              }}
            >
              <Button type="text" shape="circle" aria-label={tr("Учётная запись: {0}", me.name)} style={{ padding: 0 }}>
                {/* Fluent's avatar: the initial on a light tint of the brand. */}
                <Avatar size={32} className="dlp-avatar">
                  {String(me.name ?? '?').slice(0, 1).toUpperCase()}
                </Avatar>
              </Button>
            </Dropdown>
          </div>
      </header>
      <aside className={'dlp-side' + (collapsed ? ' is-rail' : '')}>
        <div className="dlp-side-head dlp-only-wide">
          <Tooltip placement="right" title={collapsed ? tr("Развернуть навигацию") : tr("Свернуть навигацию")}>
            <Button
              type="text"
              aria-label={collapsed ? tr("Развернуть навигацию") : tr("Свернуть навигацию")}
              aria-expanded={!collapsed}
              icon={<Icon name="menu" />}
              onClick={() => setRail(collapsed ? 'open' : 'rail')}
            />
          </Tooltip>
        </div>
        <nav className="dlp-nav" aria-label={tr("Разделы консоли")}>
          <NavList route={route} collapsed={collapsed} onNavigate={go} />
        </nav>
        {!collapsed && <SideFoot version={version} />}
      </aside>
      <Drawer open={drawer} placement="left" size={280} closable={false} onClose={() => setDrawer(false)} styles={{ body: { padding: 0, background: 'var(--dlp-sidebar)' } }}>
        <div className="dlp-side" style={{ width: '100%', height: '100%', border: 0 }}>
          <div className="dlp-side-head">
            <Brand />
          </div>
          <nav className="dlp-nav" aria-label={tr("Разделы консоли")}>
            <NavList route={route} collapsed={false} onNavigate={go} />
          </nav>
          <SideFoot version={version} />
        </div>
      </Drawer>
      <main className="dlp-main">
        <div className="dlp-content">
          {/* The path of the page, as the breadcrumb of Fluent: the group of the navigation, then the section. */}
          {groupOf(route) && (
            <div className="dlp-crumb">
              <span>{groupOf(route)}</span>
              <Icon name="chevron_right" />
              <span>{section?.label}</span>
            </div>
          )}
          {children}
        </div>
      </main>
      {palette && <CommandPalette theme={theme} onTheme={onTheme} onClose={() => setPalette(false)} />}
    </div>
  );
}
