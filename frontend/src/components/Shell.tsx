import { useEffect, useState, type ReactNode } from 'react';
import { Avatar, Button, Drawer, Dropdown, Tooltip } from 'antd';
import { Icon } from './icons';
import { useStored } from '../services/hooks';
import { roleLabel } from '../services/labels';
import { lockMessage, useApp } from './app-context';
import { CommandPalette } from './CommandPalette';
import { ConsoleUpdateNotice } from './ConsoleUpdateNotice';
import { allSections, groupOf, navigation, type NavGroup, type NavItem } from './navigation';
import { NotificationBell } from './NotificationBell';
import { language, languages, setLanguage, tr } from '../services/i18n';

type Counters = ReturnType<typeof useApp>['counters'];

const countOf = (item: NavItem, counters: Counters) =>
  item.id === 'incidents'
    ? counters.openIncidents
    : item.id === 'notifications'
      ? counters.unread
      : item.id === 'watch'
        ? counters.watch
        : item.id === 'media'
          ? counters.media
          : item.id === 'mail'
            ? counters.mail
            : 0;

const sectionArt: Record<string, string> = {
  notifications: 'alerts', approvals: 'admin', mailservices: 'mail',
  events: 'events', audit: 'events', acts: 'events', content: 'events', discovery: 'events',
  endpoints: 'network', control: 'network', servers: 'network', bulk: 'history', retention: 'coverage',
};

const menuGroups = navigation.map((group) => ({ ...group, items: group.items.filter((item) => !item.hiddenFromMenu) }));

/** A section of the navigation: its icon, its name and how many things wait in it. */
function SectionButton({ item, route, onNavigate }: { item: NavItem; route: string; onNavigate: (id: string) => void }) {
  const { counters, locked } = useApp();
  // A locked account sees its sections with a padlock; a click explains what to do first (see App.open).
  const closed = locked ? lockMessage[locked] : '';
  const count = countOf(item, counters);
  const selected = route === item.id;
  return (
    <button
      type="button"
      className={['dlp-nav-item', selected && 'is-current', closed && 'is-closed'].filter(Boolean).join(' ')}
      aria-current={selected ? 'page' : undefined}
      // Still a working button: the click explains what to do first, so it is not announced as disabled.
      aria-label={closed ? tr("{0} — закрыто", item.label) : item.label}
      title={closed || undefined}
      onClick={() => onNavigate(item.id)}
    >
      <span className="dlp-nav-icon" aria-hidden>
        <Icon name={item.icon} />
      </span>
      <span className="dlp-nav-label">{item.label}</span>
      {closed && <Icon name="lock" />}
      {!closed && count > 0 && <span className={'dlp-nav-count' + (item.id === 'incidents' ? ' is-strong' : '')}>{count}</span>}
    </button>
  );
}

/** Every group with its sections: the drawer of a phone. */
function NavList({ route, onNavigate }: { route: string; onNavigate: (id: string) => void }) {
  const { can } = useApp();
  return (
    <>
      {menuGroups.map((group) => {
        const items = group.items.filter((item) => can(item.permission));
        if (!items.length) return null;
        return (
          <div key={group.id} role="group" aria-label={group.title || tr("Главная")} className="dlp-nav-group">
            {group.title && <h2 className="dlp-nav-title">{group.title}</h2>}
            {items.map((item) => <SectionButton key={item.id} item={item} route={route} onNavigate={onNavigate} />)}
          </div>
        );
      })}
    </>
  );
}

function Brand() {
  return (
    <div className="dlp-brand">
      <span className="dlp-brand-mark" aria-hidden />
      <span aria-label={tr("DLP система")}>DLP</span>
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

/** The rail shows the groups and the server status. */
function Rail({
  groups,
  current,
  version,
  onGroup,
}: {
  groups: NavGroup[];
  current: string;
  version: string;
  onGroup: (group: NavGroup) => void;
}) {
  const { counters } = useApp();
  return (
    <nav className="dlp-rail" aria-label={tr("Группы разделов")}>
      {groups.map((group) => {
        const active = group.id === current;
        const incidents = group.items.some((item) => item.id === 'incidents') ? counters.openIncidents : 0;
        const waiting = group.items.some((item) => countOf(item, counters) > 0);
        return (
          <button
            key={group.id}
            type="button"
            className={'dlp-rail-item' + (active ? ' is-current' : '')}
            aria-label={group.label}
            aria-current={active ? 'true' : undefined}
            // The sections the group holds: the browser scenarios and look.mjs find a section's group by it.
            data-sections={group.items.map((item) => item.label).join('\n')}
            onClick={() => onGroup(group)}
          >
            <span className="dlp-rail-icon" aria-hidden>
              <Icon name={group.icon} filled={active} />
              {incidents > 0 ? (
                <span className="dlp-rail-count">
                  {incidents > 99 ? '99+' : incidents}
                </span>
              ) : (
                waiting && <span className="dlp-rail-dot" />
              )}
            </span>
            <span className="dlp-rail-label">{group.label}</span>
          </button>
        );
      })}
      <Tooltip placement="right" title={`${tr("Сервер на связи")}${version ? ' · ' + version : ''} · ${tr("Пилот · данные внутри университета")}`}>
        <div className="dlp-rail-foot">
          <span className="dlp-live" />
          <span>{version}</span>
        </div>
      </Tooltip>
    </nav>
  );
}

const isTyping = (target: EventTarget | null) => target instanceof HTMLElement && (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName));

export function Shell({
  route,
  theme,
  onTheme,
  children,
  version,
  pendingConsoleBuild,
}: {
  route: string;
  theme: string;
  onTheme: (theme: string) => void;
  children: ReactNode;
  version: string;
  pendingConsoleBuild: string;
}) {
  const { me, navigate, signOut, can, locked } = useApp();
  const [drawer, setDrawer] = useState(false);
  const [palette, setPalette] = useState(false);
  const dark = theme !== 'light';
  const section = allSections.find((item) => item.id === route);

  // The groups this account sees, each with the sections it may open.
  const groups = menuGroups.map((group) => ({ ...group, items: group.items.filter((item) => can(item.permission)) })).filter((group) => group.items.length);
  const routeGroupId = navigation.find((group) => group.items.some((item) => item.id === route))?.id;
  const routeGroup = groups.find((group) => group.id === routeGroupId);
  // The group of the pane follows the open section; a page outside the groups (the profile) keeps the last one.
  const [chosen, setChosen] = useState(routeGroup?.id ?? groups[0]?.id ?? '');
  useEffect(() => {
    if (routeGroup) setChosen(routeGroup.id);
  }, [routeGroup?.id]);
  const group = groups.find((item) => item.id === chosen) ?? routeGroup ?? groups[0];
  // The section of every group opened last, «group:section|…», so a click on a group comes back to it.
  const [lastOpened, setLastOpened] = useStored('dlp-nav-last', '');
  const last = Object.fromEntries(
    lastOpened
      .split('|')
      .filter(Boolean)
      .map((pair) => pair.split(':')),
  ) as Record<string, string>;
  useEffect(() => {
    if (routeGroup && !section?.hiddenFromMenu && last[routeGroup.id] !== route) setLastOpened(Object.entries({ ...last, [routeGroup.id]: route }).map((pair) => pair.join(':')).join('|'));
  }, [route]);

  // Overview shortcuts reuse the sections already filtered for this account.
  const paneItems = group?.id === 'home'
    ? [...group.items, ...['incidents', 'events', 'endpoints', 'reports'].flatMap((id) =>
        groups.flatMap((entry) => entry.items).filter((item) => item.id === id))]
    : group?.items ?? [];

  const go = (id: string) => {
    setDrawer(false);
    navigate(id);
  };
  const openGroup = (target: NavGroup) => {
    setChosen(target.id);
    // A locked account only looks at the sections of the group: a section explains what to do first. A group of one
    // section has nothing to look at, so its section explains at once.
    if (locked && target.items.length > 1) return;
    const remembered = target.items.find((item) => item.id === last[target.id]);
    go((remembered ?? target.items[0]).id);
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
          <Button
            type="text"
            className="dlp-only-narrow"
            aria-label={tr("Открыть навигацию")}
            aria-haspopup="dialog"
            aria-expanded={drawer}
            icon={<Icon name="menu" />}
            onClick={() => setDrawer(true)}
          />
          <Brand />
        </div>
        <Rail groups={groups} current={group?.id ?? ''} version={version} onGroup={openGroup} />
        <button type="button" aria-label={tr("Поиск и команды")} title={tr("Поиск и команды")} className="dlp-search-button" aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K" onClick={() => setPalette(true)}>
          <Icon name="search" aria-hidden />
          <span>{tr("Поиск и команды")}</span>
          <kbd className="dlp-kbd" aria-hidden>Ctrl K</kbd>
        </button>
        <div className="dlp-top-side is-end">
          <Tooltip title={tr("Поиск и команды")}>
            <Button type="text" className="dlp-only-phone" aria-label={tr("Поиск и команды")} aria-haspopup="dialog" icon={<Icon name="search" />} onClick={() => setPalette(true)} />
          </Tooltip>
          {pendingConsoleBuild && <ConsoleUpdateNotice key={pendingConsoleBuild} build={pendingConsoleBuild} />}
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
            <Button type="text" shape="circle" className="dlp-profile" aria-label={tr("Учётная запись: {0}", me.name)}>
              <Avatar size={30} className="dlp-avatar">
                {String(me.name ?? '?').slice(0, 1).toUpperCase()}
              </Avatar>
            </Button>
          </Dropdown>
        </div>
      </header>
      {group && paneItems.length > 1 && (
        <aside className="dlp-side dlp-pane">
          {group.title && <h2 className="dlp-pane-title">{group.title}</h2>}
          <nav className="dlp-nav" aria-label={tr("Разделы консоли")}>
            <div role="group" aria-label={group.title || group.label} className="dlp-nav-group">
              {paneItems.map((item) => (
                <SectionButton key={item.id} item={item} route={route} onNavigate={go} />
              ))}
            </div>
          </nav>
        </aside>
      )}
      <Drawer open={drawer} placement="left" size={280} closable={false} onClose={() => setDrawer(false)} styles={{ body: { padding: 0, background: 'var(--dlp-sidebar)' } }}>
        <div className="dlp-side is-drawer">
          <div className="dlp-side-head">
            <Brand />
          </div>
          <nav className="dlp-nav" aria-label={tr("Разделы консоли")}>
            <NavList route={route} onNavigate={go} />
          </nav>
          <SideFoot version={version} />
        </div>
      </Drawer>
      <main className="dlp-main">
        <div className="dlp-content" data-section={route} data-art={sectionArt[route]}>
          {groupOf(route) && (
            <div className="dlp-crumb">
              <span>{groupOf(route)}</span>
              <Icon name="chevron_right" aria-hidden />
              <span aria-current="page">{section?.label}</span>
            </div>
          )}
          {children}
        </div>
      </main>
      {palette && <CommandPalette theme={theme} onTheme={onTheme} onClose={() => setPalette(false)} />}
    </div>
  );
}
