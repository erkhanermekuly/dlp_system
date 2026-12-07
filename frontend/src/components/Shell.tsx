/**
 * Application frame in Fluent 2, laid out as Microsoft Teams is (owner, 30.11.2026, from a list of Microsoft layouts:
 * «Две полосы, как в Teams»): a top bar across the window with the mark and the name of the system, the search and the
 * commands; below it on the left a narrow dark rail with the groups of sections, an icon over a short label each; beside
 * the rail a light pane with the sections of the chosen group; the page on the canvas, its path above its title.
 *
 * A click on a group opens the section of it that was open last (the first one at the beginning). The pane folds; folded,
 * a group opens its sections as a menu beside the rail. The overview is a group of one section: it has no pane.
 * On a phone the rail and the pane give way to a drawer with every group.
 */
import { useEffect, useState, type ReactNode } from 'react';
import { Avatar, Button, Drawer, Dropdown, Popover, Tooltip } from 'antd';
import { Icon } from './icons';
import { useMediaQuery, useStored } from '../services/hooks';
import { roleLabel } from '../services/labels';
import { lockMessage, useApp } from './app-context';
import { CommandPalette } from './CommandPalette';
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
      <span className="dlp-nav-icon">
        {/* As in Fluent's navigation, the icon of the open section is filled. */}
        <Icon name={item.icon} filled={selected} />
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
  const [closedGroups, setClosedGroups] = useStored('dlp-nav-groups', '');
  const folded = closedGroups.split('|').filter(Boolean);
  return (
    <>
      {menuGroups.map((group) => {
        const items = group.items.filter((item) => can(item.permission));
        if (!items.length) return null;
        // The open section is never hidden inside a folded group.
        const isFolded = folded.includes(group.title) && !items.some((item) => item.id === route);
        return (
          <div key={group.id} role="group" aria-label={group.title || tr("Главная")} className="dlp-nav-group">
            {group.title && (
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
            {!isFolded && items.map((item) => <SectionButton key={item.id} item={item} route={route} onNavigate={onNavigate} />)}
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

/** The rail: the groups as icons over their labels, the fold of the pane above them, the state of the server below. */
function Rail({
  groups,
  current,
  route,
  folded,
  version,
  onFold,
  onGroup,
  onNavigate,
}: {
  groups: NavGroup[];
  current: string;
  route: string;
  folded: boolean;
  version: string;
  onFold: () => void;
  onGroup: (group: NavGroup) => void;
  onNavigate: (id: string) => void;
}) {
  const { counters } = useApp();
  // The group whose sections are open beside the folded rail.
  const [flyout, setFlyout] = useState('');
  return (
    <nav className="dlp-rail" aria-label={tr("Группы разделов")}>
      <Tooltip placement="right" title={folded ? tr("Развернуть навигацию") : tr("Свернуть навигацию")}>
        <Button type="text" className="dlp-rail-fold" aria-label={folded ? tr("Развернуть навигацию") : tr("Свернуть навигацию")} aria-expanded={!folded} icon={<Icon name="menu" />} onClick={onFold} />
      </Tooltip>
      {groups.map((group) => {
        const active = group.id === current;
        // Open incidents are counted on the icon of their group, as Teams counts what is new; anything else waiting
        // in a group is a dot.
        const incidents = group.items.some((item) => item.id === 'incidents') ? counters.openIncidents : 0;
        const waiting = group.items.some((item) => countOf(item, counters) > 0);
        const button = (
          <button
            type="button"
            className={'dlp-rail-item' + (active ? ' is-current' : '')}
            aria-label={group.label}
            aria-current={active ? 'true' : undefined}
            // The sections the group holds: the browser scenarios and look.mjs find a section's group by it.
            data-sections={group.items.map((item) => item.label).join('\n')}
            onClick={() => (folded && group.items.length > 1 ? undefined : onGroup(group))}
          >
            <span className="dlp-rail-icon">
              <Icon name={group.icon} filled={active} />
              {incidents > 0 ? (
                <span className="dlp-rail-count" aria-hidden>
                  {incidents > 99 ? '99+' : incidents}
                </span>
              ) : (
                waiting && <span className="dlp-rail-dot" aria-hidden />
              )}
            </span>
            <span className="dlp-rail-label">{group.label}</span>
          </button>
        );
        if (!folded || group.items.length < 2) return <div key={group.id}>{button}</div>;
        // The pane is folded: the sections of the group open beside the rail, as the pane would show them.
        return (
          <Popover
            key={group.id}
            trigger="click"
            placement="rightTop"
            arrow={false}
            open={flyout === group.id}
            onOpenChange={(open) => setFlyout(open ? group.id : '')}
            styles={{ container: { padding: 0 } }}
            content={
              <div className="dlp-flyout-nav">
                <div className="dlp-pane-title">{group.title}</div>
                <nav className="dlp-nav" aria-label={tr("Разделы консоли")}>
                  {group.items.map((item) => (
                    <SectionButton
                      key={item.id}
                      item={item}
                      route={route}
                      onNavigate={(id) => {
                        setFlyout('');
                        onNavigate(id);
                      }}
                    />
                  ))}
                </nav>
              </div>
            }
          >
            <div>{button}</div>
          </Popover>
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
}: {
  route: string;
  theme: string;
  onTheme: (theme: string) => void;
  children: ReactNode;
  version: string;
}) {
  const { me, navigate, signOut, can, locked } = useApp();
  // Until the user chooses, a laptop-width window gives the room to the tables and keeps only the rail.
  const [paneState, setPaneState] = useStored('dlp-nav', 'auto');
  const tight = useMediaQuery('(max-width: 1200px)');
  const folded = paneState === 'rail' || (paneState === 'auto' && tight);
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
  const showPane = !folded && !!group && group.items.length > 1;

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
      <Rail
        groups={groups}
        current={group?.id ?? ''}
        route={route}
        folded={folded}
        version={version}
        onFold={() => setPaneState(folded ? 'open' : 'rail')}
        onGroup={openGroup}
        onNavigate={go}
      />
      {showPane && group && (
        <aside className="dlp-side dlp-pane">
          <h2 className="dlp-pane-title">{group.title}</h2>
          <nav className="dlp-nav" aria-label={tr("Разделы консоли")}>
            <div role="group" aria-label={group.title} className="dlp-nav-group">
              {group.items.map((item) => (
                <SectionButton key={item.id} item={item} route={route} onNavigate={go} />
              ))}
            </div>
          </nav>
        </aside>
      )}
      <Drawer open={drawer} placement="left" size={280} closable={false} onClose={() => setDrawer(false)} styles={{ body: { padding: 0, background: 'var(--dlp-sidebar)' } }}>
        <div className="dlp-side" style={{ width: '100%', height: '100%', border: 0 }}>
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
