import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Button, Drawer, Dropdown, Tooltip } from 'antd';
import { Icon } from './icons';
import { roleLabel } from '../services/labels';
import { lockMessage, useApp } from './app-context';
import { CommandPalette } from './CommandPalette';
import { ConsoleUpdateNotice } from './ConsoleUpdateNotice';
import { navigation, type NavItem } from './navigation';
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

/** A section of the navigation: its name and how many things wait in it. */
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
      <span className="dlp-nav-label">{item.label}</span>
      {closed && <Icon name="lock" />}
      {!closed && count > 0 && <span className={'dlp-nav-count' + (item.id === 'incidents' ? ' is-strong' : '')}>{count}</span>}
    </button>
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

/** Every group with the sections this account may open: the column of a wide page and the drawer of a narrow one. */
function Menu({ route, version, drawer = false, onNavigate }: { route: string; version: string; drawer?: boolean; onNavigate: (id: string) => void }) {
  const { can } = useApp();
  const list = useRef<HTMLElement>(null);
  // In a low window the menu scrolls: the open section stays in sight whatever way it was opened.
  useEffect(() => {
    list.current?.querySelector('.is-current')?.scrollIntoView({ block: 'nearest' });
  }, [route]);
  return (
    <aside className={'dlp-side' + (drawer ? ' is-drawer' : '')}>
      <Brand />
      <nav ref={list} className="dlp-nav" aria-label={tr("Разделы консоли")}>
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
      </nav>
      <div className="dlp-side-foot">
        <div>
          {tr("Сервер на связи")} {version && '· ' + version}
        </div>
        <div>{tr("Пилот · данные внутри университета")}</div>
      </div>
    </aside>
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
  const { me, navigate, signOut, can } = useApp();
  const [drawer, setDrawer] = useState(false);
  const [palette, setPalette] = useState(false);
  const dark = theme !== 'light';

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
      <Menu route={route} version={version} onNavigate={go} />
      <Drawer open={drawer} placement="left" size={288} closable={false} onClose={() => setDrawer(false)} styles={{ body: { padding: 0 } }}>
        <Menu route={route} version={version} drawer onNavigate={go} />
      </Drawer>
      <main className="dlp-main">
        <div className="dlp-content">
          <header className="dlp-top">
            <div className="dlp-top-side dlp-only-narrow">
              <Button
                type="text"
                aria-label={tr("Открыть навигацию")}
                aria-haspopup="dialog"
                aria-expanded={drawer}
                icon={<Icon name="menu" />}
                onClick={() => setDrawer(true)}
              />
              <Brand />
            </div>
            <div className="dlp-top-side">
              <Tooltip title={`${tr("Поиск и команды")} · Ctrl K`}>
                <Button
                  type="text"
                  aria-label={tr("Поиск и команды")}
                  aria-haspopup="dialog"
                  aria-keyshortcuts="Control+K Meta+K"
                  icon={<Icon name="search" />}
                  onClick={() => setPalette(true)}
                />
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
                <Button type="text" aria-label={tr("Язык")}>
                  {language.toUpperCase()}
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
                <Button type="text" className="dlp-profile" aria-label={tr("Учётная запись: {0}", me.name)}>
                  {String(me.name ?? '?').slice(0, 1).toUpperCase()}
                </Button>
              </Dropdown>
            </div>
          </header>
          {children}
        </div>
      </main>
      {palette && <CommandPalette theme={theme} onTheme={onTheme} onClose={() => setPalette(false)} />}
    </div>
  );
}
