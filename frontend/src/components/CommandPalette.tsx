/** Search and commands in one place (Ctrl+K): go to a section, find an incident, a device or a policy, run a frequent action. */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Modal, Spin } from 'antd';
import { AlertOutlined, DesktopOutlined, LogoutOutlined, MoonOutlined, PlusOutlined, SafetyCertificateOutlined, SearchOutlined, SunOutlined } from '@ant-design/icons';
import { api, query, type Row } from '../services/api';
import { useDebounced } from '../services/hooks';
import { useApp } from './app-context';
import { allSections } from './navigation';
import { tr } from '../services/i18n';

interface Command {
  id: string;
  group: string;
  title: string;
  hint?: string;
  icon: ReactNode;
  run: () => void;
}

const matches = (text: string, needle: string) => text.toLowerCase().includes(needle);

export function CommandPalette({ theme, onTheme, onClose }: { theme: string; onTheme: (theme: string) => void; onClose: () => void }) {
  const { can, navigate, signOut, locked } = useApp();
  const [text, setText] = useState('');
  const [active, setActive] = useState(0);
  const [found, setFound] = useState<Command[]>([]);
  const [searching, setSearching] = useState(false);
  const list = useRef<HTMLDivElement>(null);
  const needle = useDebounced(text.trim(), 200);
  const searchable = !locked && can('read');
  const dark = theme !== 'light';

  // Records come from the server, so the access rules of the account apply to the results as well.
  useEffect(() => {
    if (!searchable || needle.length < 2) {
      setFound([]);
      setSearching(false);
      return;
    }
    let current = true;
    setSearching(true);
    Promise.all([api<Row[]>('/incidents' + query({ q: needle })), api<Row[]>('/endpoints' + query({ q: needle })), api<Row[]>('/policies')])
      .then(([incidents, endpoints, policies]) => {
        if (!current) return;
        setFound([
          ...incidents.slice(0, 5).map((incident) => ({
            id: 'incident-' + incident.id,
            group: tr("Инциденты"),
            title: incident.title,
            hint: `${incident.number} · ${incident.hostname}`,
            icon: <AlertOutlined />,
            run: () => navigate('incidents?open=' + incident.id),
          })),
          ...endpoints.slice(0, 5).map((endpoint) => ({
            id: 'endpoint-' + endpoint.id,
            group: tr("Устройства"),
            title: endpoint.hostname,
            hint: [endpoint.department, endpoint.username].filter(Boolean).join(' · '),
            icon: <DesktopOutlined />,
            run: () => navigate('endpoints?open=' + endpoint.id),
          })),
          ...policies
            .filter((policy) => matches(policy.name, needle.toLowerCase()))
            .slice(0, 5)
            .map((policy) => ({
              id: 'policy-' + policy.id,
              group: tr("Политики"),
              title: policy.name,
              hint: policy.description,
              icon: <SafetyCertificateOutlined />,
              run: () => navigate('policies?open=' + policy.id),
            })),
        ]);
      })
      .catch(() => current && setFound([]))
      .finally(() => current && setSearching(false));
    return () => {
      current = false;
    };
  }, [needle, searchable, navigate]);

  const commands = useMemo(() => {
    const typed = text.trim().toLowerCase();
    const sections: Command[] = allSections
      .filter((section) => can(section.permission) && (!typed || matches(section.label, typed) || matches(section.description, typed)))
      .map((section) => {
        const Icon = section.icon;
        return { id: 'go-' + section.id, group: tr("Разделы"), title: section.label, hint: section.description, icon: <Icon />, run: () => navigate(section.id) };
      });
    const actions: Command[] = [
      ...(can('policies') && !locked ? [{ id: 'new-policy', group: tr("Действия"), title: tr("Создать политику"), icon: <PlusOutlined />, run: () => navigate('policies?new=1') }] : []),
      ...(can('devices') && !locked ? [{ id: 'enroll', group: tr("Действия"), title: tr("Подключить устройство"), icon: <PlusOutlined />, run: () => navigate('endpoints?enroll=1') }] : []),
      {
        id: 'theme',
        group: tr("Действия"),
        title: dark ? tr("Включить светлую тему") : tr("Включить тёмную тему"),
        icon: dark ? <SunOutlined /> : <MoonOutlined />,
        run: () => onTheme(dark ? 'light' : 'dark'),
      },
      { id: 'sign-out', group: tr("Действия"), title: tr("Выйти"), icon: <LogoutOutlined />, run: signOut },
    ].filter((action) => !typed || matches(action.title, typed));
    // What was typed is most often a record: records come first once there are any.
    return [...found, ...sections, ...actions];
  }, [text, found, can, locked, navigate, signOut, dark, onTheme]);

  useEffect(() => setActive(0), [text, found]);
  useEffect(() => {
    list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  const run = (command?: Command) => {
    if (!command) return;
    onClose();
    command.run();
  };

  return (
    <Modal open className="dlp-palette" width={640} style={{ top: '10vh' }} footer={null} closable={false} onCancel={onClose} aria-label={tr("Поиск и команды")}>
      <div className="dlp-palette-field">
        {searching ? <Spin size="small" /> : <SearchOutlined />}
        <input
          autoFocus
          role="combobox"
          aria-expanded
          aria-controls="command-results"
          aria-activedescendant={commands[active] ? 'command-' + commands[active].id : undefined}
          aria-label={tr("Поиск и команды")}
          placeholder={searchable ? tr("Раздел, инцидент, компьютер, политика…") : tr("Раздел или команда…")}
          value={text}
          onChange={(event) => setText(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'ArrowDown') {
              event.preventDefault();
              setActive((now) => Math.min(now + 1, commands.length - 1));
            } else if (event.key === 'ArrowUp') {
              event.preventDefault();
              setActive((now) => Math.max(now - 1, 0));
            } else if (event.key === 'Enter') {
              event.preventDefault();
              run(commands[active]);
            }
          }}
        />
      </div>
      <div ref={list} className="dlp-palette-list" id="command-results" role="listbox" aria-label={tr("Результаты")}>
        {commands.map((command, index) => (
          <div key={command.id} role="presentation">
            {command.group !== commands[index - 1]?.group && <div className="dlp-palette-group">{command.group}</div>}
            <div
              id={'command-' + command.id}
              role="option"
              aria-selected={index === active}
              className={'dlp-palette-option' + (index === active ? ' is-active' : '')}
              onMouseMove={() => setActive(index)}
              onClick={() => run(command)}
            >
              {command.icon}
              <div>
                <span>{command.title}</span>
                {command.hint && <small>{command.hint}</small>}
              </div>
            </div>
          </div>
        ))}
        {!commands.length && !searching && <div className="dlp-flyout-none">{tr("Ничего не найдено")}</div>}
      </div>
      <div className="dlp-palette-foot">
        <span>
          <kbd className="dlp-kbd">↑↓</kbd> {tr("выбрать")}
        </span>
        <span>
          <kbd className="dlp-kbd">Enter</kbd> {tr("открыть")}
        </span>
        <span>
          <kbd className="dlp-kbd">Esc</kbd> {tr("закрыть")}
        </span>
      </div>
    </Modal>
  );
}
