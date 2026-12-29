/**
 * The design system of the console. Pages import everything they draw from here: the blocks below are
 * built on Ant Design and styled by the theme (theme.ts) and app.css, so a page never names a colour,
 * a size or a library component of its own.
 */
import {
  Children,
  Fragment,
  cloneElement,
  isValidElement,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ChangeEvent,
  type MutableRefObject,
  type ReactElement,
  type ReactNode,
} from 'react';
import {
  Alert,
  Button as AntButton,
  Checkbox as AntCheckbox,
  Drawer,
  Dropdown,
  Input as AntInput,
  Modal as AntModal,
  Progress,
  Select as AntSelect,
  Skeleton,
  Spin,
  Tabs,
  Tooltip as AntTooltip,
} from 'antd';
import { Icon, type IconName } from './icons';
import qrcode from 'qrcode-generator';
import type { Row } from '../services/api';
import { defenderOutcomeLabel, defenderOutcomeTone, formatNumber, outcomeLabel, outcomeTone, severityLabel, severityTone, type Tone } from '../services/labels';
import { tr } from '../services/i18n';

const cx = (...names: Array<string | false | null | undefined>) => names.filter(Boolean).join(' ');

/** An icon next to a caption is decoration: the caption alone names the control for a screen reader. */
const decor = (icon: ReactNode) => (isValidElement<{ 'aria-hidden'?: boolean }>(icon) ? cloneElement(icon, { 'aria-hidden': true }) : icon);

/* ------------------------------------------------------------------ primitives */

type Appearance = 'primary' | 'secondary' | 'subtle' | 'transparent' | 'danger';

interface ButtonProps {
  appearance?: Appearance;
  /** `submit` sends the form the button is in. */
  type?: 'button' | 'submit';
  icon?: ReactNode;
  size?: 'small' | 'medium' | 'large';
  disabled?: boolean;
  loading?: boolean;
  /** With an address the button is a link (downloads). */
  href?: string;
  as?: 'a';
  onClick?: () => void;
  children?: ReactNode;
  className?: string;
  'aria-label'?: string;
  'aria-expanded'?: boolean;
  'aria-haspopup'?: 'dialog' | 'menu';
  title?: string;
}

export function Button({ appearance = 'secondary', type = 'button', size, as: _as, icon, ...rest }: ButtonProps) {
  return (
    <AntButton
      icon={rest.children ? decor(icon) : icon}
      type={appearance === 'primary' ? 'primary' : appearance === 'subtle' || appearance === 'transparent' ? 'text' : 'default'}
      danger={appearance === 'danger'}
      htmlType={type}
      size={size === 'small' ? 'small' : size === 'large' ? 'large' : undefined}
      {...rest}
    />
  );
}

/** Label, hint and error around one control. The control gets the id the label points to. */
export function Field({
  label,
  hint,
  required = false,
  validationMessage,
  children,
}: {
  label: string;
  hint?: ReactNode;
  required?: boolean;
  validationMessage?: string;
  children: ReactNode | ((control: { id: string }) => ReactNode);
}) {
  const id = useId();
  const control =
    typeof children === 'function'
      ? children({ id })
      : isValidElement<{ id?: string }>(children) && !children.props.id
        ? cloneElement(children, { id })
        : children;
  return (
    <div className="dlp-field">
      <label htmlFor={id}>
        {label}
        {required && <i aria-hidden>*</i>}
      </label>
      {control}
      {validationMessage ? <small className="is-error">{validationMessage}</small> : hint ? <small>{hint}</small> : null}
    </div>
  );
}

interface InputProps {
  id?: string;
  name?: string;
  type?: string;
  value?: string;
  defaultValue?: string | number;
  placeholder?: string;
  title?: string;
  required?: boolean;
  disabled?: boolean;
  readOnly?: boolean;
  autoFocus?: boolean;
  autoComplete?: string;
  minLength?: number;
  maxLength?: number;
  min?: number | string;
  max?: number | string;
  step?: number | string;
  inputMode?: 'numeric' | 'text' | 'decimal';
  pattern?: string;
  /** Identifier of a <datalist> with suggestions. */
  list?: string;
  'aria-label'?: string;
  onChange?: (event: ChangeEvent<HTMLInputElement>, data: { value: string }) => void;
}

export function Input({ onChange, ...rest }: InputProps) {
  return <AntInput {...rest} onChange={onChange && ((event) => onChange(event, { value: event.target.value }))} />;
}

/** The items of a list written in one line and separated by commas; spaces around an item are not part of it. */
export function splitList(text: string): string[] {
  return text
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);
}

/**
 * A list typed in one line, separated by commas («ДОМЕН\группа, другая группа»). The text stays as it is typed — a
 * comma or a space at its end begins the next item or word — and the list it means is handed on at every key. A list
 * given from outside that the text does not already mean (another record opened) replaces the text.
 */
export function ListInput({ value, onChange, ...rest }: Omit<InputProps, 'value' | 'onChange' | 'defaultValue'> & { value: string[]; onChange: (items: string[]) => void }) {
  const [text, setText] = useState(() => value.join(', '));
  const meaning = value.join('\n');
  useEffect(() => {
    setText((current) => (splitList(current).join('\n') === meaning ? current : meaning.split('\n').filter(Boolean).join(', ')));
  }, [meaning]);
  return (
    <Input
      {...rest}
      value={text}
      onChange={(_, data) => {
        setText(data.value);
        onChange(splitList(data.value));
      }}
    />
  );
}

/** How strong a new password looks (OWASP ASVS 2.1.8): length counts most, then the kinds of characters. */
export function passwordStrength(value: string, minimum = 12): { score: 0 | 1 | 2 | 3; label: string } {
  const letters = [...value];
  if (!letters.length) return { score: 0, label: '' };
  if (letters.length < minimum) return { score: 0, label: tr("Слишком короткий: нужно не меньше {0} символов", minimum) };
  if (new Set(value.toLowerCase()).size <= 4) return { score: 1, label: tr("Слабый: мало разных знаков") };
  const kinds = [/\p{Ll}/u, /\p{Lu}/u, /\p{N}/u, /[^\p{L}\p{N}]/u].filter((kind) => kind.test(value)).length;
  let score = letters.length >= 20 ? 3 : letters.length >= 16 ? 2 : 1;
  if (kinds >= 3 && score < 3) score += 1;
  if (kinds <= 1 && score > 1) score -= 1;
  return { score: score as 1 | 2 | 3, label: [tr("Слабый"), tr("Средний"), tr("Надёжный")][score - 1] };
}

/**
 * A password being set, with how strong it looks under the field. The server also refuses the most common passwords,
 * the login inside the password and runs of keys.
 */
export function NewPassword({ id, name, minLength = 12 }: { id?: string; name: string; minLength?: number }) {
  const [value, setValue] = useState('');
  const strength = passwordStrength(value, minLength);
  return (
    <div className="dlp-new-password">
      <Input id={id} name={name} type="password" autoComplete="new-password" minLength={minLength} required onChange={(_, data) => setValue(data.value)} />
      {value && (
        <div className="dlp-password-strength" aria-live="polite">
          <Progress percent={(strength.score / 3) * 100} steps={3} size="small" showInfo={false} status={strength.score <= 1 ? 'exception' : strength.score === 3 ? 'success' : 'normal'} />
          <span>{strength.label}</span>
        </div>
      )}
    </div>
  );
}

interface TextareaProps {
  id?: string;
  name?: string;
  value?: string;
  defaultValue?: string;
  placeholder?: string;
  required?: boolean;
  minLength?: number;
  maxLength?: number;
  rows?: number;
  disabled?: boolean;
  /** Kept for callers; the field grows with its text. */
  resize?: 'vertical' | 'none';
  onChange?: (event: ChangeEvent<HTMLTextAreaElement>, data: { value: string }) => void;
}

export function Textarea({ onChange, resize: _resize, rows = 3, ...rest }: TextareaProps) {
  return <AntInput.TextArea {...rest} autoSize={{ minRows: rows, maxRows: 12 }} onChange={onChange && ((event) => onChange(event, { value: event.target.value }))} />;
}

interface Option {
  value: string;
  label: string;
}

/** Reads `<option value="x">Label</option>` children (also inside fragments and arrays). */
function optionsOf(children: ReactNode): Option[] {
  const out: Option[] = [];
  Children.forEach(children, (child) => {
    if (!isValidElement<{ value?: string | number; children?: ReactNode }>(child)) return;
    if (child.type === Fragment) out.push(...optionsOf(child.props.children));
    else if (child.type === 'option') out.push({ value: String(child.props.value ?? ''), label: Children.toArray(child.props.children).join('') });
  });
  return out;
}

interface SelectProps {
  id?: string;
  /** With a name the choice is sent with the surrounding form. */
  name?: string;
  value?: string;
  defaultValue?: string;
  required?: boolean;
  disabled?: boolean;
  size?: 'small' | 'medium';
  className?: string;
  style?: CSSProperties;
  'aria-label'?: string;
  onChange?: (event: undefined, data: { value: string }) => void;
  /** The choices, written as `<option value="...">` elements. */
  children: ReactNode;
  /** What the closed field shows for the chosen option, when it is not the option's own text. */
  display?: (option: Option) => ReactNode;
  /** A long list (the computers) is narrowed by typing. */
  searchable?: boolean;
  /** A filter chip of a list: its arrow is a chevron, as on the chips of Material. */
  chip?: boolean;
}

/** One choice out of a few. Without a default the first option is chosen, as in a native list. */
export function Select({ id, name, value, defaultValue, required, disabled, size, className, style, onChange, children, display, searchable, chip, ...aria }: SelectProps) {
  const options = optionsOf(children);
  const [inner, setInner] = useState(defaultValue ?? options[0]?.value ?? '');
  const current = value ?? inner;
  return (
    <>
      <AntSelect
        id={id}
        className={cx('dlp-select', className)}
        style={style}
        aria-label={aria['aria-label']}
        aria-required={required || undefined}
        size={size === 'small' ? 'small' : undefined}
        disabled={disabled}
        value={current}
        options={options}
        labelRender={display ? (shown) => display({ value: String(shown.value ?? ''), label: String(shown.label ?? '') }) : undefined}
        showSearch={searchable ? { optionFilterProp: 'label' } : undefined}
        suffixIcon={chip ? <Icon name="expand_more" /> : undefined}
        popupMatchSelectWidth={false}
        onChange={(next: string) => {
          setInner(next);
          onChange?.(undefined, { value: next });
        }}
      />
      {name && (
        // Carries the value into the form; kept in the layout so the browser can show "fill in this field" next to the list.
        <input className="dlp-hidden-input" tabIndex={-1} aria-hidden name={name} value={current} required={required} onChange={() => undefined} />
      )}
    </>
  );
}

/** Several choices out of a list; none chosen is a valid answer. `allowNew`: a value that is not in the list may be typed in. */
export function MultiSelect({
  id,
  value,
  placeholder,
  onChange,
  allowNew = false,
  children,
  ...aria
}: {
  id?: string;
  value: string[];
  placeholder?: string;
  'aria-label'?: string;
  onChange: (values: string[]) => void;
  allowNew?: boolean;
  /** The choices, written as `<option value="...">` elements. */
  children: ReactNode;
}) {
  return (
    <AntSelect
      id={id}
      mode={allowNew ? 'tags' : 'multiple'}
      tokenSeparators={allowNew ? [',', ' '] : undefined}
      allowClear
      className="dlp-select"
      aria-label={aria['aria-label']}
      value={value}
      placeholder={placeholder}
      options={optionsOf(children)}
      popupMatchSelectWidth={false}
      onChange={(next: string[]) => onChange(next)}
    />
  );
}

interface CheckboxProps {
  id?: string;
  name?: string;
  label?: ReactNode;
  checked?: boolean;
  defaultChecked?: boolean;
  disabled?: boolean;
  value?: string;
  onChange?: (event: undefined, data: { checked: boolean }) => void;
}

export function Checkbox({ label, onChange, ...rest }: CheckboxProps) {
  return (
    <AntCheckbox {...rest} onChange={onChange && ((event) => onChange(undefined, { checked: event.target.checked }))}>
      {label}
    </AntCheckbox>
  );
}

/** A tab of a TabList; it only names the tab, the page shows the content for the selected value. */
export function Tab(_props: { value: string; children: ReactNode }) {
  return null;
}

export function TabList({ selectedValue, onTabSelect, children }: { selectedValue: string; onTabSelect: (event: undefined, data: { value: string }) => void; children: ReactNode }) {
  const items = Children.toArray(children)
    .filter((child): child is ReactElement<{ value: string; children: ReactNode }> => isValidElement(child))
    .map((child) => ({ key: child.props.value, label: child.props.children }));
  return <Tabs className="dlp-tabs" activeKey={selectedValue} items={items} onChange={(key) => onTabSelect(undefined, { value: key })} />;
}

/** Hint over a control. `relationship="label"` also names an icon-only button for screen readers. */
export function Tooltip({ content, relationship, children }: { content: string; relationship?: 'label' | 'description'; positioning?: string; children: ReactElement<{ 'aria-label'?: string }> }) {
  const child = relationship === 'label' && !children.props['aria-label'] ? cloneElement(children, { 'aria-label': content }) : children;
  return <AntTooltip title={content}>{child}</AntTooltip>;
}

/** Share of a whole, 0..1. */
export function ProgressBar({ value, 'aria-label': label, thickness }: { value: number; 'aria-label'?: string; thickness?: 'medium' | 'large' }) {
  return <Progress aria-label={label} percent={Math.round(Math.max(0, Math.min(1, value)) * 100)} showInfo={false} size={{ height: thickness === 'large' ? 8 : 4 }} strokeColor="var(--dlp-primary)" railColor="var(--dlp-surface-3)" />;
}

/** Button that opens a short list of actions. */
interface MenuItem {
  key: string;
  label: string;
  onClick?: () => void;
  href?: string;
}

/**
 * A button that opens a short menu. An item with an address is a link (a download), one without it runs `onClick`.
 * With `sections` the menu is several headed lists (the files of an export by their kind) under one button.
 */
export function MenuButton({ label, icon, items = [], sections, disabled = false, loading = false }: { label: string; icon?: ReactNode; items?: MenuItem[]; sections?: Array<{ title: string; items: MenuItem[] }>; disabled?: boolean; loading?: boolean }) {
  const entry = (item: MenuItem) => ({ key: item.key, label: item.href ? <a href={item.href}>{item.label}</a> : item.label });
  const all = sections ? sections.flatMap((section) => section.items) : items;
  return (
    <Dropdown
      trigger={['click']}
      placement="bottomRight"
      disabled={disabled || loading}
      menu={{
        items: sections ? sections.map((section) => ({ type: 'group' as const, key: section.title, label: section.title, children: section.items.map(entry) })) : items.map(entry),
        onClick: ({ key }) => all.find((item) => item.key === key)?.onClick?.(),
      }}
    >
      <AntButton icon={decor(icon)} aria-haspopup="menu" disabled={disabled} loading={loading}>
        {label} <Icon name="expand_more" aria-hidden />
      </AntButton>
    </Dropdown>
  );
}

/** Text helpers. */
export function Text({ weight, size, className, title, children }: { weight?: 'regular' | 'semibold'; size?: number; className?: string; title?: string; children?: ReactNode }) {
  return (
    <span className={className} title={title} style={{ fontWeight: weight === 'semibold' ? 500 : undefined, fontSize: size && size >= 400 ? 16 : undefined }}>
      {children}
    </span>
  );
}
export function Caption1({ className, title, children }: { className?: string; title?: string; children?: ReactNode }) {
  return (
    <span className={cx('dlp-muted', className)} title={title}>
      {children}
    </span>
  );
}
export function Link({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href}>{children}</a>;
}

/* ------------------------------------------------------------------ page structure */

/** Page frame: title, one-line purpose, primary actions on the right. */
export function Page({ title, description, actions, children }: { title: string; description?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="dlp-page">
      <div className="dlp-page-head">
        <div>
          <h1>{title}</h1>
          {description && <p>{description}</p>}
        </div>
        {actions && <div className="dlp-actions">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

/** Card with a heading. `flush` lets a table reach the card edges; `lead` replaces the heading (quick filters of a list). */
export function Panel({
  title,
  description,
  actions,
  children,
  flush = false,
  count,
  lead,
}: {
  title?: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  count?: number;
  lead?: ReactNode;
}) {
  return (
    <section className="dlp-panel">
      {(title || actions || lead) && (
        <div className="dlp-panel-head">
          {lead ?? (
            <div className="dlp-panel-title">
              {title && (
                <h2>
                  {title}
                  {count !== undefined && <span className="dlp-count">{count}</span>}
                </h2>
              )}
              {description && <small>{description}</small>}
            </div>
          )}
          {actions && <div className="dlp-actions">{actions}</div>}
        </div>
      )}
      <div className={cx('dlp-panel-body', flush && 'is-flush')}>{children}</div>
    </section>
  );
}

/** Colour of a state. Always next to its name, so the words alone still carry the meaning. */
const toneColor: Record<Tone, string> = {
  success: 'var(--dlp-mark-success)',
  warning: 'var(--dlp-mark-warning)',
  danger: 'var(--dlp-mark-danger)',
  severe: 'var(--dlp-mark-severe)',
  important: 'var(--dlp-text)',
  informative: 'var(--dlp-info)',
  // A state that is new or going on: the blue of the brand, as Fluent's brand badge.
  brand: 'var(--dlp-blue)',
  subtle: 'var(--dlp-text-3)',
};

export function ToneBadge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className="dlp-tone" style={{ '--tone': toneColor[tone] } as CSSProperties}>
      <span className="dlp-tone-dot" aria-hidden />
      {children}
    </span>
  );
}

const severityLevel: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

/** Severity as a four-step signal next to its name: the level reads at a glance down a column. */
export function SeverityBadge({ value }: { value: string }) {
  const level = severityLevel[value] ?? 0;
  return (
    <span className="dlp-tone" style={{ '--tone': toneColor[severityTone[value] ?? 'subtle'] } as CSSProperties}>
      <span className="dlp-bars" aria-hidden>
        {[1, 2, 3, 4].map((step) => (
          <i key={step} className={step <= level ? 'is-on' : undefined} style={{ height: 3 * step }} />
        ))}
      </span>
      {severityLabel[value] ?? value}
    </span>
  );
}

export function StatusBadge({ value, labels, tones }: { value: string; labels: Record<string, string>; tones: Record<string, Tone> }) {
  return <ToneBadge tone={tones[value] ?? 'subtle'}>{labels[value] ?? value}</ToneBadge>;
}

export function EventOutcomeBadge({ event }: { event: Row }) {
  if (event.event_type === 'defender.threat' || event.event_type === 'defender.folder_access') {
    const trusted = event.outcome === 'audit' || event.outcome === 'failed';
    const state = trusted ? event.details?.defender_state : 'unverified';
    if (typeof state === 'string' && Object.hasOwn(defenderOutcomeLabel, state)) {
      return <StatusBadge value={state} labels={defenderOutcomeLabel} tones={defenderOutcomeTone} />;
    }
  }
  if (event.event_type === 'ransomware.suspected') {
    if (event.outcome === 'audit' && event.details?.ransomware_state === 'suspected') {
      return <ToneBadge tone="warning">{tr("Возможный шифровальщик")}</ToneBadge>;
    }
    if (event.outcome === 'unverified') {
      return <ToneBadge tone="warning">{tr("Сигнал не подтверждён")}</ToneBadge>;
    }
  }
  return <StatusBadge value={event.outcome} labels={outcomeLabel} tones={outcomeTone} />;
}

export function EmptyState({ title, hint, icon, action }: { title: string; hint?: string; icon?: ReactNode; action?: ReactNode }) {
  return (
    <div className="dlp-empty">
      <span className="dlp-empty-icon">{icon ?? <Icon name="find_in_page" />}</span>
      <b>{title}</b>
      {hint && <span>{hint}</span>}
      {action}
    </div>
  );
}

export function ErrorBar({ message, onRetry }: { message: string; onRetry?: () => void }) {
  if (!message) return null;
  return (
    <Alert
      type="error"
      showIcon
      role="alert"
      title={message}
      action={
        onRetry && (
          <AntButton size="small" onClick={onRetry}>
            
            {tr("Повторить")}
          </AntButton>
        )
      }
    />
  );
}

/** A remark the reader should not miss. `title` and `actions` are optional. */
export function Note({ children, intent = 'info', title, actions }: { children: ReactNode; intent?: 'info' | 'warning' | 'success' | 'error'; title?: string; actions?: ReactNode }) {
  return <Alert type={intent} showIcon title={title ?? children} description={title ? children : undefined} action={actions} />;
}

export function Busy({ label = tr("Загрузка…") }: { label?: string }) {
  return (
    <div className="dlp-empty" role="status" aria-label={label}>
      <Spin />
      <span>{label}</span>
    </div>
  );
}

/** Placeholder rows while a list loads for the first time: the page keeps its shape. */
export function TableSkeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div style={{ padding: 16 }} aria-label={tr("Загрузка…")}>
      <Skeleton active title={false} paragraph={{ rows, width: '100%' }} />
    </div>
  );
}

/* ------------------------------------------------------------------ table */

export interface Column<T> {
  key: string;
  title: string;
  render: (row: T) => ReactNode;
  /** Value used to order rows when the header is clicked. */
  sort?: (row: T) => string | number;
  width?: string;
}

interface DataTableProps<T> {
  label: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  /** Opens the detail of a row (click or Enter). */
  onOpen?: (row: T) => void;
  empty?: ReactNode;
  pageSize?: number;
  /** Server-side paging: total number of rows and the current offset. */
  total?: number;
  offset?: number;
  onOffset?: (offset: number) => void;
  loading?: boolean;
  /** Key of the row whose card is open. */
  activeKey?: string;
  /** Receives the rows in the order shown, for moving between records from an open card. */
  orderRef?: MutableRefObject<T[]>;
  /** The order the rows come in (a server list is already ordered), shown by the arrow of its column. */
  initialSort?: { key: string; descending: boolean };
  /** Rows picked by their boxes for an action on several at once. `selectable` leaves a box out of a row. */
  selection?: { keys: string[]; onChange: (keys: string[]) => void; selectable?: (row: T) => boolean };
}

/** Width of the box column and of the arrow column at the end of a row that opens. */
const BOX = 56;
const GO = 48;

/** Narrowest table that still reads well: fixed columns keep their size, every flexible one gets room for a few words. */
function readableWidth<T>(columns: Column<T>[]): number {
  return columns.reduce((sum, column) => sum + (column.width?.endsWith('px') ? parseInt(column.width, 10) : 160), 0);
}

/** The box of a row; its click picks the row and does not open it. */
function RowBox({ checked, indeterminate, label, onChange }: { checked: boolean; indeterminate?: boolean; label: string; onChange: (checked: boolean) => void }) {
  return (
    <span className="dlp-row-box" onClick={(event) => event.stopPropagation()} onKeyDown={(event) => event.stopPropagation()}>
      <AntCheckbox checked={checked} indeterminate={indeterminate} aria-label={label} onChange={(event) => onChange(event.target.checked)} />
    </span>
  );
}

/**
 * Sortable, paged table. Rows that open a detail are reachable by keyboard (Enter opens, the arrows walk the list).
 * Between a tablet and a laptop it scrolls sideways inside its panel; on a phone the rows turn into cards.
 */
export function DataTable<T>({ label, columns, rows, rowKey, onOpen, empty, pageSize = 25, total, offset = 0, onOffset, loading, activeKey, orderRef, initialSort, selection }: DataTableProps<T>) {
  const [sort, setSort] = useState<{ key: string; descending: boolean } | null>(initialSort ?? null);
  const [page, setPage] = useState(0);
  const server = onOffset !== undefined;

  const ordered = useMemo(() => {
    const column = sort && columns.find((c) => c.key === sort.key);
    if (!column?.sort) return rows;
    const read = column.sort;
    const direction = sort!.descending ? -1 : 1;
    return [...rows].sort((a, b) => {
      const left = read(a);
      const right = read(b);
      return (left < right ? -1 : left > right ? 1 : 0) * direction;
    });
  }, [rows, sort, columns]);

  const pages = Math.max(1, Math.ceil(ordered.length / pageSize));
  const current = Math.min(page, pages - 1);
  const visible = server ? ordered : ordered.slice(current * pageSize, (current + 1) * pageSize);
  const count = server ? (total ?? rows.length) : ordered.length;
  const first = server ? offset : current * pageSize;
  if (orderRef) orderRef.current = visible;
  const pickable = selection ? visible.filter((row) => selection.selectable?.(row) ?? true).map(rowKey) : [];
  const picked = selection ? pickable.filter((key) => selection.keys.includes(key)) : [];
  const extra = (selection ? BOX : 0) + (onOpen ? GO : 0);

  if (loading && !rows.length) return <TableSkeleton />;
  if (!rows.length) return <>{empty ?? <EmptyState title={tr("Записей нет")} />}</>;
  return (
    <>
      <div className="dlp-table-wrap">
        <table className="dlp-table" aria-label={label} style={{ '--dlp-table-min': readableWidth(columns) + extra + 'px' } as CSSProperties}>
          <thead>
            <tr>
              {selection && (
                <th scope="col" className="dlp-box-cell" style={{ width: BOX }}>
                  {pickable.length > 0 && (
                    <RowBox
                      label={tr("Выбрать все на странице")}
                      checked={picked.length === pickable.length}
                      indeterminate={picked.length > 0 && picked.length < pickable.length}
                      onChange={(all) => selection.onChange(all ? [...new Set([...selection.keys, ...pickable])] : selection.keys.filter((key) => !pickable.includes(key)))}
                    />
                  )}
                </th>
              )}
              {columns.map((column) => (
                <th
                  key={column.key}
                  scope="col"
                  style={column.width ? { width: column.width } : undefined}
                  aria-sort={sort?.key === column.key ? (sort.descending ? 'descending' : 'ascending') : undefined}
                >
                  {column.sort ? (
                    <button
                      type="button"
                      onClick={() => {
                        setPage(0);
                        setSort((now) => (now?.key === column.key ? { key: column.key, descending: !now.descending } : { key: column.key, descending: false }));
                      }}
                    >
                      {column.title}
                      {sort?.key === column.key && <Icon name={sort.descending ? 'arrow_downward' : 'arrow_upward'} />}
                    </button>
                  ) : (
                    column.title
                  )}
                </th>
              ))}
              {onOpen && <th scope="col" className="dlp-go-cell" style={{ width: GO }} aria-label={tr("Открыть")} />}
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => (
              <tr
                key={rowKey(row)}
                className={cx(onOpen && 'is-clickable', activeKey === rowKey(row) && 'is-active', selection?.keys.includes(rowKey(row)) && 'is-picked')}
                tabIndex={onOpen ? 0 : undefined}
                onClick={onOpen ? () => onOpen(row) : undefined}
                onKeyDown={
                  onOpen
                    ? (event) => {
                        if (event.target !== event.currentTarget) return;
                        if (event.key === 'Enter') onOpen(row);
                        const sibling = event.key === 'ArrowDown' ? event.currentTarget.nextElementSibling : event.key === 'ArrowUp' ? event.currentTarget.previousElementSibling : null;
                        if (sibling instanceof HTMLElement) {
                          event.preventDefault();
                          sibling.focus();
                        }
                      }
                    : undefined
                }
              >
                {selection && (
                  <td className="dlp-box-cell">
                    {(selection.selectable?.(row) ?? true) && (
                      <RowBox
                        label={tr("Выбрать строку")}
                        checked={selection.keys.includes(rowKey(row))}
                        onChange={(on) => selection.onChange(on ? [...selection.keys, rowKey(row)] : selection.keys.filter((key) => key !== rowKey(row)))}
                      />
                    )}
                  </td>
                )}
                {columns.map((column) => (
                  <td key={column.key} data-label={column.title}>
                    {column.render(row)}
                  </td>
                ))}
                {onOpen && (
                  <td className="dlp-go-cell" aria-hidden>
                    <Icon name="chevron_right" />
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {(server || count > visible.length) && (
        <div className="dlp-pager">
          <span>{visible.length < count ? tr("Показаны {0}–{1} из {2}", first + 1, first + visible.length, count) : tr("Показаны {0} из {1}", visible.length, count)}</span>
          <AntButton
            type="text"
            size="small"
            aria-label={tr("Предыдущая страница")}
            icon={<Icon name="chevron_left" />}
            disabled={first === 0}
            onClick={() => (server ? onOffset!(Math.max(0, offset - pageSize)) : setPage(current - 1))}
          />
          <AntButton
            type="text"
            size="small"
            aria-label={tr("Следующая страница")}
            icon={<Icon name="chevron_right" />}
            disabled={first + visible.length >= count}
            onClick={() => (server ? onOffset!(offset + pageSize) : setPage(current + 1))}
          />
        </div>
      )}
    </>
  );
}

/**
 * Two-line cell: main text and a quieter second line. `plain` keeps the main text at the weight of the text (a time),
 * `nowrap` keeps it in one piece (the number of a document).
 */
export function Cell({
  primary,
  secondary,
  mono = false,
  truncate = false,
  plain = false,
  nowrap = false,
}: {
  primary: ReactNode;
  secondary?: ReactNode;
  mono?: boolean;
  truncate?: boolean;
  plain?: boolean;
  nowrap?: boolean;
}) {
  return (
    <div className={cx('dlp-cell', plain && 'is-plain', nowrap && 'is-nowrap')}>
      <b className={mono ? 'dlp-mono' : undefined}>{primary}</b>
      {secondary !== undefined && secondary !== '' && (
        <small className={truncate ? 'is-truncated' : undefined} title={truncate && typeof secondary === 'string' ? secondary : undefined}>
          {secondary}
        </small>
      )}
    </div>
  );
}

/** Bulleted list of short statements. */
export function PlainList({ items }: { items: string[] }) {
  return (
    <ul className="dlp-list">
      {items.map((item) => (
        <li key={item}>{item}</li>
      ))}
    </ul>
  );
}

export function KeyValues({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <dl className="dlp-kv">
      {items.map(([key, value]) => (
        <div key={key} style={{ display: 'contents' }}>
          <dt>{key}</dt>
          <dd>{value === '' || value === null || value === undefined ? '—' : value}</dd>
        </div>
      ))}
    </dl>
  );
}

/* ------------------------------------------------------------------ overlays */

/** Position of the open record in its list and the way to its neighbours. */
export interface SheetStep {
  position: number;
  total: number;
  previous?: () => void;
  next?: () => void;
}

/** Asked while the card is drawn, which is after the list: the list has just recorded its order by then. */
export type SheetStepper = () => SheetStep | undefined;

/** Builds the step of a card from the rows in the order shown. */
export function rowStep<T>(rows: T[], isOpen: (row: T) => boolean, open: (row: T) => void): SheetStep | undefined {
  const index = rows.findIndex(isOpen);
  if (index < 0 || rows.length < 2) return undefined;
  return {
    position: index + 1,
    total: rows.length,
    previous: index > 0 ? () => open(rows[index - 1]) : undefined,
    next: index < rows.length - 1 ? () => open(rows[index + 1]) : undefined,
  };
}

/** Detail panel that slides in from the right and keeps the list behind it. */
export function SideSheet({
  title,
  onClose,
  children,
  footer,
  size = 'medium',
  step,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  size?: 'medium' | 'large';
  /** Adds "previous / next record" to the header (also the keys K and J). */
  step?: SheetStepper;
}) {
  const position = step?.();
  const latest = useRef(position);
  latest.current = position;
  const stepping = step !== undefined;
  useEffect(() => {
    if (!stepping) return;
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (event.ctrlKey || event.metaKey || event.altKey || (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))) return;
      if (event.code === 'KeyJ') latest.current?.next?.();
      if (event.code === 'KeyK') latest.current?.previous?.();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [stepping]);
  return (
    <Drawer
      open
      placement="right"
      size={size === 'large' ? 920 : 560}
      closable={false}
      onClose={onClose}
      footer={footer}
      title={
        <div className="dlp-sheet-title">
          <h2 title={title}>{title}</h2>
          <div className="dlp-sheet-actions">
            {position && (
              <>
                <span>
                  {position.position} {tr("из")} {position.total}
                </span>
                <AntTooltip title={tr("Предыдущая запись (K)")}>
                  <AntButton type="text" aria-label={tr("Предыдущая запись")} icon={<Icon name="keyboard_arrow_up" />} disabled={!position.previous} onClick={position.previous} />
                </AntTooltip>
                <AntTooltip title={tr("Следующая запись (J)")}>
                  <AntButton type="text" aria-label={tr("Следующая запись")} icon={<Icon name="keyboard_arrow_down" />} disabled={!position.next} onClick={position.next} />
                </AntTooltip>
              </>
            )}
            <AntButton type="text" aria-label={tr("Закрыть")} icon={<Icon name="close" />} onClick={onClose} />
          </div>
        </div>
      }
    >
      {children}
    </Drawer>
  );
}

/** Dialog for a short form or a confirmation. `onSubmit` turns the dialog into a form. */
export function Modal({
  title,
  onClose,
  children,
  actions,
  onSubmit,
  closeLabel = tr("Отмена"),
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  actions?: ReactNode;
  onSubmit?: (form: HTMLFormElement) => void;
  /** The caption of the button that closes the dialog: «Отмена» of a form, «Понятно» of a dialog that only tells. */
  closeLabel?: string;
}) {
  return (
    <AntModal
      open
      centered
      title={title}
      onCancel={onClose}
      closable={{ 'aria-label': tr("Закрыть") }}
      modalRender={(node) =>
        onSubmit ? (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              onSubmit(event.currentTarget);
            }}
          >
            {node}
          </form>
        ) : (
          node
        )
      }
      footer={
        <>
          {actions}
          <AntButton onClick={onClose}>{closeLabel}</AntButton>
        </>
      }
    >
      {children}
    </AntModal>
  );
}

export function Confirm({
  title,
  children,
  confirmLabel,
  onConfirm,
  onClose,
  busy = false,
}: {
  title: string;
  children: ReactNode;
  confirmLabel: string;
  onConfirm: () => void;
  onClose: () => void;
  busy?: boolean;
}) {
  return (
    <Modal
      title={title}
      onClose={onClose}
      actions={
        <AntButton type="primary" disabled={busy} onClick={onConfirm}>
          {confirmLabel}
        </AntButton>
      }
    >
      {children}
    </Modal>
  );
}

/* ------------------------------------------------------------------ smaller blocks */

export function CopyButton({ value, label = tr("Копировать") }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <AntButton
      size="small"
      icon={<Icon name="content_copy" aria-hidden />}
      onClick={() =>
        navigator.clipboard
          .writeText(value)
          .then(() => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 2000);
          })
          .catch(() => setCopied(false))
      }
    >
      {copied ? tr("Скопировано") : label}
    </AntButton>
  );
}

/** The last days as small bars: a dash for a day without any, the tallest day full height. */
export function MiniBars({ values }: { values: number[] }) {
  const days = values.slice(-12);
  if (!days.length) return null;
  const top = Math.max(...days, 1);
  return (
    <span className="dlp-minibars" aria-hidden>
      {days.map((value, index) => (
        <i key={index} className={value ? undefined : 'is-empty'} style={value ? { height: `${Math.max(18, (value / top) * 100)}%` } : undefined} />
      ))}
    </span>
  );
}

/** Colour of the tile behind the icon of a headline number. */
export type StatTone = 'danger' | 'severe' | 'brand' | 'neutral';

/** Headline number. With `onClick` it is a link to the records behind the number. */
export function StatCard({
  title,
  value,
  hint,
  icon,
  tone = 'neutral',
  onClick,
  danger = false,
  trend,
}: {
  title: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: StatTone;
  onClick?: () => void;
  danger?: boolean;
  /** Numbers of the last days, drawn as small bars where the icon would stand. */
  trend?: number[];
}) {
  const content = (
    <>
      <span className="dlp-stat-top">
        <span className="dlp-stat-title">{title}</span>
        {trend ? <MiniBars values={trend} /> : icon && <span className={cx('dlp-stat-icon', 'is-' + (danger ? 'danger' : tone))}>{icon}</span>}
      </span>
      <span className="dlp-stat-value">{value}</span>
      {hint && <span className="dlp-stat-hint">{hint}</span>}
    </>
  );
  return onClick ? (
    <button type="button" className="dlp-stat is-link" onClick={onClick}>
      {content}
    </button>
  ) : (
    <div className="dlp-stat">{content}</div>
  );
}

/** A few choices side by side, the chosen one raised (the period of the overview). */
export function Segments({ label, options, value, onChange }: { label: string; options: Array<{ value: string; label: string }>; value: string; onChange: (value: string) => void }) {
  return (
    <div className="dlp-segmented" role="group" aria-label={label}>
      {options.map((option) => (
        <button key={option.value} type="button" aria-pressed={option.value === value} className={cx(option.value === value && 'is-on')} onClick={() => onChange(option.value)}>
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Timeline({ items }: { items: Array<{ key: string; title: ReactNode; meta: ReactNode; body?: ReactNode }> }) {
  return (
    <ol className="dlp-timeline">
      {items.map((item) => (
        <li key={item.key}>
          <b>{item.title}</b>
          <span className="dlp-muted">{item.meta}</span>
          {item.body}
        </li>
      ))}
    </ol>
  );
}

export function SectionTitle({ children }: { children: ReactNode }) {
  return <h3 className="dlp-section-title">{children}</h3>;
}

/** Layout helpers that only carry spacing. */
export function Stack({ children }: { children: ReactNode }) {
  return <div className="dlp-stack">{children}</div>;
}
export function Filters({ children }: { children: ReactNode }) {
  return <div className="dlp-filters">{children}</div>;
}
export function FormGrid({ children }: { children: ReactNode }) {
  return <div className="dlp-form-grid">{children}</div>;
}
export function Actions({ children }: { children: ReactNode }) {
  return <div className="dlp-actions">{children}</div>;
}
export function Mono({ children }: { children: ReactNode }) {
  return <span className="dlp-mono">{children}</span>;
}
export function Muted({ children }: { children: ReactNode }) {
  return <span className="dlp-muted">{children}</span>;
}
export function Json({ value }: { value: unknown }) {
  return <pre className="dlp-json">{JSON.stringify(value, null, 2)}</pre>;
}
export function Secret({ children }: { children: ReactNode }) {
  return <code className="dlp-secret">{children}</code>;
}
/** Class of a form whose fields stand one under another. */
export const useFormStyles = () => 'dlp-form';

/**
 * File field of a form. The native input stays in the form (name, required, label) but is drawn as a button
 * with the chosen file name next to it, in the console language.
 */
export function FileField({
  label,
  name,
  hint,
  accept,
  required = false,
  multiple = false,
  onSelect,
}: {
  label: string;
  name: string;
  hint?: string;
  accept?: string;
  required?: boolean;
  /** Several files at once (a set of documents); the field then says how many are chosen. */
  multiple?: boolean;
  onSelect?: (file: File | null) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [chosen, setChosen] = useState('');
  // form.reset() clears the native input without a change event.
  useEffect(() => {
    const form = input.current?.form;
    if (!form) return;
    const cleared = () => setChosen('');
    form.addEventListener('reset', cleared);
    return () => form.removeEventListener('reset', cleared);
  }, []);
  return (
    <Field label={label} hint={hint} required={required}>
      {(control) => (
        <div className="dlp-file">
          <input
            id={control.id}
            ref={input}
            className="dlp-hidden-input"
            type="file"
            name={name}
            accept={accept}
            required={required}
            multiple={multiple}
            tabIndex={-1}
            onChange={(event) => {
              const files = event.target.files;
              const file = files?.[0] ?? null;
              setChosen(files && files.length > 1 ? tr("Выбрано файлов: {0}", files.length) : (file?.name ?? ''));
              onSelect?.(file);
            }}
          />
          <AntButton icon={<Icon name="attach_file" aria-hidden />} onClick={() => input.current?.click()}>
            
            {multiple ? tr("Выбрать файлы") : tr("Выбрать файл")}
          </AntButton>
          <span className={chosen ? undefined : 'dlp-muted'} style={{ overflowWrap: 'anywhere', minWidth: 0 }}>
            {chosen || tr("Файл не выбран")}
          </span>
        </div>
      )}
    </Field>
  );
}

/**
 * QR code drawn in the browser; the value never leaves the page. Always black on white, whatever the theme:
 * phone cameras need the contrast.
 */
export function QrCode({ value, label, size = 208 }: { value: string; label: string; size?: number }) {
  const { side, path } = useMemo(() => {
    const code = qrcode(0, 'M');
    code.addData(value);
    code.make();
    const count = code.getModuleCount();
    const quiet = 4;
    let d = '';
    for (let row = 0; row < count; row++) {
      for (let column = 0; column < count; column++) {
        if (code.isDark(row, column)) d += `M${column + quiet} ${row + quiet}h1v1h-1z`;
      }
    }
    return { side: count + quiet * 2, path: d };
  }, [value]);
  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${side} ${side}`} width={size} height={size} shapeRendering="crispEdges" style={{ backgroundColor: '#ffffff', borderRadius: 4, flexShrink: 0 }}>
      <path d={path} fill="#000000" />
    </svg>
  );
}

/** Search field of a list. Its size never depends on focus, so the table below stays where the pointer is. */
export function Search({ value, onChange, placeholder, label }: { value: string; onChange: (value: string) => void; placeholder: string; label?: string }) {
  return (
    <AntInput
      className="dlp-search"
      type="search"
      aria-label={label ?? tr("Поиск")}
      placeholder={placeholder}
      prefix={<Icon name="search" aria-hidden />}
      allowClear={{ clearIcon: <Icon name="close" aria-label={tr("Очистить поиск")} /> }}
      value={value}
      onChange={(event) => onChange(event.target.value)}
    />
  );
}

/**
 * Filter of a list, a chip that opens its choices; marked while it narrows the list. With `prefix` the closed chip
 * names what it filters: «Критичность: высокий», and `idle` (or the prefix alone) while it lets everything through.
 */
export function FilterSelect({ emphasize = true, className, prefix, idle, ...props }: SelectProps & { emphasize?: boolean; prefix?: string; idle?: string }) {
  const display = prefix ? (option: Option) => (option.value ? `${prefix}: ${option.label}` : (idle ?? prefix)) : undefined;
  return <Select display={display} chip {...props} className={cx('dlp-filter', emphasize && props.value && 'is-on', className)} style={{ width: 'auto', minWidth: 120, ...props.style }} />;
}

export interface QuickFilter {
  icon?: IconName;
  value: string;
  label: string;
  count?: number;
  /** One line under the label of a card: what the view holds. */
  hint?: string;
}

/** The views of a list as cards: the number in each, the chosen one filled. */
export function ViewCards({ label, options, value, onChange }: { label: string; options: QuickFilter[]; value: string; onChange: (value: string) => void }) {
  return (
    <div className="dlp-views" role="group" aria-label={label}>
      {options.map((option) => (
        <button key={option.value} type="button" aria-pressed={option.value === value} className={cx('dlp-view', option.value === value && 'is-on')} onClick={() => onChange(option.value)}>
          {option.icon && <Icon name={option.icon} aria-hidden />}
          <b>{option.count === undefined ? '—' : formatNumber(option.count)}</b>
          <span>{option.label}</span>
          {option.hint && <small>{option.hint}</small>}
        </button>
      ))}
    </div>
  );
}

/** One-click views of a list, with the number of records in each. */
export function QuickFilters({ label, options, value, onChange }: { label: string; options: QuickFilter[]; value: string; onChange: (value: string) => void }) {
  return (
    <div className="dlp-chips" role="group" aria-label={label}>
      {options.map((option) => (
        <button key={option.value} type="button" aria-pressed={option.value === value} className={cx('dlp-chip', option.value === value && 'is-on')} onClick={() => onChange(option.value)}>
          {option.label}
          {option.count !== undefined && <i>{option.count}</i>}
        </button>
      ))}
    </div>
  );
}

/** Position inside a sequence, moved by the pointer or the arrow keys (the pictures of a recording). */
export function Scrubber({ label, value, max, text, onChange }: { label: string; value: number; max: number; text?: string; onChange: (value: number) => void }) {
  return <input className="dlp-scrubber" type="range" min={0} max={Math.max(max, 0)} step={1} value={value} aria-label={label} aria-valuetext={text} onChange={(event) => onChange(Number(event.target.value))} />;
}

/** Reloads the page data. The icon turns for as long as the request runs. */
export function RefreshButton({ onClick }: { onClick: () => Promise<unknown> | void }) {
  const [busy, setBusy] = useState(false);
  return (
    <AntTooltip title={tr("Обновить")}>
      <AntButton
        aria-label={tr("Обновить")}
        icon={<Icon name="refresh" spin={busy} />}
        onClick={() => {
          setBusy(true);
          void Promise.resolve(onClick()).finally(() => setBusy(false));
        }}
      />
    </AntTooltip>
  );
}
