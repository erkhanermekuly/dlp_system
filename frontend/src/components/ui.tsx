/** Shared building blocks of the console, all on Microsoft Fluent UI components and tokens. */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  Badge,
  Body1,
  Button,
  Caption1,
  Card,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  DrawerBody,
  DrawerFooter,
  DrawerHeader,
  DrawerHeaderTitle,
  Field,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  OverlayDrawer,
  SearchBox,
  Spinner,
  Subtitle2,
  Table,
  TableBody,
  TableCell,
  TableHeader,
  TableHeaderCell,
  TableRow,
  Text,
  Title3,
  Tooltip,
  makeStyles,
  mergeClasses,
  tokens,
} from '@fluentui/react-components';
import { Attach20Regular, ChevronLeft20Regular, ChevronRight20Regular, Copy20Regular, Dismiss24Regular } from '@fluentui/react-icons';
import qrcode from 'qrcode-generator';
import { severityLabel, severityTone, type Tone } from '../services/labels';

const useStyles = makeStyles({
  page: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalL, minWidth: 0 },
  pageHead: { display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: tokens.spacingHorizontalL, flexWrap: 'wrap' },
  pageTitle: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXXS, minWidth: 0 },
  heading: { margin: 0 },
  pageDescription: { color: tokens.colorNeutralForeground3 },
  actions: { display: 'flex', gap: tokens.spacingHorizontalS, flexWrap: 'wrap', alignItems: 'center' },
  panel: { padding: 0, gap: 0, minWidth: 0, boxShadow: tokens.shadow2, borderRadius: tokens.borderRadiusLarge },
  panelHead: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: tokens.spacingHorizontalM,
    flexWrap: 'wrap',
    padding: `${tokens.spacingVerticalM} ${tokens.spacingHorizontalL}`,
    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  panelTitle: { display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0 },
  panelBody: { padding: `${tokens.spacingVerticalM} ${tokens.spacingHorizontalL}`, minWidth: 0 },
  panelFlush: { padding: 0 },
  muted: { color: tokens.colorNeutralForeground3 },
  empty: {
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    gap: tokens.spacingVerticalXS,
    padding: `${tokens.spacingVerticalXXL} ${tokens.spacingHorizontalL}`,
    color: tokens.colorNeutralForeground3,
    textAlign: 'center',
  },
  // Cells carry 8px of their own padding; 8px more lines the text up with the panel heading.
  tableWrap: { overflowX: 'auto', minWidth: 0, padding: `0 ${tokens.spacingHorizontalS}` },
  clickable: { cursor: 'pointer' },
  pager: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'flex-end',
    gap: tokens.spacingHorizontalS,
    padding: `${tokens.spacingVerticalS} ${tokens.spacingHorizontalL}`,
    borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
    color: tokens.colorNeutralForeground3,
  },
  // The name column is as wide as its longest name, up to 45% of the card.
  keyValues: { display: 'grid', gridTemplateColumns: 'fit-content(45%) minmax(0, 1fr)', rowGap: tokens.spacingVerticalS, columnGap: tokens.spacingHorizontalXXL, margin: 0 },
  key: { color: tokens.colorNeutralForeground3 },
  value: { margin: 0, overflowWrap: 'anywhere' },
  // On a phone every filter takes the full row, so the controls form one even column.
  filters: { display: 'flex', gap: tokens.spacingHorizontalM, flexWrap: 'wrap', alignItems: 'flex-end', '@media (max-width: 700px)': { width: '100%', '& > *': { width: '100%' } } },
  // Fixed width: the clear button that appears on focus must not widen the field and re-wrap the filter row.
  search: { width: '280px', maxWidth: '100%', minWidth: 0, flexShrink: 0 },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200 },
  stat: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS, padding: tokens.spacingHorizontalL, minWidth: 0, boxShadow: tokens.shadow2, borderRadius: tokens.borderRadiusLarge },
  statTop: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: tokens.colorNeutralForeground3 },
  statValue: { fontSize: tokens.fontSizeHero800, lineHeight: tokens.lineHeightHero800, fontWeight: tokens.fontWeightSemibold },
  timeline: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM, margin: 0, padding: 0, listStyleType: 'none' },
  timelineItem: { borderLeft: `2px solid ${tokens.colorNeutralStroke1}`, paddingLeft: tokens.spacingHorizontalM, display: 'flex', flexDirection: 'column', gap: '2px' },
  stack: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM, minWidth: 0 },
  sectionTitle: { margin: `${tokens.spacingVerticalL} 0 0`, display: 'block' },
  json: {
    margin: 0,
    padding: tokens.spacingHorizontalM,
    backgroundColor: tokens.colorNeutralBackground3,
    borderRadius: tokens.borderRadiusMedium,
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
    overflowX: 'auto',
    whiteSpace: 'pre-wrap',
    overflowWrap: 'anywhere',
  },
  secret: {
    display: 'block',
    padding: tokens.spacingHorizontalM,
    backgroundColor: tokens.colorNeutralBackground3,
    borderRadius: tokens.borderRadiusMedium,
    fontFamily: tokens.fontFamilyMonospace,
    overflowWrap: 'anywhere',
    userSelect: 'all',
  },
  // Labels line up along the top of a row; a hint under one field does not stretch its neighbours.
  formGrid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(240px, 100%), 1fr))', gap: tokens.spacingHorizontalL, alignItems: 'start' },
  form: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  filePicker: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalM, flexWrap: 'wrap', position: 'relative', minWidth: 0 },
  // Kept in the layout (not display:none) so the browser can point its "choose a file" message at it.
  fileInput: { position: 'absolute', left: 0, bottom: 0, width: '1px', height: '1px', opacity: 0, pointerEvents: 'none' },
  fileName: { overflowWrap: 'anywhere', minWidth: 0 },
});

/** Page frame: title, one-line purpose, primary actions on the right. */
export function Page({ title, description, actions, children }: { title: string; description?: string; actions?: ReactNode; children: ReactNode }) {
  const styles = useStyles();
  return (
    <div className={styles.page}>
      <div className={styles.pageHead}>
        <div className={styles.pageTitle}>
          <Title3 as="h1" className={styles.heading}>
            {title}
          </Title3>
          {description && <Body1 className={styles.pageDescription}>{description}</Body1>}
        </div>
        {actions && <div className={styles.actions}>{actions}</div>}
      </div>
      {children}
    </div>
  );
}

/** Card with a heading. `flush` lets a table reach the card edges. */
export function Panel({
  title,
  description,
  actions,
  children,
  flush = false,
  count,
}: {
  title?: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  count?: number;
}) {
  const styles = useStyles();
  return (
    <Card className={styles.panel}>
      {(title || actions) && (
        <div className={styles.panelHead}>
          <div className={styles.panelTitle}>
            {title && (
              <Subtitle2 as="h2" className={styles.heading}>
                {title}
                {count !== undefined && (
                  <>
                    {' '}
                    <Badge appearance="tint" color="informative" size="small">
                      {count}
                    </Badge>
                  </>
                )}
              </Subtitle2>
            )}
            {description && <Caption1 className={styles.muted}>{description}</Caption1>}
          </div>
          {actions && <div className={styles.actions}>{actions}</div>}
        </div>
      )}
      <div className={mergeClasses(styles.panelBody, flush && styles.panelFlush)}>{children}</div>
    </Card>
  );
}

export function ToneBadge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <Badge appearance="tint" color={tone} shape="rounded">
      {children}
    </Badge>
  );
}

export function SeverityBadge({ value }: { value: string }) {
  return <ToneBadge tone={severityTone[value] ?? 'subtle'}>{severityLabel[value] ?? value}</ToneBadge>;
}

export function StatusBadge({ value, labels, tones }: { value: string; labels: Record<string, string>; tones: Record<string, Tone> }) {
  return <ToneBadge tone={tones[value] ?? 'subtle'}>{labels[value] ?? value}</ToneBadge>;
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  const styles = useStyles();
  return (
    <div className={styles.empty}>
      <Text weight="semibold">{title}</Text>
      {hint && <Caption1>{hint}</Caption1>}
    </div>
  );
}

export function ErrorBar({ message, onRetry }: { message: string; onRetry?: () => void }) {
  if (!message) return null;
  return (
    <MessageBar intent="error" role="alert">
      <MessageBarBody>{message}</MessageBarBody>
      {onRetry && (
        <MessageBarActions>
          <Button size="small" onClick={onRetry}>
            Повторить
          </Button>
        </MessageBarActions>
      )}
    </MessageBar>
  );
}

export function Note({ children, intent = 'info' }: { children: ReactNode; intent?: 'info' | 'warning' | 'success' }) {
  return (
    <MessageBar intent={intent}>
      <MessageBarBody>{children}</MessageBarBody>
    </MessageBar>
  );
}

export function Busy({ label = 'Загрузка…' }: { label?: string }) {
  const styles = useStyles();
  return (
    <div className={styles.empty}>
      <Spinner size="small" label={label} />
    </div>
  );
}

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
}

/** Narrowest table that still reads well: fixed columns keep their size, every flexible one gets room for a few words. */
function readableWidth<T>(columns: Column<T>[]): number {
  return columns.reduce((sum, column) => sum + (column.width?.endsWith('px') ? parseInt(column.width, 10) : 160), 0);
}

/** Sortable, paged table. Rows that open a detail are reachable by keyboard. */
export function DataTable<T>({ label, columns, rows, rowKey, onOpen, empty, pageSize = 25, total, offset = 0, onOffset, loading }: DataTableProps<T>) {
  const styles = useStyles();
  const [sort, setSort] = useState<{ key: string; descending: boolean } | null>(null);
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

  if (loading && !rows.length) return <Busy />;
  if (!rows.length) return <>{empty ?? <EmptyState title="Записей нет" />}</>;
  return (
    <>
      <div className={styles.tableWrap}>
        {/* On a narrow screen the table keeps readable columns and scrolls sideways inside its panel. */}
        <Table size="small" aria-label={label} sortable style={{ minWidth: `${readableWidth(columns)}px` }}>
          <TableHeader>
            <TableRow>
              {columns.map((column) => (
                <TableHeaderCell
                  key={column.key}
                  style={column.width ? { width: column.width } : undefined}
                  sortable={Boolean(column.sort)}
                  sortDirection={sort?.key === column.key ? (sort.descending ? 'descending' : 'ascending') : undefined}
                  onClick={
                    column.sort
                      ? () => {
                          setPage(0);
                          setSort((now) => (now?.key === column.key ? { key: column.key, descending: !now.descending } : { key: column.key, descending: false }));
                        }
                      : undefined
                  }
                >
                  {column.title}
                </TableHeaderCell>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.map((row) => (
              <TableRow
                key={rowKey(row)}
                className={onOpen ? styles.clickable : undefined}
                tabIndex={onOpen ? 0 : undefined}
                onClick={onOpen ? () => onOpen(row) : undefined}
                onKeyDown={
                  onOpen
                    ? (event) => {
                        if (event.key === 'Enter' && event.target === event.currentTarget) onOpen(row);
                      }
                    : undefined
                }
              >
                {columns.map((column) => (
                  <TableCell key={column.key}>{column.render(row)}</TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {count > visible.length && (
        <div className={styles.pager}>
          <Caption1>
            {first + 1}–{first + visible.length} из {count}
          </Caption1>
          <Tooltip content="Предыдущая страница" relationship="label">
            <Button
              appearance="subtle"
              size="small"
              icon={<ChevronLeft20Regular />}
              disabled={first === 0}
              onClick={() => (server ? onOffset!(Math.max(0, offset - pageSize)) : setPage(current - 1))}
            />
          </Tooltip>
          <Tooltip content="Следующая страница" relationship="label">
            <Button
              appearance="subtle"
              size="small"
              icon={<ChevronRight20Regular />}
              disabled={first + visible.length >= count}
              onClick={() => (server ? onOffset!(offset + pageSize) : setPage(current + 1))}
            />
          </Tooltip>
        </div>
      )}
    </>
  );
}

/** Two-line cell: main text and a quieter second line. */
export function Cell({ primary, secondary, mono = false }: { primary: ReactNode; secondary?: ReactNode; mono?: boolean }) {
  const styles = useStyles();
  return (
    <div>
      <Text weight="semibold" className={mono ? styles.mono : undefined}>
        {primary}
      </Text>
      {secondary !== undefined && secondary !== '' && (
        <div>
          <Caption1 className={styles.muted}>{secondary}</Caption1>
        </div>
      )}
    </div>
  );
}

export function KeyValues({ items }: { items: Array<[string, ReactNode]> }) {
  const styles = useStyles();
  return (
    <dl className={styles.keyValues}>
      {items.map(([key, value]) => (
        <div key={key} style={{ display: 'contents' }}>
          <dt className={styles.key}>{key}</dt>
          <dd className={styles.value}>{value === '' || value === null || value === undefined ? '—' : value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Detail panel that slides in from the right and keeps the list behind it. */
export function SideSheet({
  title,
  onClose,
  children,
  footer,
  size = 'medium',
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  size?: 'medium' | 'large';
}) {
  return (
    <OverlayDrawer open position="end" size={size} onOpenChange={(_, data) => !data.open && onClose()}>
      <DrawerHeader>
        <DrawerHeaderTitle action={<Button appearance="subtle" aria-label="Закрыть" icon={<Dismiss24Regular />} onClick={onClose} />}>{title}</DrawerHeaderTitle>
      </DrawerHeader>
      <DrawerBody>{children}</DrawerBody>
      {footer && <DrawerFooter>{footer}</DrawerFooter>}
    </OverlayDrawer>
  );
}

/** Dialog for a short form or a confirmation. `onSubmit` turns the body into a form. */
export function Modal({
  title,
  onClose,
  children,
  actions,
  onSubmit,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  actions?: ReactNode;
  onSubmit?: (form: HTMLFormElement) => void;
}) {
  const body = (
    <DialogBody>
      <DialogTitle
        action={<Button appearance="subtle" aria-label="Закрыть" icon={<Dismiss24Regular />} onClick={onClose} />}
      >
        {title}
      </DialogTitle>
      <DialogContent>{children}</DialogContent>
      <DialogActions>
        {actions}
        <Button appearance="secondary" onClick={onClose}>
          Отмена
        </Button>
      </DialogActions>
    </DialogBody>
  );
  return (
    <Dialog open onOpenChange={(_, data) => !data.open && onClose()}>
      <DialogSurface>
        {onSubmit ? (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              onSubmit(event.currentTarget);
            }}
          >
            {body}
          </form>
        ) : (
          body
        )}
      </DialogSurface>
    </Dialog>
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
        <Button appearance="primary" disabled={busy} onClick={onConfirm}>
          {confirmLabel}
        </Button>
      }
    >
      {children}
    </Modal>
  );
}

export function CopyButton({ value, label = 'Копировать' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      size="small"
      icon={<Copy20Regular />}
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
      {copied ? 'Скопировано' : label}
    </Button>
  );
}

export function StatCard({ title, value, hint, icon }: { title: string; value: ReactNode; hint?: string; icon?: ReactNode }) {
  const styles = useStyles();
  return (
    <Card className={styles.stat}>
      <div className={styles.statTop}>
        <Caption1>{title}</Caption1>
        {icon}
      </div>
      <span className={styles.statValue}>{value}</span>
      {hint && <Caption1 className={styles.muted}>{hint}</Caption1>}
    </Card>
  );
}

export function Timeline({ items }: { items: Array<{ key: string; title: ReactNode; meta: ReactNode; body?: ReactNode }> }) {
  const styles = useStyles();
  return (
    <ol className={styles.timeline}>
      {items.map((item) => (
        <li key={item.key} className={styles.timelineItem}>
          <Text weight="semibold">{item.title}</Text>
          <Caption1 className={styles.muted}>{item.meta}</Caption1>
          {item.body}
        </li>
      ))}
    </ol>
  );
}

export function SectionTitle({ children }: { children: ReactNode }) {
  const styles = useStyles();
  return (
    <Subtitle2 as="h3" className={styles.sectionTitle}>
      {children}
    </Subtitle2>
  );
}

/** Layout helpers that only carry spacing. */
export function Stack({ children }: { children: ReactNode }) {
  return <div className={useStyles().stack}>{children}</div>;
}
export function Filters({ children }: { children: ReactNode }) {
  return <div className={useStyles().filters}>{children}</div>;
}
/**
 * File field of a form. The native input stays in the form (name, required, label) but is drawn as a Fluent button
 * with the chosen file name next to it, in the console language.
 */
export function FileField({
  label,
  name,
  hint,
  accept,
  required = false,
  onSelect,
}: {
  label: string;
  name: string;
  hint?: string;
  accept?: string;
  required?: boolean;
  onSelect?: (file: File | null) => void;
}) {
  const styles = useStyles();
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
        <div className={styles.filePicker}>
          <input
            {...control}
            ref={input}
            className={styles.fileInput}
            type="file"
            name={name}
            accept={accept}
            required={required}
            tabIndex={-1}
            onChange={(event) => {
              const file = event.target.files?.[0] ?? null;
              setChosen(file?.name ?? '');
              onSelect?.(file);
            }}
          />
          <Button icon={<Attach20Regular />} onClick={() => input.current?.click()}>
            Выбрать файл
          </Button>
          <Caption1 className={mergeClasses(styles.fileName, !chosen && styles.muted)}>{chosen || 'Файл не выбран'}</Caption1>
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
    <svg role="img" aria-label={label} viewBox={`0 0 ${side} ${side}`} width={size} height={size} shapeRendering="crispEdges" style={{ backgroundColor: '#ffffff', borderRadius: '4px', flexShrink: 0 }}>
      <path d={path} fill="#000000" />
    </svg>
  );
}
/** Search field of a list. Its size never depends on focus, so the table below stays where the pointer is. */
export function Search({ value, onChange, placeholder }: { value: string; onChange: (value: string) => void; placeholder: string }) {
  return (
    <SearchBox
      className={useStyles().search}
      aria-label="Поиск"
      placeholder={placeholder}
      value={value}
      onChange={(_, data) => onChange(data.value)}
      dismiss={{ 'aria-label': 'Очистить поиск' }}
    />
  );
}
export function FormGrid({ children }: { children: ReactNode }) {
  return <div className={useStyles().formGrid}>{children}</div>;
}
export function Actions({ children }: { children: ReactNode }) {
  return <div className={useStyles().actions}>{children}</div>;
}
export function Mono({ children }: { children: ReactNode }) {
  return <span className={useStyles().mono}>{children}</span>;
}
export function Muted({ children }: { children: ReactNode }) {
  return <Caption1 className={useStyles().muted}>{children}</Caption1>;
}
export function Json({ value }: { value: unknown }) {
  return <pre className={useStyles().json}>{JSON.stringify(value, null, 2)}</pre>;
}
export function Secret({ children }: { children: ReactNode }) {
  return <code className={useStyles().secret}>{children}</code>;
}
export const useFormStyles = () => useStyles().form;
