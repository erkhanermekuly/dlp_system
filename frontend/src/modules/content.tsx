import { tr } from '../services/i18n';
import { useState } from 'react';
import { DatabaseOutlined, FileProtectOutlined, PlusOutlined } from '@ant-design/icons';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime, formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Button,
  Cell,
  Confirm,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  FileField,
  FormGrid,
  Input,
  Modal,
  Muted,
  Note,
  Page,
  Panel,
  ProgressBar,
  Select,
  Stack,
  Text,
  Textarea,
  ToneBadge,
  type Column,
} from '../components/ui';

/** The kinds of a column of an export: each is normalised as the agent and the server normalise it. */
export const columnTypeLabel: Record<string, string> = {
  iin: tr("ИИН (12 цифр)"),
  text: tr("Слова: фамилия, имя, ФИО (до трёх слов)"),
  phone: tr("Телефон"),
  email: tr("Электронная почта"),
  number: tr("Номер: студенческий билет, договор (4–20 цифр)"),
  skip: tr("Не загружать"),
};

// ---------------------------------------------------------------------------- the hashing, as the server's

const words = (text: string) =>
  text
    .toLowerCase()
    .replaceAll(String.fromCharCode(0x451), String.fromCharCode(0x435)) // ё → е, as the server and the agent normalise
    .split(/[^\p{L}\p{Nd}]+/u)
    .filter(Boolean);

/** The form of a value that is hashed, or "" when it is not of the kind (server/internal/core/contentsets.go EDMNormalize). */
export function normalize(kind: string, value: string): string {
  const digits = value.replace(/[^0-9]/g, '');
  switch (kind) {
    case 'iin':
      return digits.length === 12 ? digits : '';
    case 'phone':
      return digits.length >= 10 ? digits.slice(-10) : '';
    case 'number':
      return digits.length >= 4 && digits.length <= 20 ? digits : '';
    case 'email': {
      const email = value.trim().toLowerCase();
      return email.includes('@') ? email : '';
    }
    case 'text': {
      const list = words(value);
      return list.length >= 1 && list.length <= 3 ? list.join(' ') : '';
    }
  }
  return '';
}

async function keyedHash(key: CryptoKey, kind: string, normalized: string): Promise<string> {
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(kind + ':' + normalized)));
  return Array.from(mac.slice(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------- reading a CSV in the browser

/** The text of a CSV file: UTF-8, or Windows-1251 as Excel saves it in Russian Windows. */
async function readText(file: File): Promise<string> {
  const bytes = await file.arrayBuffer();
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  } catch {
    return new TextDecoder('windows-1251').decode(bytes);
  }
}

function parseCsv(text: string): string[][] {
  const first = text.split(/\r?\n/, 1)[0] ?? '';
  const delimiter = [';', '\t', ','].sort((a, b) => first.split(b).length - first.split(a).length)[0];
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"' && cell === '') quoted = true;
    else if (c === delimiter) {
      row.push(cell);
      cell = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell);
      cell = '';
      if (row.some((value) => value.trim() !== '')) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((value) => value.trim() !== '')) rows.push(row);
  return rows;
}

/** A first guess of the kind of a column by its heading and its values. */
function guessType(heading: string, values: string[]): string {
  const h = heading.toLowerCase();
  if (/иин|жсн|iin/.test(h)) return 'iin';
  if (/тел|phone|моб/.test(h)) return 'phone';
  if (/mail|почт/.test(h)) return 'email';
  if (/фамил|имя|отчест|фио|name|аты|тегі/.test(h)) return 'text';
  const sample = values.filter(Boolean).slice(0, 50);
  if (sample.length && sample.every((v) => normalize('iin', v))) return 'iin';
  if (sample.length && sample.every((v) => v.includes('@'))) return 'email';
  if (sample.length && sample.every((v) => normalize('phone', v))) return 'phone';
  return sample.length && sample.every((v) => normalize('text', v)) ? 'text' : 'skip';
}

// ---------------------------------------------------------------------------- dialogs

function ReferenceDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  return (
    <Modal
      title={tr("Эталонный документ")}
      onClose={onClose}
      onSubmit={async (form) => {
        setBusy(true);
        setError('');
        try {
          await api('/content-sets/fingerprints', 'POST', new FormData(form));
          onDone();
        } catch (problem) {
          setError((problem as Error).message);
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          {busy ? tr("Документ читается…") : tr("Добавить")}
        </Button>
      }
    >
      <Stack>
        <Muted>
          
          {tr("Агенты будут узнавать копии этого документа и выдержки из него: в файлах на съёмных носителях, при отправке через браузер, в письмах веб-почты. На сервере хранятся только хеши фрагментов текста — сам документ и его текст не сохраняются.")}
        </Muted>
        <FileField label={tr("Документ")} name="file" required hint={tr("DOCX, PDF, ODT, RTF, TXT, XLSX… до 25 МиБ")} />
        <Field label={tr("Название")} required>
          <Input name="name" required minLength={2} maxLength={200} placeholder={tr("Например: Положение о персональных данных")} />
        </Field>
        <Field label={tr("Описание")}>
          <Textarea name="description" maxLength={2000} />
        </Field>
        <ErrorBar message={error} />
      </Stack>
    </Modal>
  );
}

function ExportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [table, setTable] = useState<string[][] | null>(null);
  const [types, setTypes] = useState<string[]>([]);
  const [minimum, setMinimum] = useState(2);
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState('');
  const heading = table?.[0] ?? [];
  const body = table?.slice(1) ?? [];
  const chosen = types.filter((t) => t !== 'skip').length;
  return (
    <Modal
      title={tr("Выгрузка для точного сравнения (EDM)")}
      onClose={onClose}
      onSubmit={async (form) => {
        if (!table) return;
        setError('');
        try {
          const columns = heading.map((name, i) => ({ name: name.trim() || tr("Столбец {0}", i + 1), type: types[i] })).filter((c) => c.type !== 'skip');
          const indexes = types.map((t, i) => (t === 'skip' ? -1 : i)).filter((i) => i >= 0);
          if (!columns.length) throw new Error(tr("Выберите хотя бы один столбец"));
          const { key } = await api<Row>('/content-sets/edm-key');
          const secret = await crypto.subtle.importKey('raw', Uint8Array.from(atob(key), (c) => c.charCodeAt(0)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
          const rows: string[][] = [];
          setProgress(0);
          for (let start = 0; start < body.length; start += 500) {
            const part = await Promise.all(
              body.slice(start, start + 500).map(async (row) => {
                const cells = await Promise.all(
                  indexes.map(async (i) => {
                    const normalized = normalize(types[i], row[i] ?? '');
                    return normalized ? keyedHash(secret, types[i], normalized) : '';
                  }),
                );
                return cells;
              }),
            );
            rows.push(...part.filter((cells) => cells.some(Boolean)));
            setProgress(Math.min(1, (start + 500) / body.length));
          }
          if (!rows.length) throw new Error(tr("Ни одного значения нужного вида: проверьте виды столбцов"));
          const values = formValues(form);
          await api('/content-sets/edm', 'POST', {
            name: values.name,
            description: values.description,
            columns,
            minimum_fields: Math.max(1, Math.min(minimum, columns.length)),
            rows,
          });
          onDone();
        } catch (problem) {
          setError((problem as Error).message);
          setProgress(null);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={!table || progress !== null || !chosen}>
          {progress !== null ? tr("Значения хешируются…") : tr("Загрузить хеши")}
        </Button>
      }
    >
      <Stack>
        <Muted>
          
          {tr("Выгрузка студентов или сотрудников из учётной системы в CSV (Excel: «Сохранить как → CSV»). Значения хешируются здесь, в браузере, ключом этой установки: на сервер и агентам уходят только хеши. Агент находит строку выгрузки, когда в документе есть сразу несколько её значений — например ИИН и фамилия.")}
        </Muted>
        <FileField
          label={tr("Файл CSV")}
          name="csv"
          accept=".csv,.txt"
          required
          onSelect={async (file) => {
            setError('');
            if (!file) return setTable(null);
            const rows = parseCsv(await readText(file));
            if (rows.length < 2) return setError(tr("В файле нет строк под заголовком"));
            if (rows.length > 300001) return setError(tr("Не больше 300 000 строк"));
            setTable(rows);
            setTypes(rows[0].map((h, i) => guessType(h, rows.slice(1, 200).map((r) => r[i] ?? ''))));
          }}
        />
        {table && (
          <>
            <Text weight="semibold">{tr("Строк:")} {formatNumber(body.length)}{tr(". Что в столбцах:")}</Text>
            <FormGrid>
              {heading.map((name, i) => (
                <Field key={i} label={name || tr("Столбец {0}", i + 1)} hint={body[0]?.[i] ? tr("Например: ") + String(body[0][i]).slice(0, 2) + '…' : undefined}>
                  <Select value={types[i]} onChange={(_, data) => setTypes((now) => now.map((t, j) => (j === i ? data.value : t)))}>
                    {Object.entries(columnTypeLabel).map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </Select>
                </Field>
              ))}
            </FormGrid>
            <Field label={tr("Сколько значений одной строки должно встретиться вместе")} hint={tr("2 — например ИИН и фамилия: одна фамилия сама по себе строку не выдаёт.")}>
              <Input type="number" min={1} max={Math.max(1, chosen)} value={String(minimum)} onChange={(_, data) => setMinimum(Number(data.value) || 1)} />
            </Field>
          </>
        )}
        <Field label={tr("Название")} required>
          <Input name="name" required minLength={2} maxLength={200} placeholder={tr("Например: Студенты 2026/27")} />
        </Field>
        <Field label={tr("Описание")}>
          <Textarea name="description" maxLength={2000} />
        </Field>
        {progress !== null && <ProgressBar value={progress} aria-label={tr("Хеширование значений")} />}
        <ErrorBar message={error} />
      </Stack>
    </Modal>
  );
}

// ---------------------------------------------------------------------------- the page

export function ContentSetsPage() {
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/content-sets'), [], 60);
  const [adding, setAdding] = useState<'' | 'fingerprint' | 'edm'>('');
  const [archiving, setArchiving] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const rows = list.data ?? [];
  const done = (message: string) => {
    setAdding('');
    notify(message, 'success');
    void list.reload();
  };
  const columns = (kind: string): Column<Row>[] => [
    { key: 'name', title: kind === 'fingerprint' ? tr("Документ") : tr("Выгрузка"), render: (s) => <Cell primary={s.name} secondary={s.description} truncate />, sort: (s) => s.name },
    {
      key: 'items',
      title: kind === 'fingerprint' ? tr("Фрагментов") : tr("Строк"),
      render: (s) =>
        kind === 'fingerprint' ? (
          <Cell primary={formatNumber(s.items)} secondary={s.settings?.words ? tr("{0} слов", formatNumber(s.settings.words)) : undefined} />
        ) : (
          <Cell
            primary={formatNumber(s.items)}
            secondary={(s.settings?.columns ?? []).map((c: Row) => c.name).join(', ') + tr(" · вместе от {0}", s.settings?.minimum_fields ?? 1)}
          />
        ),
      width: '220px',
    },
    {
      key: 'used',
      title: tr("Политики"),
      render: (s) => (s.used_by?.length ? <Cell primary={s.used_by.join(', ')} truncate /> : <Muted>{tr("не используется")}</Muted>),
    },
    { key: 'created', title: tr("Добавлен"), render: (s) => <Cell primary={formatDateTime(s.created_at, true)} secondary={s.created_by} />, width: '170px' },
    {
      key: 'status',
      title: '',
      render: (s) =>
        s.status === 'active' ? (
          <Button size="small" onClick={() => setArchiving(s)}>
            
            {tr("Снять с учёта")}
          </Button>
        ) : (
          <ToneBadge tone="subtle">{tr("снят с учёта")}</ToneBadge>
        ),
      width: '150px',
    },
  ];
  const of = (kind: string) => rows.filter((s) => s.kind === kind);
  return (
    <Page
      title={tr("Эталоны и выгрузки")}
      description={tr("Документы, копии и выдержки которых нельзя выносить, и выгрузки студентов и сотрудников для точного сравнения. Хранятся только хеши.")}
      actions={
        <Actions>
          <Button icon={<PlusOutlined />} onClick={() => setAdding('fingerprint')}>
            
            {tr("Эталонный документ")}
          </Button>
          <Button appearance="primary" icon={<PlusOutlined />} onClick={() => setAdding('edm')}>
            
            {tr("Выгрузка EDM")}
          </Button>
        </Actions>
      }
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <Note title={tr("Как это работает")}>
        
        {tr("Добавьте документ или выгрузку, затем создайте политику с условием «Фрагмент эталонного документа» или «Данные из выгрузки» в разделе «Политики». Агенты получат только хеши и будут узнавать документ и строки выгрузки в файлах на флешках, при отправке через браузер и в письмах веб-почты.")}
      </Note>
      <Panel title={tr("Эталонные документы")} count={of('fingerprint').length} flush>
        <DataTable
          label={tr("Эталонные документы")}
          columns={columns('fingerprint')}
          rows={of('fingerprint')}
          rowKey={(s) => s.id}
          loading={list.loading && !list.data}
          empty={<EmptyState icon={<FileProtectOutlined />} title={tr("Эталонных документов нет")} hint={tr("Например: положение о персональных данных, приказ с грифом.")} />}
        />
      </Panel>
      <Panel title={tr("Выгрузки для точного сравнения (EDM)")} count={of('edm').length} flush>
        <DataTable
          label={tr("Выгрузки")}
          columns={columns('edm')}
          rows={of('edm')}
          rowKey={(s) => s.id}
          loading={list.loading && !list.data}
          empty={<EmptyState icon={<DatabaseOutlined />} title={tr("Выгрузок нет")} hint={tr("Список студентов или сотрудников с ИИН, ФИО, телефонами — в CSV.")} />}
        />
      </Panel>
      {adding === 'fingerprint' && <ReferenceDialog onClose={() => setAdding('')} onDone={() => done(tr("Эталонный документ добавлен"))} />}
      {adding === 'edm' && <ExportDialog onClose={() => setAdding('')} onDone={() => done(tr("Выгрузка загружена"))} />}
      {archiving && (
        <Confirm
          title={tr("Снять с учёта?")}
          confirmLabel={tr("Снять с учёта")}
          busy={busy}
          onClose={() => setArchiving(null)}
          onConfirm={async () => {
            setBusy(true);
            try {
              await api(`/content-sets/${archiving.id}/archive`, 'POST');
              notify(tr("Снято с учёта"), 'success');
              setArchiving(null);
              await list.reload();
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          «{archiving.name}{tr("»: хеши удаляются, политики с этим условием перестают срабатывать. Вернуть нельзя — только загрузить заново.")}
        </Confirm>
      )}
    </Page>
  );
}
