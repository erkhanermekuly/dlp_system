import { useLayoutEffect, useRef, useState } from 'react';
import { useApp } from '../components/app-context';
import { Icon } from '../components/icons';
import { Actions, Button, Cell, Checkbox, DataTable, FileField, FormGrid, KeyValues, Muted, Note, SectionTitle, Select, Stack, useFormStyles, type Column } from '../components/ui';
import { api, ApiError, downloadBlob, withRequestDeadline, type Row } from '../services/api';
import { locale, tr } from '../services/i18n';
import { classifierLabel, unreadReasonLabel } from '../services/labels';

const fileLimit = 50;
// Each of the 50 inspections may take 15 seconds. Match the proxy's 15-minute corpus timeout.
const requestMilliseconds = 15 * 60_000;
const percentage = new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 2 });

type Document = { position: number; file: File; expectedMatch?: boolean; scan: boolean };

interface Quality {
  labeled: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  inconclusive: number;
  recall_percent: number | null;
  false_positive_percent: number | null;
}

interface ResultItem {
  filename: string;
  matched: boolean;
  status: string;
  reason?: string;
  classifications: Array<{ id: string; count: number }>;
  expected_match?: boolean;
  inconclusive?: boolean;
  scan?: boolean;
  ocr?: boolean;
  partial?: boolean;
  published_matched?: boolean;
  published_evaluation?: string;
  published_inconclusive?: boolean;
}

interface Report {
  documents: number;
  matched: number;
  unread: number;
  inconclusive?: number;
  note: string;
  items: ResultItem[];
  quality?: Quality;
  scan_quality?: { total: number; read: number; unread: number; read_percent: number | null };
  comparison?: { version: number; matched: number; quality: Quality; gained_matches: number; lost_matches: number };
}

type Metric = [string, string | number];

function percent(value: number | null) {
  return value === null ? tr("Нет данных") : percentage.format(value / 100);
}

function qualityRows(quality: Quality): Metric[] {
  return [
    [tr("Размечено документов"), quality.labeled],
    [tr("Верные совпадения"), quality.true_positives],
    [tr("Верные несовпадения"), quality.true_negatives],
    [tr("Ложные срабатывания"), quality.false_positives],
    [tr("Пропуски"), quality.false_negatives],
    [tr("Неопределённые результаты"), quality.inconclusive],
    [tr("Полнота обнаружения"), percent(quality.recall_percent)],
    [tr("Доля ложных срабатываний"), percent(quality.false_positive_percent)],
  ];
}

function metricSections({ quality, scan_quality: scans, comparison }: Report) {
  const sections: { title: string; items: Metric[] }[] = [];
  if (quality) sections.push({ title: tr("Качество правила"), items: qualityRows(quality) });
  if (comparison) {
    sections.push({ title: tr("Действующая версия {0}", comparison.version), items: [
      [tr("Совпадения действующей версии"), comparison.matched],
      [tr("Появившиеся совпадения"), comparison.gained_matches],
      [tr("Исчезнувшие совпадения"), comparison.lost_matches],
      ...qualityRows(comparison.quality),
    ] });
  }
  if (scans) {
    sections.push({ title: tr("Чтение сканов"), items: [
      [tr("Отмечено сканов"), scans.total],
      [tr("Полностью прочитано с OCR"), scans.read],
      [tr("Без полного чтения с OCR"), scans.unread],
      [tr("Доля прочитанных сканов"), percent(scans.read_percent)],
    ] });
  }
  return sections;
}

function expectation(expected?: boolean) {
  if (expected === undefined) return tr("Без разметки");
  return expected ? tr("Ожидается совпадение") : tr("Ожидается отсутствие совпадения");
}

function decision(matched: boolean | undefined, expected: boolean | undefined, inconclusive: boolean | undefined) {
  if (inconclusive) return tr("Результат не определён");
  if (matched === undefined) return tr("Нет данных");
  if (matched) return expected === false ? tr("Ложное срабатывание") : tr("Совпадение");
  return expected === true ? tr("Пропуск") : tr("Нет совпадения");
}

function publishedDecision(item: ResultItem) {
  return decision(item.published_matched, item.expected_match, item.published_inconclusive ?? item.published_evaluation === 'timeout');
}

function readingValues(item: ResultItem) {
  const status = item.partial ? tr("Прочитан частично") : item.status === 'inspected' ? tr("Прочитан") : tr("Не прочитан");
  const reason = item.reason ? unreadReasonLabel[item.reason] ?? '' : '';
  const ocr = item.ocr ? tr("Текст распознан OCR") : item.scan ? tr("OCR не подтверждён") : '';
  const classifications = item.classifications.map(({ id, count }) => `${classifierLabel[id] ?? id}: ${count}`).join(', ');
  return { status, reason, ocr, classifications };
}

function reading(item: ResultItem) {
  const { status, reason, ocr, classifications } = readingValues(item);
  return <Cell primary={status} secondary={[reason, ocr, classifications].filter(Boolean).join(' · ')} plain />;
}

function csvCell(value: string | number) {
  if (typeof value === 'number') return String(value);
  // Spreadsheet applications may treat a filename or a policy name as a formula, even after whitespace.
  const formulaLike = /^[\t\r\n]|^[\s\u0000-\u001f]*[=+@\-＝＋＠－]/u.test(value);
  const text = formulaLike ? "'" + value : value;
  return /^\s|[",;\t\r\n]/u.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function downloadCorpus(report: Report, policyName: string, checkedAt: Date) {
  const timestamp = checkedAt.toISOString();
  const header = [
    tr("Раздел"), tr("Показатель"), tr("Значение"), tr("Номер"), tr("Документ"), tr("Ожидаемый результат"),
    tr("Правило из формы"), tr("Действующее правило"), tr("Чтение документа"), tr("Причина"), tr("Скан"), tr("OCR"), tr("Классификаторы"),
  ];
  const summary: Metric[] = [
    [tr("Политика"), policyName],
    [tr("Время проверки"), timestamp],
    [tr("Документы"), report.documents],
    [tr("Совпадения"), report.matched],
    [tr("Не прочитано"), report.unread],
    [tr("Неопределённые результаты"), report.inconclusive ?? 0],
  ];
  const metrics = [{ title: tr("Сводка"), items: summary }, ...metricSections(report)];
  const emptyDocument = Array<string>(header.length - 3).fill('');
  const rows: (string | number)[][] = [header];
  for (const { title, items } of metrics) {
    for (const [label, value] of items) rows.push([title, label, value, ...emptyDocument]);
  }
  for (const [index, item] of report.items.entries()) {
    const { status, reason, ocr, classifications } = readingValues(item);
    rows.push([
      tr("Результаты по документам"), '', '', index + 1, item.filename, expectation(item.expected_match),
      decision(item.matched, item.expected_match, item.inconclusive), report.comparison ? publishedDecision(item) : '',
      status, reason, item.scan ? tr("Да") : tr("Нет"), ocr, classifications,
    ]);
  }
  const csv = rows.map((row) => row.map(csvCell).join(',')).join('\r\n');
  downloadBlob(new Blob(['\uFEFF', csv, '\r\n'], { type: 'text/csv;charset=utf-8' }), `dlp-policy-corpus-${timestamp.replaceAll(':', '-')}.csv`);
}

function CorpusReport({ report, policyName, checkedAt }: { report: Report; policyName: string; checkedAt: Date }) {
  const rows = report.items.map((item, position) => ({ ...item, position }));
  const columns: Column<(typeof rows)[number]>[] = [
    { key: 'file', title: tr("Документ"), render: (item) => <Cell primary={item.filename} plain /> },
    { key: 'expected', title: tr("Ожидаемый результат"), render: (item) => expectation(item.expected_match) },
    { key: 'draft', title: tr("Правило из формы"), render: (item) => decision(item.matched, item.expected_match, item.inconclusive) },
  ];
  if (report.comparison) {
    columns.push({ key: 'published', title: tr("Действующее правило"), render: publishedDecision });
  }
  columns.push({ key: 'reading', title: tr("Чтение документа"), render: reading });

  return (
    <Stack>
      <Note intent={report.matched || report.unread || report.inconclusive ? 'warning' : 'info'} title={tr("Совпало {0} из {1}", report.matched, report.documents)}>
        {report.unread > 0 && <div>{tr("Не прочитано: {0}", report.unread)}</div>}
        {Boolean(report.inconclusive) && <div>{tr("Неопределённые результаты: {0}", report.inconclusive)}</div>}
        {report.note && <div>{tr(report.note)}</div>}
      </Note>
      <FormGrid>
        {metricSections(report).map(({ title, items }) => (
          <Stack key={title}>
            <SectionTitle>{title}</SectionTitle>
            <KeyValues items={items} />
          </Stack>
        ))}
      </FormGrid>
      <Actions>
        <SectionTitle>{tr("Результаты по документам")}</SectionTitle>
        <Button icon={<Icon name="download" />} onClick={() => downloadCorpus(report, policyName, checkedAt)}>{tr("Скачать CSV")}</Button>
      </Actions>
      <DataTable label={tr("Результаты по документам")} rows={rows} rowKey={(item) => String(item.position)} columns={columns} />
    </Stack>
  );
}

export function PolicyCorpusTest({ policy, policyId, disabled }: { policy: Row; policyId?: string; disabled: boolean }) {
  const { notify } = useApp();
  const form = useFormStyles();
  const [documents, setDocuments] = useState<Document[]>([]);
  const [tooMany, setTooMany] = useState(false);
  const [report, setReport] = useState<{ result: Report; checkedAt: Date } | null>(null);
  const [pending, setPending] = useState(false);
  const currentRequest = useRef<AbortController | null>(null);

  const invalidate = () => {
    currentRequest.current?.abort();
    currentRequest.current = null;
    setReport(null);
    setPending(false);
  };

  useLayoutEffect(() => {
    invalidate();
    return () => currentRequest.current?.abort();
  }, [policy, policyId]);

  const updateDocument = (position: number, changes: Partial<Pick<Document, 'expectedMatch' | 'scan'>>) => {
    invalidate();
    setDocuments((current) => current.map((document) => document.position === position ? { ...document, ...changes } : document));
  };

  const test = async () => {
    if (disabled || !documents.length || currentRequest.current) return;
    const owner = new AbortController();
    currentRequest.current = owner;
    setReport(null);
    setPending(true);
    const data = new FormData();
    data.set('policy', JSON.stringify(policy));
    if (policyId) data.set('policy_id', policyId);
    for (const document of documents) data.append('files', document.file);
    data.set('expectations', JSON.stringify(documents.map(({ expectedMatch, scan }) => ({ match: expectedMatch, scan: scan || undefined }))));
    try {
      const answer = await withRequestDeadline(
        (signal) => api<Report>('/policies/corpus-test', 'POST', data, { signal }),
        requestMilliseconds,
        owner.signal,
      );
      if (!owner.signal.aborted) setReport({ result: answer, checkedAt: new Date() });
    } catch (problem) {
      if (!owner.signal.aborted) {
        const message = problem instanceof DOMException && problem.name === 'TimeoutError'
          ? tr("Проверка не уложилась во время")
          : problem instanceof ApiError ? problem.message : tr("Не удалось выполнить запрос");
        notify(message, 'error');
      }
    } finally {
      if (currentRequest.current === owner && !owner.signal.aborted) {
        currentRequest.current = null;
        setPending(false);
      }
    }
  };

  const columns: Column<Document>[] = [
    { key: 'file', title: tr("Документ"), render: (document) => <Cell primary={document.file.name} plain /> },
    {
      key: 'expected', title: tr("Ожидаемый результат"),
      render: (document) => (
        <Select
          aria-label={tr("Ожидаемый результат для файла {1}: {0}", document.file.name, document.position + 1)}
          value={document.expectedMatch === undefined ? '' : String(document.expectedMatch)}
          onChange={(_, { value }) => updateDocument(document.position, { expectedMatch: value === '' ? undefined : value === 'true' })}
        >
          <option value="">{expectation()}</option>
          <option value="true">{expectation(true)}</option>
          <option value="false">{expectation(false)}</option>
        </Select>
      ),
    },
    {
      key: 'scan', title: tr("Скан"), width: '96px',
      render: (document) => (
        <Checkbox
          {...{ 'aria-label': tr("Скан для файла {1}: {0}", document.file.name, document.position + 1) }}
          checked={document.scan}
          onChange={(_, { checked }) => updateDocument(document.position, { scan: checked })}
        />
      ),
    },
  ];

  return (
    <>
      <SectionTitle>{tr("Тест на контрольном наборе документов")}</SectionTitle>
      <Muted>{tr("Загрузите до 50 документов. Укажите ожидаемый результат для оценки качества и отметьте сканы для проверки OCR. Документы не сохраняются.")}</Muted>
      <form className={form} onSubmit={(event) => { event.preventDefault(); void test(); }}>
        <div onChange={(event) => {
          const input = event.target;
          if (!(input instanceof HTMLInputElement) || input.type !== 'file') return;
          invalidate();
          const files = input.files;
          const overLimit = (files?.length ?? 0) > fileLimit;
          setTooMany(overLimit);
          setDocuments(files && !overLimit ? Array.from(files, (file, position) => ({ file, position, scan: false })) : []);
        }}>
          <FileField label={tr("Документы")} name="files" multiple required />
        </div>
        {tooMany && <Note intent="error">{tr("Не больше 50 документов за один тест")}</Note>}
        {documents.length > 0 && <DataTable label={tr("Разметка документов")} rows={documents} rowKey={(document) => String(document.position)} columns={columns} pageSize={fileLimit} />}
        <div>
          <Button type="submit" loading={pending} disabled={disabled || pending || !documents.length}>
            {tr("Проверить на наборе")}
          </Button>
        </div>
      </form>
      {report && <CorpusReport report={report.result} policyName={String(policy.name ?? '')} checkedAt={report.checkedAt} />}
    </>
  );
}
