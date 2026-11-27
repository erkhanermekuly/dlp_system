import { useEffect, useState } from 'react';
import { api, formValues, query, type Row } from '../services/api';
import { useDebounced, useLoader } from '../services/hooks';
import { classifierLabel, formatBytes, formatDateTime, type Tone } from '../services/labels';
import { useApp } from '../components/app-context';
import {
  Actions,
  Button,
  Cell,
  DataTable,
  EmptyState,
  ErrorBar,
  Field,
  Filters,
  KeyValues,
  Modal,
  Mono,
  Note,
  Page,
  Panel,
  RefreshButton,
  Search,
  Select,
  Stack,
  Textarea,
  ToneBadge,
  ViewCards,
  type Column,
} from '../components/ui';
import { tr } from '../services/i18n';

const PAGE = 50;

const statusLabel: Record<string, string> = {
  pending: tr("Ждёт решения"),
  approved: tr("Разрешено"),
  expired: tr("Срок разрешения истёк"),
  rejected: tr("Отклонено"),
  revoked: tr("Разрешение отозвано"),
};
const statusTone: Record<string, Tone> = { pending: 'warning', approved: 'success', expired: 'subtle', rejected: 'danger', revoked: 'subtle' };

/** How long an approval lasts, in hours. */
const terms: Array<[number, string]> = [
  [1, tr("1 час")],
  [8, tr("8 часов")],
  [24, tr("Сутки")],
  [168, tr("Неделя")],
];

/**
 * PL-04 for the browser: a rule in the mode «approval» holds a file or a text, and the person asks for it from the
 * window that says so. Here the security officer sees who asks, for what and why, and approves it for a time or
 * rejects it. The content itself never comes here: it is named by its hash, and by what the detectors found in it.
 */
export function ApprovalsPage() {
  const { can, notify, refreshCounters } = useApp();
  const [view, setView] = useState('pending');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [decide, setDecide] = useState<{ request: Row; decision: 'approved' | 'rejected' } | null>(null);
  const [busy, setBusy] = useState(false);
  const q = useDebounced(search);
  useEffect(() => setOffset(0), [q, view]);
  const list = useLoader<Row>(() => api('/web-approvals' + query({ view, q, offset, limit: PAGE })), [view, q, offset], 15);
  const counts: Row = list.data?.counts ?? {};
  const act = async (work: () => Promise<unknown>, done: string, close?: () => void) => {
    setBusy(true);
    try {
      await work();
      notify(done, 'success');
      close?.();
      await list.reload();
      refreshCounters();
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const what = (request: Row) => (request.kind === 'text' ? tr("Текст · {0}", request.name) : request.name);
  // «kz_iin: 2, payment_card: 1» as the console says it.
  const found = (findings: string) =>
    findings
      .split(', ')
      .filter(Boolean)
      .map((entry) => {
        const [id, count] = entry.split(': ');
        const name = classifierLabel[id] ?? id;
        return count && count !== '1' ? `${name} × ${count}` : name;
      })
      .join('; ');
  const columns: Column<Row>[] = [
    {
      key: 'what',
      title: tr("Что отправляют"),
      render: (r) => <Cell primary={what(r)} secondary={[tr("на {0}", r.site), r.kind === 'file' ? formatBytes(r.size) : '', found(r.findings)].filter(Boolean).join(' · ')} />,
    },
    { key: 'who', title: tr("Кто просит"), render: (r) => <Cell primary={r.username || '—'} secondary={[r.hostname, r.department].filter(Boolean).join(' · ')} />, width: '190px' },
    { key: 'why', title: tr("Зачем"), render: (r) => <Cell plain primary={r.justification || '—'} secondary={tr("{0} · правило: {1}", formatDateTime(r.created_at, true), r.policies || '—')} /> },
    {
      key: 'status',
      title: tr("Решение"),
      width: '220px',
      render: (r) => (
        <Cell
          plain
          primary={<ToneBadge tone={statusTone[r.status] ?? 'subtle'}>{statusLabel[r.status] ?? r.status}</ToneBadge>}
          secondary={
            r.status === 'pending'
              ? ''
              : r.status === 'approved'
                ? tr("{0} · до {1}{2}", r.decided_by, formatDateTime(r.valid_until, true), r.uses ? tr(" · отправлено: {0}", r.uses) : '')
                : `${r.decided_by}: ${r.comment}`
          }
        />
      ),
    },
    {
      key: 'actions',
      title: '',
      width: '210px',
      render: (r) =>
        can('investigate') && (
          <Actions>
            {r.status === 'pending' && (
              <>
                <Button size="small" appearance="primary" disabled={busy} onClick={() => setDecide({ request: r, decision: 'approved' })}>
                  {tr("Разрешить…")}
                </Button>
                <Button size="small" disabled={busy} onClick={() => setDecide({ request: r, decision: 'rejected' })}>
                  {tr("Отклонить…")}
                </Button>
              </>
            )}
            {r.status === 'approved' && (
              <Button size="small" disabled={busy} onClick={() => void act(() => api('/web-approvals/' + r.id + '/revoke', 'POST'), tr("Разрешение отозвано"))}>
                {tr("Отозвать")}
              </Button>
            )}
          </Actions>
        ),
    },
  ];
  return (
    <Page
      title={tr("Согласования отправки")}
      description={tr("Запросы сотрудников на отправку через браузер того, что задержала политика: разрешить на срок или отклонить.")}
      actions={<RefreshButton onClick={list.reload} />}
    >
      <ErrorBar message={list.error} onRetry={list.reload} />
      <ViewCards
        label={tr("Вид запросов")}
        value={view}
        onChange={setView}
        options={[
          { value: 'pending', label: tr("Ждут решения"), count: counts.pending, hint: tr("Человек ждёт ответа") },
          { value: 'approved', label: tr("Разрешены"), count: counts.approved, hint: tr("На срок, с основанием") },
          { value: 'rejected', label: tr("Отклонены"), count: counts.rejected, hint: tr("И отозванные разрешения") },
          { value: 'all', label: tr("Все"), count: counts.all, hint: tr("Вся история запросов") },
        ]}
      />
      <Panel
        flush
        lead={
          <Filters>
            <Search placeholder={tr("Файл, сайт, пользователь, компьютер или номер DLP-…")} value={search} onChange={setSearch} />
          </Filters>
        }
      >
        <DataTable
          label={tr("Запросы на отправку")}
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          pageSize={PAGE}
          total={list.data?.total}
          offset={offset}
          onOffset={setOffset}
          empty={
            <EmptyState
              title={counts.all ? tr("В этом виде запросов нет") : tr("Запросов пока нет")}
              hint={counts.all ? '' : tr("Запрос появится, когда политика канала «Веб и облака» в режиме Approval задержит файл или текст, а человек попросит разрешения в окне браузера.")}
            />
          }
        />
      </Panel>
      {decide && (
        <Modal
          title={decide.decision === 'approved' ? tr("Разрешить отправку") : tr("Отклонить запрос")}
          onClose={() => setDecide(null)}
          onSubmit={(target) => {
            const values = formValues(target);
            void act(
              () => api('/web-approvals/' + decide.request.id + '/decision', 'POST', { decision: decide.decision, comment: values.comment, hours: decide.decision === 'approved' ? Number(values.hours) : undefined }),
              decide.decision === 'approved' ? tr("Разрешено: человек получит уведомление и сможет повторить отправку") : tr("Запрос отклонён: человек получит уведомление с причиной"),
              () => setDecide(null),
            );
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {decide.decision === 'approved' ? tr("Разрешить") : tr("Отклонить")}
            </Button>
          }
        >
          <Stack>
            <KeyValues
              items={[
                [tr("Что"), what(decide.request)],
                [tr("Куда"), decide.request.site],
                [tr("Кто"), `${decide.request.username || '—'} · ${decide.request.hostname}`],
                [tr("Найдено"), found(decide.request.findings) || '—'],
                [tr("Правило"), decide.request.policies || '—'],
                [tr("Зачем"), decide.request.justification || '—'],
                [tr("Номер"), <Mono key="reference">{decide.request.reference}</Mono>],
              ]}
            />
            {decide.decision === 'approved' && (
              <>
                <Note intent="warning">{tr("Разрешение действует для этого содержимого на этом сайте с этого компьютера до конца срока. Само содержимое на сервер не передаётся: вы решаете по тому, что найдено, и по объяснению человека.")}</Note>
                <Field label={tr("Срок разрешения")} required>
                  <Select name="hours" defaultValue="24" required>
                    {terms.map(([hours, label]) => (
                      <option key={hours} value={String(hours)}>
                        {label}
                      </option>
                    ))}
                  </Select>
                </Field>
              </>
            )}
            <Field label={decide.decision === 'approved' ? tr("Основание") : tr("Причина отказа")} required hint={decide.decision === 'rejected' ? tr("Человек увидит её в уведомлении.") : undefined}>
              <Textarea name="comment" required minLength={3} maxLength={500} resize="vertical" />
            </Field>
          </Stack>
        </Modal>
      )}
    </Page>
  );
}
