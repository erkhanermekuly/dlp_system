import { useState } from 'react';
import { PlusOutlined } from '@ant-design/icons';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Cell, DataTable, EmptyState, ErrorBar, Modal, Muted, Panel, Stack, ToneBadge, type Column, Button, Field, Input, Textarea } from '../components/ui';
import { tr } from '../services/i18n';

/**
 * «Хранение данных → Ограничение обработки» (ТЗ 2.1, DT-05): a person asked to restrict the processing of their data.
 * While the restriction holds, their events and closed incidents are left out of the search, the lists and the
 * exports; the events of their open incidents stay. Nothing is deleted; lifting brings everything back.
 */
export function ProcessingRestrictions() {
  const { notify } = useApp();
  const list = useLoader<Row[]>(() => api('/processing-restrictions'), []);
  const [add, setAdd] = useState(false);
  const [lift, setLift] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const act = async (work: () => Promise<unknown>, done: string, close: () => void) => {
    setBusy(true);
    try {
      await work();
      close();
      await list.reload();
      notify(done, 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const columns: Column<Row>[] = [
    { key: 'account', title: tr("Учётная запись"), render: (r) => <Cell primary={r.account} secondary={r.basis} />, sort: (r) => r.account },
    {
      key: 'state',
      title: tr("Состояние"),
      render: (r) =>
        r.active ? (
          <ToneBadge tone="warning">{tr("действует")}</ToneBadge>
        ) : (
          <Cell primary={<ToneBadge tone="subtle">{tr("снято")}</ToneBadge>} secondary={tr("{0}, {1}: {2}", r.lifted_by, formatDateTime(r.lifted_at, true), r.lift_reason)} />
        ),
      width: '260px',
    },
    { key: 'since', title: tr("Введено"), render: (r) => <Cell primary={r.restricted_by} secondary={formatDateTime(r.restricted_at, true)} />, width: '170px' },
    {
      key: 'actions',
      title: '',
      width: '130px',
      render: (r) =>
        r.active && (
          <Button size="small" onClick={() => setLift(r)}>
            {tr("Снять")}
          </Button>
        ),
    },
  ];
  return (
    <Panel
      flush
      title={tr("Ограничение обработки по запросу человека")}
      description={tr("События и закрытые инциденты человека не показываются в поиске, списках и выгрузках; события его открытых инцидентов остаются. Данные не удаляются.")}
      count={list.data?.filter((r) => r.active).length}
      actions={
        <Button icon={<PlusOutlined />} onClick={() => setAdd(true)}>
          {tr("Ограничить обработку…")}
        </Button>
      }
    >
      <Stack>
        <ErrorBar message={list.error} onRetry={list.reload} />
        <DataTable
          label={tr("Ограничения обработки")}
          columns={columns}
          rows={list.data ?? []}
          rowKey={(row) => row.id}
          loading={list.loading}
          empty={<EmptyState title={tr("Запросов на ограничение обработки не было")} />}
        />
      </Stack>
      {add && (
        <Modal
          title={tr("Ограничить обработку данных")}
          onClose={() => setAdd(false)}
          onSubmit={(target) => void act(() => api('/processing-restrictions', 'POST', formValues(target)), tr("Обработка ограничена"), () => setAdd(false))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {tr("Ограничить")}
            </Button>
          }
        >
          <Stack>
            <Field label={tr("Учётная запись человека")} required hint={tr("Без домена: «KAZUTB\\a.ivanov» и «a.ivanov@kaztbu.edu.kz» — одна учётная запись.")}>
              <Input name="account" required maxLength={200} />
            </Field>
            <Field label={tr("Основание")} required hint={tr("Например: заявление от 19.11.2026 № 15")}>
              <Textarea name="basis" required minLength={5} maxLength={1000} />
            </Field>
            <Muted>{tr("Запись о запросе и его снятии остаётся в журнале аудита.")}</Muted>
          </Stack>
        </Modal>
      )}
      {lift && (
        <Modal
          title={tr("Снять ограничение: {0}", lift.account)}
          onClose={() => setLift(null)}
          onSubmit={(target) => void act(() => api(`/processing-restrictions/${lift.id}/lift`, 'POST', formValues(target)), tr("Ограничение снято"), () => setLift(null))}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              {tr("Снять")}
            </Button>
          }
        >
          <Field label={tr("Основание")} required>
            <Textarea name="reason" required minLength={5} maxLength={1000} />
          </Field>
        </Modal>
      )}
    </Panel>
  );
}
