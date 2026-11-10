import { useState } from 'react';
import { Button, Field, Input } from '@fluentui/react-components';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import { Busy, ErrorBar, FormGrid, KeyValues, Modal, Note, Page, Panel, Stack, useFormStyles } from '../components/ui';

const fields: Array<[string, string]> = [
  ['events_days', 'События, дней'],
  ['evidence_days', 'Доказательства закрытых инцидентов, дней'],
  ['notifications_days', 'Уведомления, дней'],
];

/** Retention periods and the controlled purge of expired data. The audit log is never purged. */
export function RetentionPage() {
  const form = useFormStyles();
  const { notify } = useApp();
  const settings = useLoader<Row>(() => api('/settings/retention'), []);
  const [purge, setPurge] = useState(false);
  const [busy, setBusy] = useState(false);
  const data = settings.data;
  return (
    <Page title="Хранение данных" description="Сроки хранения и контролируемая очистка.">
      <ErrorBar message={settings.error} onRetry={settings.reload} />
      {!data && !settings.error && <Busy />}
      {data && (
        <>
          <Panel title="Сроки хранения">
            <form
              className={form}
              key={JSON.stringify([data.events_days, data.evidence_days, data.notifications_days])}
              onSubmit={async (event) => {
                event.preventDefault();
                const values = Object.fromEntries(Object.entries(formValues(event.currentTarget)).map(([key, value]) => [key, Number(value)]));
                try {
                  await api('/settings/retention', 'PUT', values);
                  await settings.reload();
                  notify('Сроки хранения сохранены', 'success');
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                }
              }}
            >
              <FormGrid>
                {fields.map(([key, label]) => (
                  <Field key={key} label={label}>
                    <Input name={key} type="number" min={1} max={3650} required defaultValue={String(data[key])} />
                  </Field>
                ))}
              </FormGrid>
              <div>
                <Button appearance="primary" type="submit">
                  Сохранить сроки
                </Button>
              </div>
            </form>
          </Panel>
          <Panel title="Кандидаты на удаление" description="Что будет удалено при очистке прямо сейчас">
            <Stack>
              <KeyValues
                items={[
                  ['События', formatNumber(data.eligible.events)],
                  ['Доказательства', formatNumber(data.eligible.evidence)],
                  ['Уведомления', formatNumber(data.eligible.notifications)],
                ]}
              />
              <Note>{data.protected}</Note>
              <div>
                <Button onClick={() => setPurge(true)}>Удалить просроченные записи…</Button>
              </div>
            </Stack>
          </Panel>
        </>
      )}
      {purge && (
        <Modal
          title="Удаление просроченных данных"
          onClose={() => setPurge(false)}
          onSubmit={async (target) => {
            setBusy(true);
            try {
              const removed = await api<Row>('/settings/retention/purge', 'POST', formValues(target));
              setPurge(false);
              await settings.reload();
              notify(`Удалено: событий ${removed.events}, доказательств ${removed.evidence}, уведомлений ${removed.notifications}`, 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
          actions={
            <Button appearance="primary" type="submit" disabled={busy}>
              Удалить
            </Button>
          }
        >
          <Stack>
            <span>Удаление необратимо и записывается в аудит. События, связанные с инцидентами, и доказательства с запретом автоудаления сохраняются.</span>
            <Field label="Подтверждение" required hint="Введите DELETE_EXPIRED_DATA">
              <Input name="confirmation" required pattern="DELETE_EXPIRED_DATA" />
            </Field>
          </Stack>
        </Modal>
      )}
    </Page>
  );
}
