import { useState } from 'react';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { watchBasisLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Button, ErrorBar, Field, FormGrid, Input, KeyValues, Modal, Note, Select, Stack, Textarea } from '../components/ui';

/** What the dialog already knows when it is opened from a device card or an incident card. */
export interface WatchPreset {
  username?: string;
  endpointId?: string;
  incidentId?: string;
}

/**
 * Placing a user or a computer under special control, or prolonging an order (`extend`).
 * The order only takes effect after another officer approves it.
 */
export function PlaceWatchDialog({ preset = {}, extend, onClose, onSaved }: { preset?: WatchPreset; extend?: Row; onClose: () => void; onSaved?: (order: Row) => void }) {
  const { can, navigate, notify } = useApp();
  const rules = useLoader<Row>(() => api('/watch/procedure'), []);
  const endpoints = useLoader<Row[]>(() => (can('read') && !extend ? api('/endpoints') : Promise.resolve([])), []);
  const incidents = useLoader<Row[]>(() => (can('read') ? api('/incidents') : Promise.resolve([])), []);
  const [basis, setBasis] = useState(preset.incidentId ? 'open_incident' : 'internal_review');
  const [busy, setBusy] = useState(false);
  const openIncidents = (incidents.data ?? []).filter((incident) => !['closed', 'false_positive'].includes(incident.status) || incident.id === preset.incidentId);
  const ready = rules.data?.ready === true;

  return (
    <Modal
      title={extend ? `Продление особого контроля ${extend.number}` : 'Постановка под особый контроль'}
      onClose={onClose}
      onSubmit={async (target) => {
        const values = formValues(target);
        const body: Row = { basis, reason: values.reason, days: Number(values.days), interval_seconds: Number(values.interval_seconds) };
        if (basis === 'open_incident') body.incident_id = values.incident_id;
        if (extend) body.extends_id = extend.id;
        else Object.assign(body, { username: values.username.trim(), endpoint_id: values.endpoint_id });
        setBusy(true);
        try {
          const order = await api<Row>('/watch/orders', 'POST', body);
          notify(`Постановка ${order.number} отправлена на утверждение`, 'success');
          onSaved?.(order);
          onClose();
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy || !ready}>
          Отправить на утверждение
        </Button>
      }
    >
      <Stack>
        <ErrorBar message={rules.error} onRetry={rules.reload} />
        {rules.data && !ready && (
          <Note
            intent="warning"
            title="Особый контроль пока включить нельзя"
            actions={
              <Button
                size="small"
                onClick={() => {
                  onClose();
                  navigate('watch?tab=rules');
                }}
              >
                Открыть правила
              </Button>
            }
          >
            Сначала внесите реквизиты порядка особого контроля, утверждённого университетом. Без него запись экрана может быть незаконной.
          </Note>
        )}
        {extend ? (
          <KeyValues
            items={[
              ['Пользователь', extend.username || 'любой пользователь компьютера'],
              ['Компьютер', extend.hostname || 'любой, где работает пользователь'],
              ['Действует до', new Date(extend.expires_at).toLocaleString('ru-RU')],
            ]}
          />
        ) : (
          <FormGrid>
            <Field label="Учётная запись Windows" hint="Без домена. Пусто — любой пользователь выбранного компьютера.">
              <Input name="username" defaultValue={preset.username ?? ''} maxLength={200} placeholder="например, a.ivanov" />
            </Field>
            <Field label="Компьютер" hint="Можно не выбирать: тогда запись идёт там, где работает пользователь.">
              <Select name="endpoint_id" defaultValue={preset.endpointId ?? ''}>
                <option value="">Любой компьютер</option>
                {(endpoints.data ?? []).map((endpoint) => (
                  <option key={endpoint.id} value={endpoint.id}>
                    {endpoint.hostname}
                    {endpoint.username ? ` · ${endpoint.username}` : ''}
                  </option>
                ))}
              </Select>
            </Field>
          </FormGrid>
        )}
        <FormGrid>
          <Field label="Основание">
            <Select value={basis} onChange={(_, data) => setBasis(data.value)}>
              {Object.entries(watchBasisLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
          {basis === 'open_incident' && (
            <Field label="Инцидент" required>
              <Select name="incident_id" required defaultValue={preset.incidentId ?? ''} key={openIncidents.length}>
                <option value="">Выберите инцидент</option>
                {openIncidents.map((incident) => (
                  <option key={incident.id} value={incident.id}>
                    {incident.number} · {incident.title}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Field label="Срок, дней" required hint="Не более 30. Продление — новая постановка.">
            <Input name="days" type="number" min={1} max={30} defaultValue={14} required />
          </Field>
          <Field label="Интервал снимков, секунд" required hint="От 5 до 300.">
            <Input name="interval_seconds" type="number" min={5} max={300} defaultValue={rules.data?.interval_seconds ?? 15} key={rules.data?.interval_seconds ?? 0} required />
          </Field>
        </FormGrid>
        <Field label="Обоснование" required hint="Что произошло и что предстоит проверить. Текст увидят утверждающий сотрудник и аудитор.">
          <Textarea name="reason" required minLength={10} maxLength={2000} rows={4} />
        </Field>
        <Note>Постановка вступит в силу только после утверждения другим сотрудником с правом утверждения. Срок отсчитывается от утверждения.</Note>
      </Stack>
    </Modal>
  );
}
