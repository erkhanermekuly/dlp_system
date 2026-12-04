import { useState } from 'react';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { watchBasisLabel } from '../services/labels';
import { useApp } from '../components/app-context';
import { Button, Checkbox, ErrorBar, Field, FormGrid, Input, KeyValues, Modal, Note, Select, Stack, Textarea } from '../components/ui';
import { locale, tr } from '../services/i18n';

/** What the dialog already knows when it is opened from a device card or an incident card. */
export interface WatchPreset {
  username?: string;
  endpointId?: string;
  incidentId?: string;
}

/** Placing a user or a computer under special control, or prolonging an order (`extend`). It takes effect at once. */
export function PlaceWatchDialog({ preset = {}, extend, onClose, onSaved }: { preset?: WatchPreset; extend?: Row; onClose: () => void; onSaved?: (order: Row) => void }) {
  const { can, notify } = useApp();
  const rules = useLoader<Row>(() => api('/watch/procedure'), []);
  const endpoints = useLoader<Row[]>(() => (can('read') && !extend ? api('/endpoints') : Promise.resolve([])), []);
  const incidents = useLoader<Row[]>(() => (can('read') ? api('/incidents') : Promise.resolve([])), []);
  const [basis, setBasis] = useState(preset.incidentId ? 'open_incident' : 'internal_review');
  const [busy, setBusy] = useState(false);
  const [video, setVideo] = useState(extend?.interval_seconds === 1);
  const [days, setDays] = useState<string>();
  const [hourlySnapshots, setHourlySnapshots] = useState(Boolean(extend?.hourly_snapshots));
  const interval = extend && extend.interval_seconds > 1 ? extend.interval_seconds : rules.data?.interval_seconds ?? 15;
  const openIncidents = (incidents.data ?? []).filter((incident) => !['closed', 'false_positive'].includes(incident.status) || incident.id === preset.incidentId);

  return (
    <Modal
      title={extend ? tr("Продление особого контроля {0}", extend.number) : tr("Постановка под особый контроль")}
      onClose={onClose}
      onSubmit={async (target) => {
        const values = formValues(target);
        const body: Row = {
          basis,
          reason: values.reason,
          days: Number(values.days),
          interval_seconds: video ? 1 : Number(values.interval_seconds),
          hourly_snapshots: hourlySnapshots,
        };
        if (basis === 'open_incident') body.incident_id = values.incident_id;
        if (extend) body.extends_id = extend.id;
        else Object.assign(body, { username: values.username.trim(), endpoint_id: values.endpoint_id });
        setBusy(true);
        try {
          const order = await api<Row>('/watch/orders', 'POST', body);
          notify(tr("Постановка {0} введена в действие", order.number), 'success');
          onSaved?.(order);
          onClose();
        } catch (problem) {
          notify((problem as Error).message, 'error');
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          
          {tr("Ввести в действие")}
        </Button>
      }
    >
      <Stack>
        <ErrorBar message={rules.error} onRetry={rules.reload} />
        {extend ? (
          <KeyValues
            items={[
              [tr("Пользователь"), extend.username || tr("любой пользователь компьютера")],
              [tr("Компьютер"), extend.hostname || tr("любой, где работает пользователь")],
              [tr("Действует до"), new Date(extend.expires_at).toLocaleString(locale)],
            ]}
          />
        ) : (
          <FormGrid>
            <Field label={tr("Учётная запись Windows")} hint={tr("Без домена. Пусто — любой пользователь выбранного компьютера.")}>
              <Input name="username" defaultValue={preset.username ?? ''} maxLength={200} placeholder={tr("например, a.ivanov")} />
            </Field>
            <Field label={tr("Компьютер")} hint={tr("Можно не выбирать: тогда запись идёт там, где работает пользователь.")}>
              <Select name="endpoint_id" defaultValue={preset.endpointId ?? ''}>
                <option value="">{tr("Любой компьютер")}</option>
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
          <Field label={tr("Основание")}>
            <Select value={basis} onChange={(_, data) => setBasis(data.value)}>
              {Object.entries(watchBasisLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
          {basis === 'open_incident' && (
            <Field label={tr("Инцидент")} required>
              <Select name="incident_id" required defaultValue={preset.incidentId ?? ''} key={openIncidents.length}>
                <option value="">{tr("Выберите инцидент")}</option>
                {openIncidents.map((incident) => (
                  <option key={incident.id} value={incident.id}>
                    {incident.number} · {incident.title}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Field label={tr("Запись экрана")} hint={video ? tr("Агент проверяет экран каждую секунду и сохраняет изменения.") : undefined}>
            <Select value={video ? 'video' : 'snapshots'} onChange={(_, data) => setVideo(data.value === 'video')}>
              <option value="snapshots">{tr("Снимки через интервал")}</option>
              <option value="video">{tr("Непрерывная видеозапись")}</option>
            </Select>
          </Field>
          <Field label={tr("Срок, дней")} required hint={video ? tr("1 день — 24 часа действия постановки. Можно указать до 30 дней.") : tr("Не более 30. Продление — новая постановка.")}>
            <Input name="days" type="number" min={1} max={30} value={days ?? String(extend?.days ?? (video ? 1 : 14))} onChange={(_, data) => setDays(data.value)} required />
          </Field>
          {!video && (
            <Field label={tr("Интервал снимков, секунд")} required hint={tr("От 5 до 300.")}>
              <Input name="interval_seconds" type="number" min={5} max={300} defaultValue={interval} key={interval} required />
            </Field>
          )}
        </FormGrid>
        <Checkbox label={tr("Сохранять отдельный снимок каждый час")} checked={hourlySnapshots} onChange={(_, data) => setHourlySnapshots(data.checked)} />
        <Field label={tr("Обоснование")} required hint={tr("Что произошло и что предстоит проверить. Текст сохраняется в реестре и в журнале аудита.")}>
          <Textarea name="reason" required minLength={10} maxLength={2000} rows={4} />
        </Field>
        <Note>{tr("Постановка вступает в силу сразу: агент начнёт запись при следующем обращении к серверу. Срок отсчитывается от момента постановки.")}</Note>
      </Stack>
    </Modal>
  );
}
