// The information for notifying the authorised body of a breach of the security of personal data (ТЗ 2.1, IN-08):
// what, when, the volume and the measures. The server fills what its records show; the officer adds the rest and
// downloads the PDF. The text only prepares the notification: the university decides whether to send it.
import { useState } from 'react';
import { Icon } from '../components/icons';
import { api, type Row } from '../services/api';
import { useLoader, useReportDownload } from '../services/hooks';
import { formatDateTime } from '../services/labels';
import { useApp } from '../components/app-context';
import { Actions, Busy, Button, ErrorBar, Field, Input, KeyValues, Muted, Note, PlainList, SectionTitle, SideSheet, Stack, Textarea, useFormStyles } from '../components/ui';
import { tr } from '../services/i18n';

const officerFields: Array<{ name: string; label: string; hint?: string; long?: boolean }> = [
  { name: 'organization', label: tr("Организация (оператор персональных данных)") },
  { name: 'description', label: tr("Описание нарушения"), hint: tr("Что произошло, своими словами"), long: true },
  { name: 'subjects', label: tr("Субъекты персональных данных"), hint: tr("Чьи данные затронуты и сколько людей, если известно"), long: true },
  { name: 'consequences', label: tr("Возможные последствия"), long: true },
  { name: 'measures', label: tr("Принятые меры"), hint: tr("Что сделано, чтобы устранить нарушение и его последствия"), long: true },
  { name: 'contact', label: tr("Контактное лицо"), hint: tr("Имя, должность, телефон или почта") },
];

export function BreachNotice({ incidentId, onClose }: { incidentId: string; onClose: () => void }) {
  const form = useFormStyles();
  const { notify } = useApp();
  const path = '/incidents/' + incidentId + '/breach-notice';
  const notice = useLoader<Row>(() => api(path), [path]);
  const report = useReportDownload();
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const data = notice.data?.incident.id === incidentId && !notice.error ? notice.data : undefined;
  return (
    <SideSheet title={tr("Сведения для уведомления уполномоченного органа")} size="large" onClose={onClose}>
      <ErrorBar message={notice.error} onRetry={notice.reload} />
      <ErrorBar message={report.error} />
      {!data && !notice.error && <Busy />}
      {data && (
        <Stack>
          <Note>
            {tr("Сведения о нарушении безопасности персональных данных по инциденту {0}: что произошло, когда, объём и принятые меры. Система заполняет то, что видно по её записям; остальное впишите сами и скачайте PDF.", data.incident.number)}
          </Note>
          {!data.personal_data_found && <Note intent="warning">{tr("Агенты не нашли персональных данных в файлах этого инцидента. Проверьте содержимое вручную.")}</Note>}
          <SectionTitle>{tr("Что произошло")}</SectionTitle>
          <KeyValues
            items={[
              [tr("Инцидент"), `${data.incident.number} · ${data.incident.title}`],
              [tr("Категории персональных данных"), <PlainList key="kinds" items={data.what.personal_data.map((item: Row) => tr("{0} — найдено значений: {1}", item.name, item.count))} />],
              [tr("Прочие данные"), data.what.other_data.map((item: Row) => `${item.name}: ${item.count}`).join(', ')],
              [tr("Каналы"), data.what.channels.join(', ')],
              [tr("Пользователи"), data.what.users.join(', ')],
              [tr("Компьютеры"), data.what.computers.join(', ')],
            ]}
          />
          <SectionTitle>{tr("Когда")}</SectionTitle>
          <KeyValues
            items={[
              [tr("Первое событие"), formatDateTime(data.when.first_event)],
              [tr("Последнее событие"), formatDateTime(data.when.last_event)],
              [tr("Обнаружено системой"), formatDateTime(data.when.detected)],
            ]}
          />
          <SectionTitle>{tr("Объём")}</SectionTitle>
          <KeyValues
            items={[
              [tr("События"), String(data.volume.events)],
              [tr("Файлы"), String(data.volume.files)],
              [tr("Значения персональных данных"), String(data.volume.personal_data_values)],
            ]}
          />
          <Muted>{tr("Число найденных значений, а не число людей: одно значение может встретиться в нескольких файлах.")}</Muted>
          <SectionTitle>{tr("Действия системы и ход расследования")}</SectionTitle>
          <PlainList items={[...data.measures.outcomes, ...data.measures.history.map((step: Row) => `${formatDateTime(step.at)} · ${step.actor}: ${step.status}${step.comment ? ' — ' + step.comment : ''}`)]} />
          <SectionTitle>{tr("Заполняет специалист ИБ")}</SectionTitle>
          <form
            className={form}
            key={data.updated?.at ?? 'new'}
            onChange={() => setDirty(true)}
            onSubmit={async (event) => {
              event.preventDefault();
              const values = Object.fromEntries(new FormData(event.currentTarget).entries());
              setBusy(true);
              try {
                await api(path, 'PUT', values);
                await notice.reload();
                setDirty(false);
                notify(tr("Сведения сохранены"), 'success');
              } catch (problem) {
                notify((problem as Error).message, 'error');
              } finally {
                setBusy(false);
              }
            }}
          >
            {officerFields.map((item) => (
              <Field key={item.name} label={item.label} hint={item.hint}>
                {item.long ? (
                  <Textarea name={item.name} defaultValue={data.officer[item.name] ?? ''} maxLength={5000} disabled={busy} />
                ) : (
                  <Input name={item.name} defaultValue={data.officer[item.name] ?? ''} maxLength={5000} disabled={busy} />
                )}
              </Field>
            ))}
            {data.updated?.by && <Muted>{tr("Сохранено: {0}, {1}", data.updated.by, formatDateTime(data.updated.at))}</Muted>}
            {dirty && <Muted>{tr("Сохраните изменения перед скачиванием PDF.")}</Muted>}
            <Actions>
              <Button appearance="primary" type="submit" disabled={busy || report.pending}>
                {tr("Сохранить сведения")}
              </Button>
              <Button
                type="button"
                onClick={() => void report.download(path + '?format=pdf')}
                disabled={busy || report.pending || dirty}
                icon={<Icon name="download" />}
              >
                {tr("Скачать PDF")}
              </Button>
            </Actions>
          </form>
        </Stack>
      )}
    </SideSheet>
  );
}
