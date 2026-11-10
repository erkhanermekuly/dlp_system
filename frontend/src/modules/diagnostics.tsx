import { Button } from '@fluentui/react-components';
import { ArrowDownload20Regular, ArrowSync20Regular } from '@fluentui/react-icons';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime, formatNumber, severityLabel } from '../services/labels';
import { Busy, ErrorBar, KeyValues, Muted, Note, Page, Panel, Stack, ToneBadge } from '../components/ui';

/** Platform state: version, database, access settings, audit chain and outgoing mail. */
export function DiagnosticsPage() {
  const status = useLoader<Row>(() => api('/operations/status'), []);
  const data = status.data;
  const downloadCheckpoint = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data!.audit, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'audit-checkpoint.json';
    link.click();
    URL.revokeObjectURL(url);
  };
  return (
    <Page
      title="Диагностика"
      description="Состояние платформы и целостность журнала аудита."
      actions={
        <Button icon={<ArrowSync20Regular />} onClick={status.reload}>
          Обновить
        </Button>
      }
    >
      <ErrorBar message={status.error} onRetry={status.reload} />
      {!data && !status.error && <Busy />}
      {data && (
        <>
          <Panel title="Платформа">
            <KeyValues
              items={[
                ['Версия сервера', data.version],
                ['Целевая версия агента', data.agent_target_version],
                ['База данных', data.database],
                ['Двухфакторная аутентификация', data.mfa_mode === 'off' ? 'Выключена на этом сервере' : data.mfa_required ? 'Обязательна для администраторов' : 'Не обязательна'],
                ['Защищённые cookie', data.secure_cookies ? 'Включены' : 'Выключены (локальный HTTP)'],
                ['Устройств', formatNumber(data.counts.endpoints)],
                ['Событий', formatNumber(data.counts.events)],
                ['Инцидентов', formatNumber(data.counts.incidents)],
                ['Доказательств', formatNumber(data.counts.evidence)],
              ]}
            />
          </Panel>
          <Panel
            title="Журнал аудита"
            description="Каждая запись подписана и связана с предыдущей"
            actions={
              <Button icon={<ArrowDownload20Regular />} onClick={downloadCheckpoint}>
                Скачать контрольную точку
              </Button>
            }
          >
            <Stack>
              <div>{data.audit.valid ? <ToneBadge tone="success">Подписи проверены</ToneBadge> : <ToneBadge tone="danger">НАРУШЕНИЕ ЦЕЛОСТНОСТИ</ToneBadge>}</div>
              <KeyValues
                items={[
                  ['Подписано записей', formatNumber(data.audit.sealed)],
                  ['Исторических неподписанных', formatNumber(data.audit.legacy_unsigned)],
                  ['Причина сбоя', data.audit.reason],
                ]}
              />
              <Muted>Храните контрольную точку вне сервера: по ней обнаруживается откат журнала к более раннему состоянию.</Muted>
            </Stack>
          </Panel>
          <Panel title="Почтовые предупреждения" description="Письмо аналитикам о новом инциденте; настраивается переменными DLP_SMTP_*">
            {data.mail.enabled ? (
              <KeyValues
                items={[
                  ['Состояние', <ToneBadge key="state" tone={data.mail.last_error ? 'warning' : 'success'}>{data.mail.last_error ? 'Последняя отправка не удалась' : 'Включены'}</ToneBadge>],
                  ['Получателей', data.mail.recipients],
                  ['Минимальная критичность', severityLabel[data.mail.minimum_severity] ?? data.mail.minimum_severity],
                  ['STARTTLS', data.mail.starttls ? 'Да' : 'Нет'],
                  ['Отправлено', formatNumber(data.mail.sent)],
                  ['Не доставлено', formatNumber(data.mail.failed)],
                  ['Последняя отправка', formatDateTime(data.mail.last_sent_at)],
                  ['Последняя ошибка', data.mail.last_error],
                ]}
              />
            ) : (
              <Note>Почтовый сервер не настроен: предупреждения показываются только в консоли. Параметры описаны в docs/installation.md.</Note>
            )}
          </Panel>
        </>
      )}
    </Page>
  );
}
