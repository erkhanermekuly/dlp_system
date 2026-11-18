import { DownloadOutlined } from '@ant-design/icons';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatDateTime, formatNumber, severityLabel } from '../services/labels';
import { Busy, ErrorBar, KeyValues, Muted, Note, Page, Panel, Stack, ToneBadge, RefreshButton, Button } from '../components/ui';
import { tr } from '../services/i18n';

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
      title={tr("Диагностика")}
      description={tr("Состояние платформы и целостность журнала аудита.")}
      actions={
        <RefreshButton onClick={status.reload} />
      }
    >
      <ErrorBar message={status.error} onRetry={status.reload} />
      {!data && !status.error && <Busy />}
      {data && (
        <>
          <Panel title={tr("Платформа")}>
            <KeyValues
              items={[
                [tr("Версия сервера"), data.version],
                [tr("Целевая версия агента"), data.agent_target_version],
                [tr("База данных"), data.database],
                [tr("Хранилище событий"), data.event_store === 'sql' ? tr("База данных сервера (за интерфейсом, AR-04)") : data.event_store],
                [tr("Криптографический модуль"), data.crypto ? `${data.crypto.provider === 'builtin' ? tr("встроенный") : data.crypto.provider} · ${data.crypto.algorithms?.encryption ?? ''}, ${data.crypto.algorithms?.signatures ?? ''}` : '—'],
                [tr("Двухфакторная аутентификация"), data.mfa_mode === 'off' ? tr("Выключена на этом сервере") : data.mfa_required ? tr("Обязательна для администраторов") : tr("Не обязательна")],
                [tr("Защищённые cookie"), data.secure_cookies ? tr("Включены") : tr("Выключены (локальный HTTP)")],
                [tr("Устройств"), formatNumber(data.counts.endpoints)],
                [tr("Событий"), formatNumber(data.counts.events)],
                [tr("Инцидентов"), formatNumber(data.counts.incidents)],
                [tr("Доказательств"), formatNumber(data.counts.evidence)],
              ]}
            />
          </Panel>
          <Panel
            title={tr("Журнал аудита")}
            description={tr("Каждая запись подписана и связана с предыдущей")}
            actions={
              <Button icon={<DownloadOutlined />} onClick={downloadCheckpoint}>
                
                {tr("Скачать контрольную точку")}
              </Button>
            }
          >
            <Stack>
              <div>{data.audit.valid ? <ToneBadge tone="success">{tr("Подписи проверены")}</ToneBadge> : <ToneBadge tone="danger">{tr("НАРУШЕНИЕ ЦЕЛОСТНОСТИ")}</ToneBadge>}</div>
              <KeyValues
                items={[
                  [tr("Подписано записей"), formatNumber(data.audit.sealed)],
                  [tr("Исторических неподписанных"), formatNumber(data.audit.legacy_unsigned)],
                  [tr("Причина сбоя"), data.audit.reason],
                ]}
              />
              <Muted>{tr("Храните контрольную точку вне сервера: по ней обнаруживается откат журнала к более раннему состоянию.")}</Muted>
            </Stack>
          </Panel>
          <Panel title={tr("Почтовые предупреждения")} description={tr("Письмо аналитикам о новом инциденте; настраивается переменными DLP_SMTP_*")}>
            {data.mail.enabled ? (
              <KeyValues
                items={[
                  [tr("Состояние"), <ToneBadge key="state" tone={data.mail.last_error ? 'warning' : 'success'}>{data.mail.last_error ? tr("Последняя отправка не удалась") : tr("Включены")}</ToneBadge>],
                  [tr("Получателей"), data.mail.recipients],
                  [tr("Минимальная критичность"), severityLabel[data.mail.minimum_severity] ?? data.mail.minimum_severity],
                  ['STARTTLS', data.mail.starttls ? tr("Да") : tr("Нет")],
                  [tr("Отправлено"), formatNumber(data.mail.sent)],
                  [tr("Не доставлено"), formatNumber(data.mail.failed)],
                  [tr("Последняя отправка"), formatDateTime(data.mail.last_sent_at)],
                  [tr("Последняя ошибка"), data.mail.last_error],
                ]}
              />
            ) : (
              <Note>{tr("Почтовый сервер не настроен: предупреждения показываются только в консоли. Параметры описаны в docs/installation.md.")}</Note>
            )}
          </Panel>
        </>
      )}
    </Page>
  );
}
