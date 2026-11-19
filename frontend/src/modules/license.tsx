import { useState } from 'react';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { formatNumber } from '../services/labels';
import { useApp } from '../components/app-context';
import { Busy, ErrorBar, FileField, KeyValues, Muted, Note, Panel, Stack, ToneBadge, Button, Field, Textarea } from '../components/ui';
import { tr } from '../services/i18n';

/**
 * «Устройства → Лицензия» (ТЗ 2.1, LC-05): the licence of the installation and its offline activation. Past the number of
 * agents or the term of the licence new computers are not registered; the registered ones go on protecting.
 */
export function LicenseTab() {
  const { can, notify } = useApp();
  const state = useLoader<Row>(() => api('/license'), []);
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const data = state.data;
  return (
    <Stack>
      <ErrorBar message={state.error} onRetry={state.reload} />
      {!data && !state.error && <Busy />}
      {data && (
        <Panel title={tr("Лицензия")}>
          <Stack>
            {data.installed ? (
              <KeyValues
                items={[
                  [tr("Владелец лицензии"), data.licensee],
                  [
                    tr("Агентов"),
                    <span key="agents">
                      {tr("{0} из {1}", formatNumber(data.agents), formatNumber(data.max_agents))} {data.full && <ToneBadge tone="danger">{tr("новые компьютеры не регистрируются")}</ToneBadge>}
                    </span>,
                  ],
                  [tr("Действует до"), <span key="until">{data.expires_at} {data.expired && <ToneBadge tone="danger">{tr("срок истёк")}</ToneBadge>}</span>],
                  [tr("Выдана"), data.issued_at],
                  [tr("Номер"), data.id],
                ]}
              />
            ) : (
              <Note intent={data.required ? 'error' : 'info'}>
                {data.required
                  ? tr("Лицензия не установлена: новые компьютеры не регистрируются.")
                  : tr("Лицензия не установлена: число агентов и срок не ограничены. Лицензия нужна при поставке системы другой организации.")}
              </Note>
            )}
            <Muted>{tr("Срок и число агентов ограничивают только регистрацию новых компьютеров: уже установленные агенты продолжают защищать.")}</Muted>
          </Stack>
        </Panel>
      )}
      {data && can('settings') && (
        <Panel title={tr("Установить лицензию")} description={tr("Файл лицензии от поставщика: подпись проверяется без доступа в интернет.")}>
          {!data.key_configured ? (
            <Note intent="warning">{tr("Ключ проверки лицензий не задан: укажите DLP_LICENSE_PUBLIC_KEY в настройках сервера.")}</Note>
          ) : (
            <form
              onSubmit={async (event) => {
                event.preventDefault();
                setBusy(true);
                try {
                  await api('/license', 'PUT', { license: text });
                  setText('');
                  await state.reload();
                  notify(tr("Лицензия установлена"), 'success');
                } catch (problem) {
                  notify((problem as Error).message, 'error');
                } finally {
                  setBusy(false);
                }
              }}
            >
              <Stack>
                <FileField label={tr("Файл лицензии (license.json)")} name="file" accept=".json,application/json" onSelect={(file) => void file?.text().then(setText)} />
                <Field label={tr("Или вставьте содержимое файла")}>
                  <Textarea name="license" rows={4} value={text} onChange={(_, value) => setText(value.value)} />
                </Field>
                <div>
                  <Button appearance="primary" type="submit" disabled={busy || text.trim().length < 10}>
                    {tr("Проверить и установить")}
                  </Button>
                </div>
              </Stack>
            </form>
          )}
        </Panel>
      )}
    </Stack>
  );
}
