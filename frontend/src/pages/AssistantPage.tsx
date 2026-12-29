import { useEffect, useRef, useState } from 'react';
import { Icon } from '../components/icons';
import { Actions, Button, CopyButton, ErrorBar, Field, FormGrid, Link, Page, Panel, Select, Stack, StatusBadge, Textarea, ToneBadge } from '../components/ui';
import { api, ApiError, query } from '../services/api';
import { routeParams, useLoader, useStored } from '../services/hooks';
import { language, tr } from '../services/i18n';
import { channelLabel, formatNumber, incidentStatusLabel, severityLabel } from '../services/labels';

type Focus = 'overview' | 'priority' | 'trends';
type ModelStatus = 'ready' | 'unconfigured' | 'unavailable';
type Operation = 'analysis' | 'connection';

interface ModelConnection {
  model_status: ModelStatus | 'configured';
  model?: string;
  provider?: 'local' | 'remote';
}

interface Analysis {
  answer: string;
  mode: 'local' | 'ai';
  model_status?: ModelStatus | 'skipped';
  coverage: { incidents: number; policies: number; endpoints: number };
  sources: { id: string; number: string }[];
  days?: number;
  project?: { open_incidents: number; unassigned_incidents: number; active_policies: number; silent_endpoints: number };
  incident?: { number: string; severity: string; status: string; event_count: number; channels: Record<string, number> };
}

const projectPrompts: { question: string; focus: Focus }[] = [
  { question: tr("Каково текущее состояние DLP?"), focus: 'overview' },
  { question: tr("Какие инциденты проверить в первую очередь?"), focus: 'priority' },
  { question: tr("Как менялось число инцидентов?"), focus: 'trends' },
  { question: tr("Что видно по компьютерам, политикам и мониторингу?"), focus: 'overview' },
];

const incidentPrompts = [
  { question: tr("Что известно об этом инциденте?") },
  { question: tr("Что проверить в первую очередь?") },
  { question: tr("Какие каналы видны в связанных событиях?") },
];

const modelStatus = {
  unconfigured: tr("Требуется настройка ИИ-модели."),
  unavailable: tr("ИИ-модель временно недоступна."),
};

const connectionLabels = {
  ...modelStatus,
  configured: tr("Подключение ещё не проверено"),
  ready: tr("Подключение работает"),
};

const connectionTones = {
  configured: 'informative',
  ready: 'success',
  unconfigured: 'subtle',
  unavailable: 'warning',
} as const;

const incidentChannels = {
  ...channelLabel,
  web: tr("Веб"),
  cloud: tr("Облачные хранилища"),
  bulk: tr("Массовые операции"),
  watch: tr("Особый контроль"),
} as Record<string, string>;

function Findings({ result, question }: { result: Analysis; question: string }) {
  const { coverage, mode, model_status: status, sources, project, incident, days } = result;
  const other = tr("Другое");
  const facts: [string, string | number][] = incident
    ? [
        [tr("Номер инцидента"), incident.number || '—'],
        [tr("Статус"), incidentStatusLabel[incident.status] ?? other],
        [tr("Важность"), severityLabel[incident.severity] ?? other],
        [tr("Связанные события"), incident.event_count],
      ]
    : [
        [tr("Инциденты"), coverage.incidents],
        [tr("Политики"), coverage.policies],
        [tr("Устройства"), coverage.endpoints],
      ];
  if (project) {
    facts.push(
      [tr("Открытые инциденты"), project.open_incidents],
      [tr("Открытые инциденты без ответственного"), project.unassigned_incidents],
      [tr("Активные политики"), project.active_policies],
      [tr("Компьютеры без свежего сигнала"), project.silent_endpoints],
    );
  }
  const channels = Object.entries(incident?.channels ?? {}).sort(([a, aCount], [b, bCount]) => bCount - aCount || a.localeCompare(b));
  const fallbackStatus = status === 'unconfigured' || status === 'unavailable' ? modelStatus[status] : undefined;

  return (
    <Panel
      title={tr("Результат анализа")}
      actions={
        <>
          <ToneBadge tone={mode === 'ai' ? 'brand' : 'informative'}>{mode === 'ai' ? tr("Ответ ИИ-модели") : tr("Локальный анализ по правилам")}</ToneBadge>
          {typeof navigator.clipboard?.writeText === 'function' && <CopyButton key={result.answer} value={result.answer} label={tr("Скопировать ответ")} />}
        </>
      }
    >
      <Stack>
        <p className="dlp-assistant-question">{question}</p>
        {fallbackStatus && <p className="dlp-muted dlp-assistant-status">{fallbackStatus}</p>}
        <p className="dlp-assistant-answer">{result.answer}</p>
        <section className="dlp-assistant-facts">
          <h3>{tr("Факты из базы DLP")}</h3>
          {project && (
            <p className="dlp-muted dlp-assistant-status">
              {days ? tr("Данные об инцидентах за последние {0} дней. Компьютеры и политики показаны на момент запроса.", days) : tr("За всё время")}
            </p>
          )}
          <dl className="dlp-assistant-coverage">
            {facts.map(([label, value]) => (
              <div key={label}>
                <dt>{label}</dt>
                <dd>{typeof value === 'number' ? formatNumber(value) : value}</dd>
              </div>
            ))}
          </dl>
          {channels.length > 0 && (
            <div className="dlp-assistant-facts">
              <h3>{tr("Каналы связанных событий")}</h3>
              <dl className="dlp-assistant-coverage">
                {channels.map(([channel, count]) => (
                  <div key={channel}>
                    <dt>{incidentChannels[channel] ?? other}</dt>
                    <dd>{formatNumber(count)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
        </section>
        {sources.length > 0 && (
          <div className="dlp-assistant-sources">
            <h3>{tr("Карточки инцидентов")}</h3>
            <ul>
              {sources.map((source) => (
                <li key={source.id}>
                  <Link href={'#/incidents' + query({ open: source.id })}>{source.number || source.id}</Link>
                </li>
              ))}
            </ul>
          </div>
        )}
      </Stack>
    </Panel>
  );
}

export function AssistantPage() {
  const [params] = useState(routeParams);
  const incidentId = params.get('incident')?.trim() || undefined;
  const incidentNumber = params.get('number')?.trim();
  const [question, setQuestion] = useState('');
  const [preferredMode, setPreferredMode] = useStored('dlp-assistant-mode', 'model');
  const [period, setPeriod] = useState('0');
  const [pending, setPending] = useState<Operation>();
  const [canceled, setCanceled] = useState<Operation>();
  const [error, setError] = useState('');
  const [checkError, setCheckError] = useState('');
  const [observedStatus, setObservedStatus] = useState<ModelConnection['model_status']>();
  const [report, setReport] = useState<{ result: Analysis; question: string }>();
  const connection = useLoader<ModelConnection>((signal) => api('/assistant/status', 'GET', undefined, { signal, background: true }), []);
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), []);

  const model = connection.data?.model;
  const provider = connection.data?.provider;
  const status = observedStatus ?? connection.data?.model_status;
  const busy = pending === 'analysis';
  const useModel = preferredMode !== 'rules';
  const analysisLocked = pending !== undefined || (connection.loading && useModel);
  const days = incidentId ? undefined : Number(period) || undefined;
  const title = incidentId ? (incidentNumber ? tr("Инцидент {0}", incidentNumber) : tr("Разбор инцидента")) : tr("Все доступные инциденты");
  const prompts: { question: string; focus?: Focus }[] = incidentId ? incidentPrompts : projectPrompts;

  const finishRequest = (controller: AbortController) => {
    if (request.current !== controller) return;
    request.current = null;
    setPending(undefined);
  };

  const cancelRequest = () => {
    const controller = request.current;
    if (!controller) return;
    controller.abort();
    finishRequest(controller);
    setCanceled(pending);
  };

  const checkConnection = async () => {
    if (!model || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setPending('connection');
    setCanceled(undefined);
    setCheckError('');
    try {
      const result = await api<ModelConnection>('/assistant/test', 'POST', undefined, { signal: controller.signal });
      if (!controller.signal.aborted) setObservedStatus(result.model_status);
    } catch (problem) {
      if (!controller.signal.aborted) setCheckError(problem instanceof ApiError ? problem.message : tr("Не удалось выполнить запрос"));
    } finally {
      finishRequest(controller);
    }
  };

  const analyze = async (prompt: string, focus?: Focus) => {
    const text = prompt.trim();
    if (!text || analysisLocked || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    if (useModel) setQuestion(text);
    setPending('analysis');
    setCanceled(undefined);
    setError('');
    try {
      const path = useModel && !days ? '/assistant/analyze' : '/assistant/query';
      const body = { question: text, language, incident_id: incidentId, focus, days, use_model: useModel ? undefined : false };
      const result = await api<Analysis>(path, 'POST', body, { signal: controller.signal });
      if (!controller.signal.aborted) {
        setReport({ result, question: text });
        if (model && result.model_status && result.model_status !== 'skipped') setObservedStatus(result.model_status);
      }
    } catch (problem) {
      if (!controller.signal.aborted) setError(problem instanceof ApiError ? problem.message : tr("Не удалось выполнить запрос"));
    } finally {
      finishRequest(controller);
    }
  };

  return (
    <Page
      title={tr("ИИ-ассистент")}
      description={tr("Сводка по DLP, приоритеты расследования и разбор инцидентов.")}
      actions={incidentId && <Button href="#/assistant?scope=project">{tr("Перейти к обзору DLP")}</Button>}
    >
      <div className="dlp-assistant">
        <div className="dlp-scene art-intelligence" aria-hidden />
        <Panel
          title={tr("Подключение ИИ-модели")}
          description={model ? tr("Проверка отправляет тестовый запрос без данных DLP.") : undefined}
          actions={
            <>
              <Button onClick={() => void checkConnection()} disabled={!model || pending !== undefined || connection.loading} loading={pending === 'connection'}>
                {tr("Проверить подключение")}
              </Button>
              {pending === 'connection' && <Button onClick={cancelRequest}>{tr("Отменить запрос")}</Button>}
            </>
          }
        >
          <Stack>
            <div className="dlp-assistant-connection" role="status">
              {connection.loading && <span>{tr("Загрузка…")}</span>}
              {!connection.loading && status && <StatusBadge value={status} labels={connectionLabels} tones={connectionTones} />}
              {model && provider && (
                <span>{provider === 'remote' ? tr("Внешняя модель") : tr("Локальная модель")} · {model}</span>
              )}
            </div>
            <ErrorBar message={connection.error} onRetry={() => void connection.reload()} />
            <ErrorBar message={checkError} />
            {canceled === 'connection' && <p className="dlp-assistant-status" role="status">{tr("Запрос отменён")}</p>}
          </Stack>
        </Panel>
        <div className="dlp-assistant-inputs">
          <Panel title={title} description={incidentId ? undefined : tr("История доступных инцидентов и текущее состояние DLP.")}>
            <form
              className="dlp-stack"
              onSubmit={(event) => {
                event.preventDefault();
                if (useModel) void analyze(question);
                else void analyze(prompts[0].question, prompts[0].focus);
              }}
            >
              <FormGrid>
                <Field label={tr("Способ анализа")}>
                  <Select aria-label={tr("Способ анализа")} value={useModel ? 'model' : 'rules'} disabled={pending !== undefined} onChange={(_, data) => setPreferredMode(data.value)}>
                    <option value="model">{tr("ИИ-модель при доступности")}</option>
                    <option value="rules">{tr("Только правила DLP")}</option>
                  </Select>
                </Field>
                {!incidentId && (
                  <Field label={tr("Период инцидентов")}>
                    <Select aria-label={tr("Период инцидентов")} value={period} disabled={pending !== undefined} onChange={(_, data) => setPeriod(data.value)}>
                      <option value="0">{tr("За всё время")}</option>
                      <option value="7">{tr("Последние 7 дней")}</option>
                      <option value="30">{tr("Последние 30 дней")}</option>
                      <option value="90">{tr("Последние 90 дней")}</option>
                    </Select>
                  </Field>
                )}
              </FormGrid>
              {useModel ? (
                <Field label={tr("Вопрос ассистенту")}>
                  <Textarea value={question} onChange={(_, data) => setQuestion(data.value)} maxLength={2000} rows={3} disabled={busy} />
                </Field>
              ) : (
                <p className="dlp-muted dlp-assistant-status">{tr("Сформируйте сводку или выберите быстрый вопрос.")}</p>
              )}
              {useModel && (provider === 'remote' || connection.error) && (
                <p className="dlp-muted dlp-assistant-status">{tr("При анализе внешний провайдер получает вопрос и сводку DLP.")}</p>
              )}
              <Actions>
                <Button type="submit" appearance="primary" icon={<Icon name="arrow_upward" />} disabled={analysisLocked || (useModel && !question.trim())} loading={busy}>
                  {useModel ? tr("Спросить") : tr("Сформировать сводку")}
                </Button>
                {busy && <Button onClick={cancelRequest}>{tr("Отменить запрос")}</Button>}
              </Actions>
            </form>
          </Panel>
          <Panel title={tr("Быстрые вопросы")}>
            <div className="dlp-assistant-prompts">
              {prompts.map((prompt) => (
                <Button key={prompt.question} icon={<Icon name="chevron_right" />} disabled={analysisLocked} onClick={() => void analyze(prompt.question, prompt.focus)}>
                  {prompt.question}
                </Button>
              ))}
            </div>
          </Panel>
        </div>
        <ErrorBar message={error} />
        {busy && <p className="dlp-assistant-progress" role="status">{tr("Ассистент анализирует данные…")}</p>}
        {canceled === 'analysis' && <p className="dlp-assistant-progress" role="status">{tr("Запрос отменён")}</p>}
        <div aria-live="polite" aria-busy={busy}>
          {report && <Findings result={report.result} question={report.question} />}
        </div>
      </div>
    </Page>
  );
}
