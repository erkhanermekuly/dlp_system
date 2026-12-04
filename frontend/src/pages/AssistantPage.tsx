import { useEffect, useRef, useState } from 'react';
import { Icon } from '../components/icons';
import { Actions, Button, ErrorBar, Field, Link, Page, Panel, Stack, Textarea, ToneBadge } from '../components/ui';
import { api, ApiError, query } from '../services/api';
import { routeParams } from '../services/hooks';
import { language, tr } from '../services/i18n';
import { formatNumber } from '../services/labels';

type Focus = 'overview' | 'priority' | 'trends';

interface Analysis {
  answer: string;
  mode: 'local' | 'ai';
  model_status?: 'ready' | 'unconfigured' | 'unavailable';
  coverage: { incidents: number; policies: number; endpoints: number };
  sources: { id: string; number: string }[];
}

const projectPrompts: { question: string; focus: Focus }[] = [
  { question: tr("Каково текущее состояние DLP?"), focus: 'overview' },
  { question: tr("Какие инциденты проверить в первую очередь?"), focus: 'priority' },
  { question: tr("Как менялось число инцидентов?"), focus: 'trends' },
];

const incidentPrompts = [
  { question: tr("Что известно об этом инциденте?") },
  { question: tr("Что проверить в первую очередь?") },
];

const modelStatus = {
  unconfigured: tr("Требуется настройка ИИ-модели."),
  unavailable: tr("ИИ-модель временно недоступна."),
};

function Findings({ result, question }: { result: Analysis; question: string }) {
  const { coverage, mode, model_status: status, sources } = result;
  const counts: [string, number][] = [
    [tr("Инциденты"), coverage.incidents],
    [tr("Политики"), coverage.policies],
    [tr("Устройства"), coverage.endpoints],
  ];

  return (
    <Panel
      title={tr("Результат анализа")}
      actions={<ToneBadge tone={mode === 'ai' ? 'brand' : 'informative'}>{mode === 'ai' ? tr("Ответ ИИ-модели") : tr("Локальный анализ по правилам")}</ToneBadge>}
    >
      <Stack>
        <p className="dlp-assistant-question">{question}</p>
        {mode === 'local' && status && status !== 'ready' && <p className="dlp-muted dlp-assistant-status">{modelStatus[status]}</p>}
        <p className="dlp-assistant-answer">{result.answer}</p>
        <dl className="dlp-assistant-coverage" aria-label={tr("Данные для анализа")}>
          {counts.map(([label, count]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{formatNumber(count)}</dd>
            </div>
          ))}
        </dl>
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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [report, setReport] = useState<{ result: Analysis; question: string }>();
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), []);

  const analyze = async (prompt: string, focus?: Focus) => {
    const text = prompt.trim();
    if (!text || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setQuestion(text);
    setBusy(true);
    setError('');
    setReport(undefined);
    try {
      const result = await api<Analysis>('/assistant/analyze', 'POST', { question: text, language, incident_id: incidentId, focus }, { signal: controller.signal });
      if (!controller.signal.aborted) setReport({ result, question: text });
    } catch (problem) {
      if (!controller.signal.aborted) setError(problem instanceof ApiError ? problem.message : tr("Не удалось выполнить запрос"));
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  };

  const title = incidentId ? (incidentNumber ? tr("Инцидент {0}", incidentNumber) : tr("Разбор инцидента")) : tr("Все доступные инциденты");
  const prompts: { question: string; focus?: Focus }[] = incidentId ? incidentPrompts : projectPrompts;

  return (
    <Page
      title={tr("ИИ-ассистент")}
      description={tr("Сводка по DLP, приоритеты расследования и разбор инцидентов.")}
      actions={incidentId && <Button href="#/assistant?scope=project">{tr("Перейти к обзору DLP")}</Button>}
    >
      <div className="dlp-assistant">
        <div className="dlp-assistant-inputs">
          <Panel title={title} description={incidentId ? undefined : tr("История доступных инцидентов и текущее состояние DLP.")}>
            <form
              className="dlp-stack"
              onSubmit={(event) => {
                event.preventDefault();
                void analyze(question);
              }}
            >
              <Field label={tr("Вопрос ассистенту")}>
                <Textarea value={question} onChange={(_, data) => setQuestion(data.value)} maxLength={2000} rows={3} disabled={busy} />
              </Field>
              <Actions>
                <Button type="submit" appearance="primary" icon={<Icon name="arrow_upward" />} disabled={!question.trim()} loading={busy}>
                  {tr("Спросить")}
                </Button>
              </Actions>
            </form>
          </Panel>
          <Panel title={tr("Быстрые вопросы")}>
            <div className="dlp-assistant-prompts">
              {prompts.map((prompt) => (
                <Button key={prompt.question} icon={<Icon name="chevron_right" />} disabled={busy} onClick={() => void analyze(prompt.question, prompt.focus)}>
                  {prompt.question}
                </Button>
              ))}
            </div>
          </Panel>
        </div>
        <ErrorBar message={error} />
        {busy && <p className="dlp-assistant-progress" role="status">{tr("Ассистент анализирует данные…")}</p>}
        <div aria-live="polite" aria-busy={busy}>
          {report && <Findings result={report.result} question={report.question} />}
        </div>
      </div>
    </Page>
  );
}
