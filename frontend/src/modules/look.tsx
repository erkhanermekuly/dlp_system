// What the person at a computer sees of the protection: the window about a refusal (texts in Russian and Kazakh) and
// the watermark over the screen. Both are set here and reach the agents with the policies.
import { useEffect, useState, type CSSProperties } from 'react';
import { api, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { useApp } from '../components/app-context';
import { Button, Checkbox, ErrorBar, Field, FormGrid, Input, MultiSelect, Muted, Note, Panel, Select, Stack, Textarea } from '../components/ui';
import { tr } from '../services/i18n';

const FONTS = ['Segoe UI', 'Arial', 'Verdana', 'Tahoma', 'Calibri', 'Times New Roman'];

/** The window as the extension draws it, with the texts being edited. */
function NoticePreview({ notice }: { notice: Row }) {
  const pair = (ru: string, kk: string) => [ru?.trim(), kk?.trim()].filter(Boolean).join(' · ');
  const cell: CSSProperties = { padding: '6px 0', borderBottom: '1px solid #e5e7eb', fontSize: 13, verticalAlign: 'top' };
  return (
    <div style={{ background: '#fff', color: '#111827', borderRadius: 12, boxShadow: '0 12px 32px rgba(0,0,0,.25)', maxWidth: 480, overflow: 'hidden', fontFamily: '"Segoe UI", system-ui, sans-serif' }}>
      <div style={{ background: 'linear-gradient(90deg,#b91c1c,#dc2626)', color: '#fff', padding: '14px 18px' }}>
        <div style={{ fontSize: 16, fontWeight: 700 }}>{pair(notice.title_ru, notice.title_kk) || '—'}</div>
        <div style={{ fontSize: 12, opacity: 0.9 }}>{tr("University DLP — система предотвращения утечек данных")}</div>
      </div>
      <div style={{ padding: '14px 18px' }}>
        {notice.text_ru && <p style={{ margin: '0 0 2px' }}>{notice.text_ru}</p>}
        {notice.text_kk && <p style={{ margin: '0 0 10px', color: '#4b5563' }}>{notice.text_kk}</p>}
        <table style={{ width: '100%', borderCollapse: 'collapse', marginBottom: 12 }}>
          <tbody>
            <tr>
              <td style={{ ...cell, color: '#6b7280', width: '45%' }}>Категория данных / Дерек санаты</td>
              <td style={cell}>
                <span style={{ background: '#fee2e2', color: '#b91c1c', borderRadius: 999, padding: '1px 9px', fontWeight: 600, fontSize: 12 }}>{tr("ИИН")}</span>
              </td>
            </tr>
            <tr>
              <td style={{ ...cell, color: '#6b7280' }}>Сервис / Сервис</td>
              <td style={cell}>chatgpt.com</td>
            </tr>
            <tr>
              <td style={{ ...cell, color: '#6b7280' }}>Номер / Нөмір</td>
              <td style={cell}>DLP-3F9A21C4</td>
            </tr>
          </tbody>
        </table>
        {(notice.warning_ru || notice.warning_kk) && (
          <div style={{ background: '#fffbeb', border: '1px solid #fcd34d', borderRadius: 8, padding: '8px 12px', color: '#92400e', fontSize: 12.5 }}>
            <b>Предупреждение / Ескерту</b>
            {notice.warning_ru && <p style={{ margin: '4px 0' }}>{notice.warning_ru}</p>}
            {notice.warning_kk && <p style={{ margin: '4px 0 0' }}>{notice.warning_kk}</p>}
          </div>
        )}
      </div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '4px 18px 14px' }}>
        <span style={{ fontWeight: 700, fontSize: 12, color: '#374151' }}>University DLP</span>
        <span style={{ background: '#111827', color: '#fff', borderRadius: 8, padding: '7px 16px', fontWeight: 600, fontSize: 13 }}>Понятно / Түсінікті</span>
      </div>
    </div>
  );
}

function NoticeSettings() {
  const { notify } = useApp();
  const saved = useLoader<Row>(() => api('/settings/user-notice'), []);
  const [notice, setNotice] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (saved.data) setNotice(saved.data);
  }, [saved.data]);
  if (!notice) return <ErrorBar message={saved.error} onRetry={saved.reload} />;
  const set = (key: string) => (_: unknown, data: { value: string }) => setNotice((now) => ({ ...now, [key]: data.value }));
  return (
    <Panel
      title={tr("Окно о запрете")}
      description={tr("Что видит человек, когда отправка в браузере, в ИИ-сервис или мессенджер остановлена: заголовок, текст и предупреждение на русском и казахском. Категория данных, сервис, время и номер события добавляются сами. Текст доходит до агентов вместе с политиками.")}
      actions={
        <Button
          appearance="primary"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              setNotice(await api<Row>('/settings/user-notice', 'PUT', { ...notice, seconds: Number(notice.seconds) }));
              notify(tr("Текст окна сохранён: агенты получат его при следующем обмене"), 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          {tr("Сохранить")}
        </Button>
      }
    >
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 480px)', gap: 24, alignItems: 'start' }}>
        <Stack>
          <FormGrid>
            <Field label={tr("Заголовок (русский)")}>
              <Input value={notice.title_ru} maxLength={100} onChange={set('title_ru')} />
            </Field>
            <Field label={tr("Заголовок (казахский)")}>
              <Input value={notice.title_kk} maxLength={100} onChange={set('title_kk')} />
            </Field>
          </FormGrid>
          <Field label={tr("Текст (русский)")}>
            <Textarea value={notice.text_ru} maxLength={500} rows={2} onChange={set('text_ru')} />
          </Field>
          <Field label={tr("Текст (казахский)")}>
            <Textarea value={notice.text_kk} maxLength={500} rows={2} onChange={set('text_kk')} />
          </Field>
          <Field label={tr("Предупреждение (русский)")}>
            <Textarea value={notice.warning_ru} maxLength={1000} rows={3} onChange={set('warning_ru')} />
          </Field>
          <Field label={tr("Предупреждение (казахский)")}>
            <Textarea value={notice.warning_kk} maxLength={1000} rows={3} onChange={set('warning_kk')} />
          </Field>
          <Field label={tr("Сколько секунд показывать")} hint={tr("От 3 до 120; закрыть можно и раньше")}>
            <Input type="number" min={3} max={120} value={String(notice.seconds)} onChange={set('seconds')} />
          </Field>
        </Stack>
        <Stack>
          <Muted>{tr("Так окно увидит человек:")}</Muted>
          <NoticePreview notice={notice} />
        </Stack>
      </div>
    </Panel>
  );
}

/** A piece of the screen with the watermark as the agent draws it. */
function WatermarkPreview({ mark }: { mark: Row }) {
  const now = new Date();
  const facts: Record<string, string> = {
    user: 'KAZTBU\\aigerim',
    computer: 'BUH-01',
    ip: '10.0.1.25',
    domain: 'KAZTBU',
    date: now.toLocaleDateString('ru-RU'),
    time: now.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }),
  };
  const text = String(mark.text ?? '')
    .replace(/\\n/g, '\n')
    .replace(/\{(\w+)\}/g, (whole, name: string) => facts[name] ?? whole);
  const stepX = Math.max(100, Number(mark.step_x) || 420);
  const stepY = Math.max(60, Number(mark.step_y) || 260);
  const width = 720;
  const height = 380;
  const copies: Array<{ x: number; y: number }> = [];
  for (let row = 0, y = -height / 2; y < height * 1.5; y += stepY, row++) {
    for (let x = -width / 2 + (row % 2 ? stepX / 2 : 0); x < width * 1.5; x += stepX) copies.push({ x, y });
  }
  return (
    <div style={{ position: 'relative', width: '100%', maxWidth: width, height, overflow: 'hidden', borderRadius: 8, background: 'linear-gradient(#f8fafc, #e2e8f0)', border: '1px solid #cbd5e1' }}>
      <div style={{ position: 'absolute', inset: 16, background: '#fff', borderRadius: 6, padding: 16, color: '#334155', fontSize: 13 }}>
        {tr("Ведомость группы ИС-21 · список студентов · рабочий документ")}
      </div>
      {mark.enabled &&
        copies.map((copy, index) => (
          <div
            key={index}
            style={{
              position: 'absolute',
              left: copy.x,
              top: copy.y,
              transform: `rotate(${-Number(mark.angle) || 0}deg)`,
              transformOrigin: 'left top',
              whiteSpace: 'pre',
              pointerEvents: 'none',
              color: mark.color,
              opacity: (Number(mark.opacity) || 12) / 100,
              fontFamily: mark.font,
              fontSize: Number(mark.font_size) || 16,
              lineHeight: 1.35,
            }}
          >
            {text}
          </div>
        ))}
    </div>
  );
}

function WatermarkSettings() {
  const { notify } = useApp();
  const saved = useLoader<Row>(() => api('/settings/watermark'), []);
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);
  const [mark, setMark] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (saved.data) setMark(saved.data);
  }, [saved.data]);
  if (!mark) return <ErrorBar message={saved.error} onRetry={saved.reload} />;
  const set = (key: string) => (_: unknown, data: { value: string }) => setMark((now) => ({ ...now, [key]: data.value }));
  const numbers = ['font_size', 'opacity', 'angle', 'step_x', 'step_y'];
  return (
    <Panel
      title={tr("Водяной знак на экране")}
      description={tr("Полупрозрачная сетка с именем человека, компьютером, адресом, датой и временем поверх всех окон. Работе не мешает и не перехватывает мышь, но видна на фотографии экрана: снимок ведомости телефоном указывает, кто и когда её показывал. Экран при этом не записывается и не читается.")}
      actions={
        <Button
          appearance="primary"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              const body: Row = { ...mark };
              for (const key of numbers) body[key] = Number(mark[key]);
              setMark(await api<Row>('/settings/watermark', 'PUT', body));
              notify(mark.enabled ? tr("Водяной знак включён: он появится на компьютерах при следующем обмене") : tr("Водяной знак выключен"), 'success');
            } catch (problem) {
              notify((problem as Error).message, 'error');
            } finally {
              setBusy(false);
            }
          }}
        >
          {tr("Сохранить")}
        </Button>
      }
    >
      <Stack>
        <Checkbox label={tr("Показывать водяной знак")} checked={Boolean(mark.enabled)} onChange={(_, data) => setMark((now) => ({ ...now, enabled: data.checked }))} />
        <Field label={tr("Текст")} hint={tr("Подстановки: {user} — человек, {computer} — компьютер, {ip} — адрес, {domain} — домен, {date}, {time}. Новая строка — с новой строки.")}>
          <Textarea value={mark.text} maxLength={300} rows={3} onChange={set('text')} />
        </Field>
        <FormGrid>
          <Field label={tr("Шрифт")}>
            <Select value={mark.font} onChange={set('font')}>
              {(FONTS.includes(mark.font) ? FONTS : [mark.font, ...FONTS]).map((font) => (
                <option key={font} value={font}>
                  {font}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={tr("Размер шрифта")}>
            <Input type="number" min={8} max={72} value={String(mark.font_size)} onChange={set('font_size')} />
          </Field>
          <Field label={tr("Непрозрачность, %")} hint={tr("От 3 до 80; обычно 10–20")}>
            <Input type="number" min={3} max={80} value={String(mark.opacity)} onChange={set('opacity')} />
          </Field>
          <Field label={tr("Угол наклона, °")}>
            <Input type="number" min={-90} max={90} value={String(mark.angle)} onChange={set('angle')} />
          </Field>
          <Field label={tr("Шаг по горизонтали, px")}>
            <Input type="number" min={100} max={3000} value={String(mark.step_x)} onChange={set('step_x')} />
          </Field>
          <Field label={tr("Шаг по вертикали, px")}>
            <Input type="number" min={60} max={3000} value={String(mark.step_y)} onChange={set('step_y')} />
          </Field>
          <Field label={tr("Цвет")}>
            <Input type="color" value={mark.color} onChange={set('color')} />
          </Field>
        </FormGrid>
        <FormGrid>
          <Field label={tr("Подразделения")} hint={tr("Пусто вместе с группами — на всех компьютерах")}>
            <MultiSelect aria-label={tr("Подразделения")} value={mark.departments ?? []} onChange={(values) => setMark((now) => ({ ...now, departments: values }))}>
              {(departments.data ?? []).map((department) => (
                <option key={department.name} value={department.name}>
                  {department.name}
                </option>
              ))}
            </MultiSelect>
          </Field>
          <Field label={tr("Группы устройств")}>
            <MultiSelect aria-label={tr("Группы устройств")} value={mark.groups ?? []} onChange={(values) => setMark((now) => ({ ...now, groups: values }))}>
              {(groups.data ?? []).map((group) => (
                <option key={group.name} value={group.name}>
                  {group.name}
                </option>
              ))}
            </MultiSelect>
          </Field>
        </FormGrid>
        <Muted>{tr("Так водяной знак ляжет поверх экрана:")}</Muted>
        <WatermarkPreview mark={mark} />
        <Note>{tr("Водяной знак рисует агент 0.9.5 и новее, в сеансе человека за компьютером. Печатные документы он не помечает.")}</Note>
      </Stack>
    </Panel>
  );
}

export function LookSettings() {
  return (
    <Stack>
      <NoticeSettings />
      <WatermarkSettings />
    </Stack>
  );
}
