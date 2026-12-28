# API для внешних систем

Сервер University DLP отдаёт один REST API: им пользуется консоль, агенты и внешние системы — Service Desk, SIEM,
которая забирает данные сама, системы отчётности университета (ТЗ 2.1, AP-01, IG-03).

## Описание

- `GET /api/v1/openapi.json` — описание API в формате OpenAPI 3.1. Оно строится по таблице маршрутов работающего
  сервера, поэтому в нём ровно те маршруты, что есть, и для каждого сказано, как обращающийся подтверждает, кто он
  (`session` — сессия консоли, `apiToken` — токен внешней системы, `agentToken` — токен агента), и какое право нужно
  (`x-permission`). Данные, на которые опираются интеграции — событие, список событий, инцидент, пакет событий, ошибка,
  — описаны схемами; контрактные тесты сверяют с ними настоящие ответы сервера.
- Снимок описания текущей версии — [docs/openapi.json](openapi.json).
- Версия API — в пути: `/api/v1/…`. Ответ с ошибкой — JSON `{"detail": …}` с кодом 401 (не выполнен вход, токен
  недействителен или отозван), 403 (нет права), 404, 409, 413, 422 (неверные данные), 429.

## Токен внешней системы

1. «Администрирование → Интеграции → Токены API внешних систем → Выдать токен»: название системы, права и срок.
   Токен показывается один раз; на сервере хранится только его хеш.
2. Права токена — только чтение и работа расследования: `read` (события, инциденты, устройства), `reports`, `export`
   (выгрузки CSV и PDF), `audit` (журнал аудита), `investigate` (действия по инцидентам), `devices`. Управление
   пользователями, настройками, политиками и интеграциями токену не выдаётся.
3. Внешняя система передаёт токен в каждом запросе:

   ```
   GET /api/v1/events?since=2026-11-01T00:00:00.000000%2B00:00&channel=usb
   Authorization: Bearer dlpapi_…
   ```

4. Всё, что система делает, записывается в журнал аудита от имени `api:<название системы>` (название обрезается до
   ширины логина, 100 знаков вместе с `api:`). Токен отзывается кнопкой «Отозвать» и перестаёт действовать сразу; токен
   со сроком перестаёт действовать сам.
5. Токен не принадлежит подразделению: отчёты и выгрузки с правом `reports` или `export` охватывают все подразделения,
   даже без права `read`.

Маршруты сессии консоли (`/api/v1/auth/…`) токену недоступны: они для людей. По той же причине токен не отмечает
уведомления прочитанными (`POST /api/v1/notifications/{id}/read` отвечает 403): отметка ведётся для каждого человека.
## Команда удаления Windows-агента

`POST /api/v1/endpoints/{endpoint_id}/allow-uninstall` требует сессию с правом `agent_uninstall` и ввод пароля не раньше
чем 5 минут назад. Право есть у всех, кому доступны устройства (`devices`), либо только у перечисленных в
`DLP_AGENT_UNINSTALL_OFFICER_IDS`. Токену API команда недоступна. Оба поля необязательны, тело `{}` ставит команду:

- `minutes` — сколько команда ждёт компьютер, от 1 до 43200 (по умолчанию 43200, то есть 30 дней); 0 отменяет ожидающую;
- `reason` — основание для журнала аудита, до 500 символов.

Команда ставится любому компьютеру Windows, в том числе отключённому и с отозванной регистрацией. Ответ 409: команда уже
ждёт, агент её уже принял (при отмене) или это компьютер не с Windows. Ответ и карточка устройства содержат
`removal_state`: `""`, `waiting`, `needs_update`, `unsupported`, `running`, `removed` или `failed`.
[Что означают состояния и кому доступно удаление](agent-deployment.md#5-удаление-ag-08)

## Получение данных

- Карточка устройства `GET /api/v1/endpoints/{endpoint_id}` (право `read`) содержит `agent_diagnostics`.
  В объекте указаны `last_heartbeat_at` и `last_rejected_at` (время ISO 8601 либо `null`),
  `heartbeat_state` (`fresh`, `stale` или `missing`) и `timeout_seconds` (порог свежести отчёта).
  `agent_last_contact_at` учитывает также успешные запросы политик и событий.
- События: `GET /api/v1/events` — поиск по тексту `q`, пользователю `username`, компьютеру `endpoint_id`, подразделению
  `department`, каналу `channel`, политике `policy_id`, критичности `severity`, периоду `since`/`until`, хешу файла
  `hash`; `limit` (до 500) и `offset`. Границы периода — моменты ISO 8601 с часовым поясом
  (`2026-11-20T00:00:00+05:00`, `…Z`), обе включаются; значение без пояса — ответ 422. Пользователь `username`
  находится в любом написании: `KAZTBU\Айгерим`, `айгерим@kaztbu.edu.kz` и `Айгерим` — одна учётная запись. Поле
  `enforcement_status` каждого события — одно из audit, allowed, blocked, approval_pending, failed, not_inspected;
  `blocked` — только подтверждённая механизмом блокировка.
- Инциденты: `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}`, действие —
  `POST /api/v1/incidents/{incident_id}/actions` (право `investigate`). Карточка инцидента содержит его события, самые
  новые первыми: страницу `events` (`events_limit` до 500, по умолчанию 500; `events_offset`) и их число `events_total`.
  Список принимает включительные `since` и `until` по времени регистрации инцидента.
- ИИ-ассистент: `POST /api/v1/assistant/analyze` (право `read`). Тело JSON содержит `question` (1–2000 символов),
  `language` (`ru` по умолчанию, `kk` или `en`), необязательный UUID `incident_id` и необязательный `focus`
  (`overview`, `priority`, `trends`). Ответ содержит `answer`, `mode` (`ai` или `local`), `model_status`
  (`ready`, `unconfigured`, `unavailable`), `coverage` с числом доступных инцидентов, компьютеров и политик
  (`incidents`, `endpoints`, `policies`) и `sources` с идентификаторами и номерами карточек (`id`, `number`).
  Для общей сводки сервер возвращает `project` с полями `open_incidents`, `unassigned_incidents`,
  `active_policies`, `silent_endpoints`. Для выбранного инцидента возвращается `incident` с
  полями `number`, `severity`, `status`, `event_count` и `channels`. Сводки в режиме `local` рассчитываются по данным базы.
  Выбор недоступного инцидента даёт 404.
  `POST /api/v1/assistant/query` (право `read`) принимает те же поля, а также `days` и `use_model`.
  `days` задаёт период в 7, 30 или 90 суток до запроса по времени регистрации инцидентов.
  Значение 0 или отсутствие поля включает всю историю. Ненулевой период применим к общей сводке
  и возвращается в поле `days`. Запрос с `use_model: false` формирует встроенную сводку без обращения
  к модели и возвращает `mode: local` и `model_status: skipped`.
  `GET /api/v1/assistant/status` (право `read`) возвращает `model_status` (`configured`, `unconfigured` или
  `unavailable`) и для настроенной модели поля `model` и `provider` (`local` или `remote`). Запрос читает
  конфигурацию без обращения к модели. `POST /api/v1/assistant/test` (право `read`, без тела) отправляет
  фиксированный тестовый запрос без данных DLP и возвращает те же поля со статусом `ready`, `unconfigured`
  или `unavailable`. Проверка и анализ используют общий лимит одновременно выполняемых запросов.
- Документы PDF (`events.pdf`, `incidents.pdf`, `endpoints.pdf`, `operational.pdf` — право `export`; `audit.pdf` — право `audit`;
  `GET /api/v1/incident-documents/journal.pdf`) — официальные документы с регистрационным номером; каждый записывается
  в журнал выданных документов (`GET /api/v1/issued-documents`, право `read`) с контрольной суммой SHA-256, и файл
  проверяется по ней и запечатанной записи о выдаче в журнале аудита. `POST /api/v1/incident-documents/verify`
  принимает один файл размером до 100 МиБ в поле `file` формы `multipart/form-data`.
- Выгрузки: `GET /api/v1/reports/events.csv|.pdf`, `incidents.csv|.pdf`, `endpoints.csv|.pdf` (право `export`). Файл
  событий или инцидентов содержит не больше 10 000 самых новых строк (PDF событий — 2000); если подходящих больше,
  последняя строка файла говорит, сколько из скольких выгружено. Заголовок ответа CSV `X-Total-Count` — число всех
  подходящих строк. Выгрузка инцидентов принимает `q`, `view` (`all`, `open`, `unassigned`, `mine`), `status`, `severity`,
  `endpoint_id`, `department`, `since` и `until`. Список и выгрузки устройств принимают одни и те же фильтры `q` (по имени
  компьютера), `department`, `group` и `status`. Выгрузка содержит все подходящие устройства, список — до 1000.
- `GET /api/v1/reports/summary` и `GET /api/v1/reports/operational` (право `reports`) возвращают использованные включительные
  `since` и `until` в UTC, а также `utc_offset_hours` организации. Без явных границ `days` задаёт число календарных дней
  организации с сегодняшним днём до момента расчёта. Для обзора по умолчанию 7 дней, максимум 90; для оперативного
  отчёта 30 и 365 соответственно. Явный период до 365 календарных дней можно передать обоим отчётам
  и `GET /api/v1/reports/operational.pdf`. `department` ограничен правами пользователя. Массивы `offline`, `outdated` и
  `policy_errors` содержат до 500 строк, `investigations.results` — до 100. Поля `offline_total`, `outdated_total`,
  `policy_errors_total` и `investigations.results_total` содержат полное число строк. Поле `channel_incidents` обзорной
  сводки содержит число новых инцидентов периода по каналу политики и критичности, например `{"usb": {"high": 3}}`.
  Каналов и уровней без инцидентов в нём нет; инцидент удалённой политики в это поле не входит.
- Журнал аудита и `GET /api/v1/reports/audit.pdf` принимают `since` и `until` по времени записи аудита. Журнал актов
  (`GET /api/v1/incident-documents/journal.pdf`, право `export`) применяет эти границы по времени выдачи акта. Границы
  включаются. PDF аудита и актов содержит до 2000 самых новых подходящих записей.
- Сотрудники: `GET /api/v1/people` — учётные записи событий с числом срабатываний, отказов, инцидентов и уровнем
  риска (`score`, `level`: critical, high, medium, low, none) за `days` дней (1–365, по умолчанию 30); фильтры `q`,
  `level`, `department`, страницы `limit`/`offset`; в ответе `model` — веса, из которых складывается уровень.
  `GET /api/v1/people/{account}` — карточка: каналы, дни, политики, инциденты и последние срабатывания (право `read`).
- Согласования отправки через браузер (PL-04): `GET /api/v1/web-approvals` (`view`: pending, approved, rejected, all),
  решение — `POST /api/v1/web-approvals/{request_id}/decision` с `decision` (approved или rejected), `comment` и
  сроком `hours` (1–720); отзыв — `POST …/{request_id}/revoke` (право `investigate`).
- Карантин агентов: `GET /api/v1/quarantine` (`view`: kept, waiting, released, all), решение вернуть файл —
  `POST /api/v1/quarantine/{item_id}/release` с `reason`, отмена до выполнения — `POST …/{item_id}/cancel` (право
  `devices`). У файла, убранного из папки облачного диска, `cloud_provider` называет программу (`onedrive`,
  `google_drive`, `dropbox`, `yandex_disk`, `mailru_cloud`, `icloud`, `cloud`), `serial` пуст.
- Журнал учёта событий и инцидентов (шаблон университета): запись инцидента — `GET /api/v1/incidents/{incident_id}/journal`
  (`number`, `year`, `code`: пусто, `violation`, `incident` или `false_positive` по статусу; `letter`: Л, Н, И), итог
  рассмотрения — `PUT` туда же с `code` (`violation`, `incident` или пусто) и, для `violation` или `incident`, `notice_date`
  (`ГГГГ-ММ-ДД`) и `notice_number` (право `investigate`); журнал за год документом —
  `GET /api/v1/incident-journal.pdf?year=2026` (право `export`, до 5000 первых записей в регистрационном порядке).
  `since` и `until` ограничивают время регистрации. Реквизиты документов
  (`/api/v1/settings/incident-documents`) дополнены полями `regulation_number`, `regulation_date`, `journal_index`,
  `journal_retention`.
- Папки облачных дисков: место действия файловой политики `location: "cloud"`; события агента `file.cloud_write`
  (запись в папку) и `file.inspected` несут `cloud_sync: true` и `cloud_provider`, перечень найденных папок —
  `agent.cloud_folders`; возможность агента — `file.cloud`.
- Поток в SIEM без опроса — получатели «Пользователи и роли → Внешние системы» (syslog CEF/JSON, веб-хук, Telegram).
