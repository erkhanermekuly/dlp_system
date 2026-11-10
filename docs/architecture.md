# Архитектура 0.4.0

```mermaid
flowchart LR
  UI[React: КазУТБ DLP] -->|HTTPS + session| TLS[Nginx]
  A[Windows .NET agent] -->|HTTPS + agent token| TLS
  C[Scoped log collectors] -->|HTTPS + integration token| TLS
  TLS --> API[FastAPI]
  API --> P[Published policy snapshots]
  API --> I[Events / incidents / notifications]
  API --> DB[(PostgreSQL)]
  API --> E[Encrypted evidence]
  API --> H[HMAC audit chain]
  A --> Q[(DPAPI SQLite queue)]
  A --> X[Bounded parser process]
```

Сервер — модульный монолит. main.py содержит протокол/основные API, enterprise.py — платформенные функции, platform.py — публикации/аудит/доверие, classification.py — классификаторы, collectors.py — явные журнальные адаптеры. SQLite только для локального запуска, PostgreSQL — для сети. Миграции 0001–0007 принимают исходную unversioned v0.1 базу через явный stamp и добавляют новые сущности.

Таблицы 0.2: policy_publications, policy_reviews, trusted_devices, approval_requests, evidence, notifications, notification_reads, integrations, settings, user_security, audit_seals, agent_releases, enforcement_tests, enrollment_receipts.

С 0.4.0 (миграция 0007) сущности раздела 10 ТЗ хранятся реляционно: roles, permissions, role_permissions, user_roles, departments, endpoint_groups, endpoint_group_members, device_inventory, policy_assignments, incident_events, incident_actions, agent_versions. Права пользователя — объединение прав всех его ролей; устройство может входить в несколько групп. Списки `event_ids` и `history` в инциденте продолжают заполняться ради совместимости API. Подробно — [data-model.md](data-model.md).

Модули 0.4.0: registry.py — общие операции со справочниками, ролями, группами, версиями и реестром носителей; registry_api.py — их маршруты, отзыв регистрации и история устройства; reports_api.py — отчёты раздела 8.5 ТЗ и выгрузки CSV. Сводка главной страницы и очистка по сроку хранения выполняются запросами к базе без загрузки событий в память.

Агент получает только опубликованные назначения. Черновик не отзывает действующий снимок. Серверная идентичность определяет endpoint события; заявленный агентом trusted не принимается. Сервер проверяет серийный номер по своему реестру с учётом срока, подразделения и группы; подключение носителя без серийного номера считается недоверенным. Политика с датой начала действия выдаётся агентам только после наступления этой даты. Пакеты до 100 событий, UUID уникален, ACK включает accepted/duplicates. На PostgreSQL пакеты одного устройства сериализуются; изменения событий и инцидентов коммитятся вместе.

Автоматическая инспекция выполняется в агенте только для разрешённого канала и выбранных каталогов. Исходный текст не отправляется. Передаются классификаторы/счётчики и ссылки на совпавшие версии локальных keyword/regex правил. Отдельная ручная серверная инспекция не сохраняет загруженный документ. Доказательства загружаются явно и шифруются независимо.

OpenAPI: /openapi.json и /docs. Снимок: docs/openapi.json. Ошибки 401/403/409/413/422/429 не маскируются под успешное применение политики. Дополнительные API описаны в схеме: auth/security/sessions/recovery-codes, trusted-devices, approvals, notifications, evidence, integrations, settings/retention, audit-integrity, metrics/prometheus, agent-releases, enforcement-tests и agents/update. В 0.4.0 добавлены departments, endpoint-groups, endpoints/{id}/groups, endpoints/{id}/unregister, endpoints/{id}/history, device-inventory, agent-versions, roles, reports/operational, reports/incidents.csv и reports/endpoints.csv. Ответ на пакет событий содержит поле notices для политик с уведомлением пользователя.

Служебные метрики используют отдельный bearer-токен, не браузерную сессию. PostgreSQL runtime не владеет схемой; migrate-контейнер применяет схему и grants отдельно. Настройка внешнего SIEM, AD/SSO и конкретных шлюзов зависит от инфраструктуры университета.

Оперативный монитор: watchdog.py, маршруты и проверяемые снимки: operations_api.py. Новые таблицы: operational_alerts, backup_runs, user_access_state. Фоновая задача не выполняет внешнюю отправку сообщений и не меняет политики Windows.
