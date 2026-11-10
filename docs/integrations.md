# Источники событий

В «Управление защитой → Интеграции» создайте отдельный источник для email/web/print и разрешённых endpoint UUID. Токен показывается один раз. Отзыв сразу прекращает приём. POST /api/v1/integrations/{id}/events/{endpoint_id} использует Authorization: Bearer TOKEN и ту же схему events:batch. Иной канал/устройство отвергается.

Адаптер запускается явно с утверждённым журналом. Токен — только в защищённом окружении DLP_INTEGRATION_TOKEN, не в аргументах/репозитории:

```sh
python -m app.collectors --server https://dlp.university.example --integration-id ID --endpoint-id UUID --file /var/log/squid/access.log --checkpoint /var/lib/dlp/squid-checkpoint.json --format squid --follow
```

Форматы: squid — native access.log; postfix-json — JSONL с timestamp (ISO UTC/offset) и message (строка Postfix); jsonl — event_type, occurred_at, username и details для утверждённого печатного/иного коллектора. HTTP допускается только loopback.

Checkpoint сохраняется атомарно после ACK. ID детерминирован источником, идентичностью файла, смещением и хешем строки. Поддержаны обнуление/ротация файла. Неисправная строка или отсутствие ACK не продвигают checkpoint. Максимум строки 64 KiB.

Адаптер Squid сохраняет домен, метод, код прокси, время и объём ответа; путь/параметры URL не отправляются. POST в журнале не объявляется доказанным upload. Postfix сохраняет домен получателя, queue ID и статус доставки без локальной части адреса и тела письма. Все журнальные адаптеры отправляют audit; они не доказывают блокировку и не выполняют TLS interception.

Формат Squid проверен по https://wiki.squid-cache.org/Features/LogFormat. Настоящие источники университета и их сопоставление рабочим станциям ещё не подключены.
