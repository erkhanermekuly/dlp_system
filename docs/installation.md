# Развёртывание

## Локальный запуск

`start.cmd` запускает сервер на loopback 8000. Пароль — `data/local-admin.txt`. Не публикуйте этот файл. Ключ шифрования MFA — `data/mfa.key`. При удалении ключа существующие секреты MFA становятся недоступны. Обязательно сохраняйте ключ отдельно от резервной копии БД.

SQLite применяется только для разработки. Для новой локальной базы миграции можно проверить так:

```powershell
$env:PYTHONPATH='backend'
$env:DATABASE_URL='sqlite:///./data/local.db'
.venv/Scripts/python -m alembic upgrade head
.venv/Scripts/python -m alembic check
```

## Сервер PostgreSQL/TLS

1. Подготовьте Linux VM для приложения и отдельную VM для PostgreSQL в Proxmox. Начальные ресурсы из ТЗ следует подтвердить нагрузочным тестом; отправная точка для приложения — 4 vCPU/8 GB RAM, для БД — 4 vCPU/8 GB RAM и отдельный диск данных.
2. Установите Docker Engine/Compose. Ограничьте SSH административной сетью. Откройте агентам и администраторам только TCP 443. PostgreSQL доступен только серверу приложения.
3. Скопируйте `.env.example` в `.env`. Заполните независимые случайные POSTGRES_PASSWORD и DLP_ADMIN_PASSWORD длиной от 24 символов (URL-safe символы). Создайте Fernet-ключ командой из примера. Защитите `.env` правами 600.
4. Поместите сертификат, доверенный рабочими станциями, в `deployment/tls/fullchain.pem`, приватный ключ — `privkey.pem`. Приватный ключ и каталог исключите из Git. Агент не отключает проверку сертификатов.
5. Выполните `docker compose up -d --build`. Сначала применяются Alembic-миграции, затем запускается API; администратор создаётся при первом запуске. Зайдите по HTTPS и настройте MFA.
6. Compose по умолчанию помещает БД в изолированную Docker-сеть одного хоста — это профиль пилота. Для двух VM используйте внешний адрес PostgreSQL в DATABASE_URL, TLS БД и межсетевые правила; не выставляйте порт БД публично.
7. Проверьте `/api/v1/health`, регистрацию тестового агента, audit, резервирование и восстановление. Docker/Proxmox-развёртывание в текущей среде не выполнялось.

Дополнительные переменные 0.2: DLP_DB_PASSWORD, DLP_EVIDENCE_KEY, DLP_AUDIT_KEY, DLP_METRICS_TOKEN. Независимые секреты можно создать `python deployment/init-config.py` (не перезаписывает .env). Миграции выполняет отдельный контейнер migrate; API использует dlp_runtime.

Стек зафиксирован файлами `backend/requirements.txt`, `frontend/package-lock.json`, `agent-windows/packages.lock.json`. Перед промышленным релизом повторите аудит зависимостей и зафиксируйте контейнеры digest-значениями в реестре университета.

## Агент Windows

Исходники проверены на Windows x64 с .NET SDK 10.0.403. Сборка и самопроверка:

```powershell
dotnet build agent-windows -c Release
dotnet run --project agent-windows -c Release -- --self-test
dotnet publish agent-windows -c Release -r win-x64 --self-contained true -o agent-windows/publish -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

Интерактивный пилот без установки службы:

```powershell
$env:DLP_SERVER_URL='https://dlp.university.example/'
$env:DLP_ENROLLMENT_TOKEN='<одноразовый токен из консоли>'
$env:DLP_WATCH_DIRECTORIES='C:\University\ApprovedTestData'
dotnet run --project agent-windows -c Release
```

Каталоги явно выбирает администратор. По умолчанию файловое наблюдение выключено. Если для канала нет назначенной активной политики, события файлов/томов не собираются. Для пробного наблюдения томов используйте условие «любое событие канала»: агент получает доступные serial/model/PNP через WMI, а доверие определяет сервер. Если серийный номер прочитать не удалось, подключённый том считается недоверенным: условие untrusted срабатывает, в событии стоит `trust_basis=no_serial`.

По умолчанию данные агента хранятся в `%ProgramData%\UniversityDlp`. Для интерактивного теста без административных прав задайте DLP_AGENT_DATA на доступный тестовый каталог. Не используйте одну идентичность для нескольких компьютеров.

Публикуемый EXE должен быть подписан доверенным Authenticode-сертификатом организации. Из повышенного PowerShell:

```powershell
.\agent-windows\install.ps1 -ServerUrl 'https://dlp.university.example/' -EnrollmentToken '<token>' -WatchDirectories 'C:\University\ApprovedTestData'
```

Скрипт требует валидную подпись, устанавливает обычную видимую службу и ограничивает ACL локальных данных. После подтверждения регистрации удалите DLP_ENROLLMENT_TOKEN из Environment реестра службы. Этот установщик и работа под LocalSystem требуют отдельной проверки на целевой ОС; в текущей проверке агент запускался интерактивно.

Удаление: `agent-windows/uninstall.ps1` от администратора. Дополнительный `-RemoveLocalData` удаляет локальную очередь и идентичность. Сначала согласуйте сохранение недоставленных событий. Отзовите устройство в консоли. Служба не скрывается, системные политики безопасности не изменяются.

Переменные: DLP_SERVER_URL, DLP_ENROLLMENT_TOKEN, DLP_AGENT_DATA, DLP_WATCH_DIRECTORIES (через `;`), DLP_POLL_SECONDS (5–300, по умолчанию 60). Реальные значения не сохраняйте в Git.

## Резервирование и восстановление

На Linux: `sh deployment/backup.sh /secure-backups`. На Windows с Docker: `deployment/backup.ps1`. Сохраняются PostgreSQL custom-format dumps. Отдельно резервируйте .env, MFA-ключ, TLS-ключи, релиз и настройки внешних интеграций. Архивы шифруйте средствами университета.

Тест восстановления выполняется в отдельной изолированной БД:

```sh
docker compose cp /secure-backups/dlp-YYYYMMDD-HHMMSS.dump db:/tmp/restore.dump
docker compose exec db createdb -U dlp dlp_restore_test
docker compose exec db pg_restore -U dlp -d dlp_restore_test --exit-on-error /tmp/restore.dump
docker compose exec db psql -U dlp -d dlp_restore_test -c 'SELECT count(*) FROM policies;'
```

Затем подключите изолированный экземпляр API к восстановленной базе и проверьте вход с MFA, версии политик, связи событий, инциденты и аудит. Только после этого резервная копия считается проверенной. Цели RPO 24ч/RTO 8ч пока не измерены.


## Возможности 0.2

См. [USB](usb-enforcement.md), [обновления](updates.md), [интеграции](integrations.md) и [протокол проверок](test-report.md). Установщик принимает UpdatePublicKeyFile, UpdateSignerThumbprint, EnableAutoUpdate и EnableUsbEnforcement; последние флаги не включены по умолчанию. Автоматизацию backup/retention включайте только после утверждения сроков: systemd service/timer-файлы подготовлены, но не активировались.

Проверены отдельный native PostgreSQL 17.11, восстановление API/аудита/доказательства и ограниченная runtime-роль. Docker daemon/Proxmox/TLS в сети университета ещё не проверены. Цели RPO/RTO/SLA не подтверждаются коротким локальным тестом.


Сервер/панель и агент имеют отдельные версии. Оперативный монитор, метаданные резервирования и управление ролями описаны в [operational-control.md](operational-control.md).

## Обновление до 0.4.0 / агент 0.2.2

Сервер: остановите его, сделайте резервную копию базы, запустите `start.cmd` (локально) или `docker compose up -d --build`. Шаг миграций применит ревизию 0007 и перенесёт существующие данные в новые таблицы; в PostgreSQL шаг `app.grants` выдаст права на них роли `dlp_runtime`. После обновления целевая версия агента равна 0.2.2: компьютеры с 0.2.1 будут показаны как устаревшие, пока вы не обновите их или не измените целевую версию в «Управление защитой → Версии агента».

Агент 0.2.2 совместим с очередью и идентичностью 0.2.1: файл очереди обновляется при первом запуске. Новые параметры установщика:

- `-EnableUserNotices` задаёт `DLP_USER_NOTICES_ENABLED=true`. Без него агент не показывает сотруднику никаких сообщений, даже если политика этого просит. Проверка на компьютере: `UniversityDlp.Agent.exe --test-notice` покажет окно на четыре секунды в консольном сеансе.
- Установщик настраивает штатное восстановление службы Windows: перезапуск через 1 минуту, 1 минуту и далее каждые 5 минут.

Изменения каталогов больше не считаются файловыми событиями. Собранный EXE по-прежнему не подписан; установка службой требует подписи Authenticode университета.
