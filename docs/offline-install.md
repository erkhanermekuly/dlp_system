# Установка без интернета: комплект и Ansible

Этот документ — для ТЗ 2.1, требования **DP-02** («Развёртывание автоматизировано (Ansible); установка с нуля по
инструкции занимает не более 4 часов») и **LC-04** («Установка возможна без доступа в интернет»).

Сервер University DLP ставится на чистый Ubuntu 24.04 или AlmaLinux 9 одной командой, без Docker. Всё нужное —
программы, консоль, распознавание текста, пакеты PostgreSQL, nginx, межсетевого экрана и сам Ansible — лежит в одном
архиве. Сервер при установке в сеть не выходит.

## Что получится на сервере

| Что | Где | Как защищено |
|---|---|---|
| PostgreSQL 16 | пакеты системы, служба `postgresql` | только локальный сокет для ролей DLP, пароли SCRAM; схемой владеет роль `dlp`, сервер работает под отдельной ролью `dlp_runtime` с минимальными правами (журнал аудита — только чтение и добавление) |
| Сервер `dlp-server` | `/usr/local/bin`, служба `university-dlp` | своя учётная запись `university-dlp` без входа в систему; слушает только `127.0.0.1:8000`; система для него только для чтения, кроме `/var/lib/university-dlp`; без привилегий, без доступа к устройствам и ядру (`systemd-analyze security`: 1.4 из 10, «OK») |
| Шаг миграций | служба `university-dlp-migrate` | запускается перед каждым стартом сервера: обновляет схему от имени владельца и выдаёт права роли `dlp_runtime` (`dlp-server grants`) |
| Консоль | `/usr/local/share/university-dlp/console` | раздаёт сам сервер |
| Шлюз nginx | служба `nginx`, порт 443 | TLS 1.2/1.3; настройки взяты из `deployment/nginx.conf` (те же лимиты и тайм-ауты, что в установке на Docker); проверяет клиентские сертификаты агентов (взаимный TLS) по `/etc/university-dlp/tls/agent-ca.pem` |
| Распознавание текста (Tesseract 5.5) | `/opt/university-dlp/ocr` | своя сборка только из компонентов с разрешительными лицензиями (ТЗ LC-01; [deployment/ocr](../deployment/ocr/README.md)), а не пакеты системы: те тянут libtiff → libjbig под GPL-2.0. Казахский, русский, английский; проверка документа в консоли читает текст на картинках и сканах. Принадлежит root, службе — только чтение |
| Ключи | `/etc/university-dlp/keys` | созданы один раз на этом сервере; читает только root; службе systemd передаёт их в её личную папку (`LoadCredential`) |
| Пароли и токены | `/etc/university-dlp/secrets` | только root |
| Сертификат | `/etc/university-dlp/tls` | свой сертификат или центр сертификации установки |
| Данные | `/var/lib/university-dlp` | записи экрана и рабочие файлы сервера |
| Разбор документов | `university-dlp-inspect.socket` | каждый документ читает отдельный процесс `university-dlp-inspect@`: без сети, со своей временной учётной записью, без доступа к данным и ключам сервера, с ограничением памяти (1 ГБ) и процессора; на документ — 15 с, одновременно — 4 документа, остальные ждут очереди (ТЗ CI-10) |
| Резервные копии | `/var/backups/university-dlp` | каждый день в 02:00: логическая копия базы и полная физическая копия (base backup), обе зашифрованы ключом `keys/backup.key`; хранятся 30 дней |
| Архив журнала PostgreSQL | `/var/backups/university-dlp-wal` | каждый заполненный сегмент журнала — сразу, и не реже раза в 5 минут; зашифрован ключом `/etc/university-dlp/wal/wal.key`, который читает только PostgreSQL. Вместе с ежедневной физической копией восстанавливает базу на любой момент (ТЗ DP-03) |
| Проверка восстановления | таймер `university-dlp-restore-check` | после установки и затем раз в квартал свежая физическая копия с архивом журнала восстанавливается во временный PostgreSQL и проверяется; результат — в консоли (ТЗ DP-05) |
| Очистка по срокам хранения | таймер `university-dlp-maintenance` | выключен, пока вы его не включите (удаляет данные безвозвратно) |
| Межсетевой экран | ufw (Ubuntu) или firewalld (AlmaLinux) | входящие соединения закрыты, кроме TCP 443; SSH — только из сетей, которые вы укажете |

## Что нужно

**Сервер:** Ubuntu 24.04 или AlmaLinux 9 (подойдут Rocky/RHEL 9), архитектура x86_64, только что установленная
система, вход под root или через sudo. Отправная точка по ресурсам из ТЗ — 4 vCPU, 8 ГБ памяти; места на диске под
базу и записи экрана. На AlmaLinux SELinux остаётся включённым: установка сама выставляет то, что нужно nginx.

**Для сборки комплекта** — компьютер с интернетом, на котором есть та же система, что на сервере (можно в WSL или
в виртуальной машине):

- для пакетов Ubuntu — Ubuntu 24.04 с пакетом `apt-utils`;
- для пакетов AlmaLinux — AlmaLinux 9 с пакетами `dnf-plugins-core` и `createrepo_c`;
- для программ — Go (на Windows есть переносной: `server\go.ps1`) и собранная консоль `frontend/dist`
  (`npm ci`, затем `npm run build` в папке `frontend`);
- для распознавания текста — сборка Tesseract в `output/ocr/linux-x64` (её делает
  `deployment/ocr/build-tesseract.sh`, см. [deployment/ocr/README.md](../deployment/ocr/README.md)).

Пакеты скачиваются из официальных репозиториев Ubuntu и AlmaLinux и проверяются по их подписям. Система сборочного
компьютера при этом не меняется: скрипт работает с пустым временным состоянием apt/dnf.

## 1. Сборка комплекта (на компьютере с интернетом)

### На Windows с WSL

Нужны дистрибутивы WSL с Ubuntu 24.04 и/или AlmaLinux 9. В AlmaLinux один раз:
`dnf install -y dnf-plugins-core createrepo_c`.

```powershell
cd C:\путь\к\dlp
npm.cmd --prefix frontend ci; npm.cmd --prefix frontend run build      # если консоль ещё не собрана
deployment\offline\build-bundle.ps1 -UbuntuDistro Ubuntu-24.04 -AlmaDistro AlmaLinux-9
```

Скрипт соберёт программы для Linux, скачает пакеты внутри обоих дистрибутивов и сложит архив. Если нужен комплект
только для одной системы, укажите только её дистрибутив. `-SkipFetch` берёт уже скачанные пакеты из
`output\offline\packages`.

### На Linux

На машине с Ubuntu 24.04 и (или) на машине с AlmaLinux 9:

```sh
sudo bash deployment/offline/fetch-packages.sh /var/tmp/dlp-packages
```

Сложите получившиеся папки `ubuntu-24.04/` и `el9/` в одну папку на машине, где есть Go и исходники, и соберите:

```sh
bash deployment/offline/build-bundle.sh --packages /var/tmp/dlp-packages
```

### Результат

`output/offline/university-dlp-0.9.0-offline.tar.gz` (около 226 МБ с пакетами обеих систем) и рядом файл
`.sha256` с его контрольной суммой. Сборка занимает 2–3 минуты (скачивание пакетов — по полминуты на систему
при хорошем канале).

Внутри архива:

| Папка или файл | Что это |
|---|---|
| `install.sh` | установщик |
| `bin/` | `dlp-server`, `dlp-backup-report`, `dlp-collector`, `dlp-session-recorder` для Linux |
| `console/` | собранная консоль |
| `ocr/` | Tesseract, языки `kaz`, `rus`, `eng`, тексты лицензий и `MANIFEST.txt` (версии и SHA-256 всех частей) |
| `ansible/` | плейбук (`site.yml`, роли, `inventory/group_vars/all.yml` — настройки) |
| `nginx.conf` | шлюз установки на Docker; из него делается настройка nginx |
| `packages/ubuntu-24.04/`, `packages/el9/` | пакеты PostgreSQL, nginx, ufw/firewalld, Ansible и всех их зависимостей |
| `extras/session-recorder/` | регистратор SSH-сеансов для защищаемых серверов Linux ([deployment/linux](../deployment/linux/README.md)) |
| `SHA256SUMS`, `VERSION`, `README.txt` | контрольные суммы всех файлов, версия, краткая памятка |

## 2. Перенос

Скопируйте на сервер два файла — архив и `.sha256` — любым способом (флешка, внутренний файловый сервер).
На сервере проверьте, что архив дошёл целым:

```sh
sha256sum -c university-dlp-0.9.0-offline.tar.gz.sha256
```

Должно быть `OK`. Каждый файл внутри ещё раз проверяет сам `install.sh` по `SHA256SUMS`.

## 3. Установка

```sh
sudo tar -xzf university-dlp-0.9.0-offline.tar.gz -C /opt
sudo vi /opt/university-dlp-0.9.0-offline/ansible/inventory/group_vars/all.yml       # настройки, см. ниже
sudo /opt/university-dlp-0.9.0-offline/install.sh
```

Если на AlmaLinux нет `tar`: `sudo python3 -m tarfile -e university-dlp-0.9.0-offline.tar.gz /opt`.

**Что задать перед установкой** (в `group_vars/all.yml` — раскомментируйте строку; или в команде через `-e`):

- `dlp_server_names` — имя сервера в DNS и его IP-адреса, по которым к нему обращаются агенты и администраторы.
  На них выпускается сертификат. По умолчанию — имя компьютера.
- `dlp_firewall_ssh_sources` — сеть администраторов, из которой разрешён SSH, например `10.10.99.0/24`.
  **Если не задать, межсетевой экран закроет SSH**: останется только HTTPS, а управлять сервером можно будет с его
  консоли (в Proxmox — через «Консоль» машины).
- `dlp_tls_certificate` и `dlp_tls_private_key` — если у университета есть сертификат для этого имени: полная
  цепочка и ключ в PEM. Без них установка создаёт свой центр сертификации; его сертификат `ca.pem` нужно дать
  агентам.

Пример одной командой, без правки файла:

```sh
sudo /opt/university-dlp-0.9.0-offline/install.sh \
  -e '{"dlp_server_names": ["dlp.kaztbu.edu.kz", "10.10.20.15"], "dlp_firewall_ssh_sources": ["10.10.99.0/24"]}'
```

`install.sh` проверяет целостность комплекта, ставит Ansible из комплекта (если его нет), затем выполняет плейбук.
Установка занимает одну-две минуты. В конце печатается, куда войти, где пароль администратора и что сохранить.

**Первый вход.** Откройте `https://<имя сервера>/`, логин `admin`, пароль:

```sh
sudo cat /etc/university-dlp/secrets/admin.password
```

Консоль сразу попросит настроить двухфакторную аутентификацию (приложение-аутентификатор). Смените пароль
администратора в «Профиле».

**Сразу после установки** скопируйте папку `/etc/university-dlp/keys` на носитель, который хранится отдельно от
сервера и от резервных копий. В ней ключи шифрования MFA, доказательств, записей экрана, подписи журнала аудита и
резервных копий. Без них резервная копия базы бесполезна.

**Агентам** нужен сертификат центра сертификации установки — `/etc/university-dlp/tls/ca.pem` (открытые данные,
его можно копировать куда угодно). Если вы поставили свой сертификат университета, этот шаг не нужен.

**Взаимный TLS агентов** (ТЗ 2.1, AG-03). Это другой центр сертификации — центр агентов: он хранится в базе, его ключ
зашифрован ключом доказательств, а сертификат установка записывает в `/etc/university-dlp/tls/agent-ca.pem`
(команда `dlp-server agent-ca`). По нему nginx проверяет клиентский сертификат агента и передаёт результат серверу.
Агент после регистрации сам получает свой сертификат. Требовать сертификат от всех агентов включают в консоли
(настройка `agent_mtls`: `off`, `optional` — по умолчанию, `required`); браузерам консоли сертификат не нужен.

## 4. Проверка после установки

```sh
systemctl status university-dlp nginx postgresql        # все active (running)
curl --cacert /etc/university-dlp/tls/ca.pem https://<имя сервера>/api/v1/health
#   {"status":"ok","version":"0.9.0"}
systemctl list-timers 'university-dlp-*'                 # следующее резервное копирование
sudo systemctl start university-dlp-backup               # пробная резервная копия
ls -l /var/backups/university-dlp                        # dlp-…dump.sealed и base-…tar.sealed
sudo ls /var/backups/university-dlp-wal | tail -3         # архив журнала: …sealed
sudo systemctl start university-dlp-restore-check        # проверка восстановления
journalctl -u university-dlp-restore-check -n 3           # Restore check passed: …
systemctl status university-dlp-inspect.socket           # разбор документов: active (listening)
sudo nginx -t                                            # настройка шлюза верна
sudo TESSDATA_PREFIX=/opt/university-dlp/ocr/tessdata /opt/university-dlp/ocr/tesseract --list-langs   # eng, kaz, rus
sudo ufw status          # Ubuntu: открыт только 443/tcp (и SSH для ваших сетей)
sudo firewall-cmd --list-all                             # AlmaLinux: ports: 443/tcp
```

Служба резервного копирования сообщает серверу о каждой копии (имя, размер, SHA-256 — без содержимого); отметка
видна в консоли вместе с прочими сведениями о резервировании ([operational-control.md](operational-control.md)).

## 5. Повторный запуск и обновление

- **Повторный запуск** того же `install.sh` ничего не меняет (в итоге Ansible: `changed=0`). Его можно делать, чтобы
  проверить, что всё на месте, или чтобы применить изменённые настройки.
- **Обновление**: перенесите и распакуйте комплект новой версии, сделайте резервную копию
  (`sudo systemctl start university-dlp-backup`) и запустите новый `install.sh`. Он заменит программы и консоль и
  перезапустит сервер; шаг миграций обновит схему. Ключи, пароли, сертификат и данные остаются прежними: созданные
  однажды файлы установка никогда не перезаписывает.

## 6. Установка по SSH с машины администратора

Тот же плейбук ставит сервер и по сети (DP-02). На машине администратора нужен Ansible (ansible-core 2.14 или новее,
коллекции не нужны), на сервере — учётная запись с sudo и Python 3 с модулем пакетного менеджера: `python3-apt` на
Ubuntu, `python3-libselinux` на AlmaLinux (в обычной установке они есть).

```sh
cd deployment/ansible
cp inventory/hosts.example.ini inventory/hosts.ini       # адреса серверов
nano inventory/group_vars/all.yml                         # обязательно dlp_firewall_ssh_sources
```

- **Сервер с доступом к репозиториям** (интернет или зеркало университета): пакеты ставятся из них, программы — из
  папки со сборками:
  `ansible-playbook -i inventory/hosts.ini site.yml -e dlp_binaries_dir=/путь/к/bin`
  (консоль берётся из `frontend/dist`).
- **Сервер без доступа в интернет, комплект — на машине администратора**:
  `ansible-playbook -i inventory/hosts.ini site.yml -e dlp_offline_bundle=/opt/university-dlp-0.9.0-offline`
  Пакеты комплекта копируются на сервер и ставятся оттуда.

При запуске по SSH с пустым `dlp_firewall_ssh_sources` плейбук останавливается сразу: иначе межсетевой экран закрыл
бы SSH и следующий запуск не смог бы подключиться.

## 7. Настройки

Все переменные с пояснениями — в `deployment/ansible/roles/common/defaults/main.yml`; менять их нужно в
`inventory/group_vars/all.yml` или в команде через `-e`. Основные:

| Переменная | По умолчанию | Что задаёт |
|---|---|---|
| `dlp_server_names` | имя компьютера | имена и адреса сервера; на них выпускается сертификат; первое — адрес консоли в письмах |
| `dlp_tls_certificate`, `dlp_tls_private_key` | пусто | свой сертификат (цепочка и ключ в PEM); пусто — центр сертификации установки |
| `dlp_https_port` | 443 | порт шлюза — единственный, открытый в сеть |
| `dlp_app_port` | 8000 | порт сервера на 127.0.0.1 за шлюзом |
| `dlp_firewall_ssh_sources` | пусто (SSH закрыт) | сети, из которых разрешён SSH |
| `dlp_firewall_https_sources` | пусто (все) | сети, из которых доступен HTTPS |
| `dlp_firewall_manage` | true | false — межсетевой экран не трогать |
| `dlp_mfa` | required | двухфакторная аутентификация: required, optional, off |
| `dlp_ocr`, `dlp_ocr_languages` | true, `kaz+rus+eng` | распознавание текста на картинках (своя сборка Tesseract из `ocr/` комплекта или `output/ocr/linux-x64`) |
| `dlp_backup_dir` | `/var/backups/university-dlp` | папка резервных копий (лучше отдельный диск) |
| `dlp_backup_keep_days` | 30 | сколько дней хранить копии; 0 — не удалять |
| `dlp_backup_on_calendar` | `*-*-* 02:00:00` | когда делать копию (формат systemd) |
| `dlp_maintenance_timer_enabled` | false | еженощная очистка данных старше сроков из консоли («Хранение данных») |
| `dlp_smtp_host`, `dlp_smtp_from`, `dlp_smtp_to`, `dlp_smtp_username`, `dlp_smtp_password` | пусто | письма о новых инцидентах |
| `dlp_release_public_key` | пусто | открытый ключ подписи релизов агента (PEM) |
| `dlp_server_extra_env` | `{}` | любые другие переменные сервера из [installation.md](installation.md) |

Пароль почты лучше не писать в `all.yml` открытым текстом: передайте его отдельным файлом
(`-e @/root/smtp.yml`) или зашифруйте `ansible-vault`. На сервере он хранится в `secrets/smtp.password` и
передаётся службе так же, как ключи.

## 8. Ключи, пароли и восстановление

| Файл | Зачем | Если потерян |
|---|---|---|
| `keys/mfa.key` | шифрует секреты MFA | все пользователи заново настраивают MFA (`dlp-server break-glass … --reset-mfa`) |
| `keys/evidence.key` | шифрует доказательства инцидентов | доказательства не прочитать |
| `keys/audit.key` | подписывает журнал аудита | подписи прежних записей не проверить |
| `keys/recordings.key` | шифрует записи экрана | записи не прочитать |
| `keys/backup.key` | шифрует резервные копии | копии не прочитать |
| `/etc/university-dlp/wal/wal.key` | шифрует архив журнала PostgreSQL | восстановление только на ночь последней копии |
| `secrets/admin.password` | первый пароль `admin` | не нужен после смены пароля |
| `secrets/db-owner.password`, `db-runtime.password` | пароли ролей базы | можно задать заново |
| `secrets/metrics.token`, `backup-report.token` | токены мониторинга и отчёта о копиях | можно задать заново |

Конфигурация служб: `/etc/university-dlp/server.env` (сервер) и `migrate.env` (шаг миграций), только для root.
Их переписывает установка; свои значения задавайте переменными, а не правкой этих файлов.

**Проверка восстановления** (в отдельную базу, рабочая не затрагивается):

```sh
sudo dlp-backup-report open --key-file /etc/university-dlp/keys/backup.key \
  --in /var/backups/university-dlp/dlp-ГГГГММДД-ЧЧММСС.dump.sealed --out /var/tmp/restore.dump
sudo chown postgres /var/tmp/restore.dump
sudo -u postgres createdb dlp_restore_test
sudo -u postgres pg_restore -d dlp_restore_test --exit-on-error /var/tmp/restore.dump
sudo -u postgres psql -d dlp_restore_test -c 'SELECT count(*) FROM policies;'
sudo -u postgres dropdb dlp_restore_test; sudo rm /var/tmp/restore.dump
```

**Восстановление на новом сервере** (порядок; целиком не проверялся): установите тот же комплект, остановите
сервер (`systemctl stop university-dlp`), верните файлы папки `/etc/university-dlp/keys` из сохранённой копии,
восстановите базу в `university_dlp` от имени postgres (`pg_restore --clean --if-exists -d university_dlp …`),
затем `systemctl start university-dlp` — шаг миграций заново выдаст права роли `dlp_runtime`.

## 9. Сколько времени занимает

Замер 17 ноября 2026 года на чистых Ubuntu 24.04 и AlmaLinux 9.8 (WSL 2, 16 логических процессоров, SSD):

| Шаг | Время |
|---|---|
| Сборка комплекта (программы, пакеты двух систем, архив; Tesseract собран заранее) | 2–3 мин |
| Копирование архива на сервер, проверка суммы, распаковка | меньше минуты (кроме времени самого переноса) |
| `install.sh` на чистой системе (вместе с установкой Ansible из комплекта) | 1 мин 9 с – 1 мин 33 с на Ubuntu (три прогона), 1 мин 5 с – 1 мин 10 с на AlmaLinux |
| Повторный запуск (ничего не меняет) | около 40 с |
| Первый вход и настройка MFA | несколько минут |

Даже вместе с установкой самой операционной системы в новой виртуальной машине (около получаса) и чтением этой
инструкции установка с нуля укладывается в час — с большим запасом до 4 часов из ТЗ.

## 10. Как это проверено

Полная проверка (ниже) проводилась 17 ноября 2026 года с комплектом выпуска 0.8.0 на чистых системах, развёрнутых из официальных образов Ubuntu 24.04 и
AlmaLinux 9.8 в WSL 2 (systemd в роли PID 1). На AlmaLinux была загружена политика SELinux targeted, установка и
проверки выполнены в принудительном режиме (enforcing).

- Установка выполнялась **в сетевом пространстве имён без сети**, где есть только loopback: на Ubuntu —
  `unshare -n`, на AlmaLinux — временная служба systemd с `PrivateNetwork=yes` (так установка идёт в том же домене
  SELinux, что у входа администратора). Ни интернета, ни DNS там нет (`curl` к archive.ubuntu.com — «Could not
  resolve host»). Ansible, пакеты и программы поставились только из комплекта.
- После установки: службы `postgresql`, `nginx`, `university-dlp` работают и включены; шаг миграций завершён
  успешно; `https://…/api/v1/health` через шлюз с проверкой сертификата по `ca.pem` отвечает
  `{"status":"ok","version":"0.8.0"}`; вход `admin` с паролем из `admin.password`, настройка MFA, повторный вход с
  кодом; cookie сессии — Secure.
- Распознавание текста: своя сборка Tesseract в `/opt/university-dlp/ocr` (пакетов Tesseract системы нет, комплект
  не содержит и не ставит libtiff и libjbig); проверка картинки с удостоверением личности
  (`server/internal/inspect/testdata/kazakh-id.jpg`) через шлюз: `ocr_languages=kaz+rus+eng`, найдены `kz_iin` и
  `kz_id_document`.
- Взаимный TLS агентов через шлюз: `nginx -t` проходит, `agent-ca.pem` записан установкой; токен регистрации
  от администратора, регистрация агента по HTTPS через nginx; после `PUT /api/v1/settings/agent-mtls
  {"mode":"required"}` запрос `GET /api/v1/agents/policy` только с токеном — 401, первый сертификат выдан по токену
  (`POST /api/v1/agents/certificate`), тот же запрос с этим сертификатом (`curl --cert/--key`) — 200; сертификат
  чужого центра nginx отклоняет (400); консоль без сертификата работает.
- Роль `dlp_runtime` не суперпользователь, не владеет ни одной таблицей и не может изменить или удалить журнал
  аудита; учётная запись службы не читает ключи напрямую; пароли и ключи не попали ни в вывод Ansible, ни в журнал
  службы.
- Резервная копия службой `university-dlp-backup` зашифрована, консоль получила отчёт о ней; копия расшифрована и
  восстановлена в отдельную базу. Служба очистки по срокам хранения отработала.
- Повторный запуск — и без сети, и с сетью — дал `changed=0`.
- Межсетевой экран: в ufw открыт только 443/tcp; в firewalld зоне `public` — порт 443/tcp, службы ssh и cockpit
  закрыты. С заданными сетями (`dlp_firewall_ssh_sources` с адресами IPv4 и IPv6, `dlp_firewall_https_sources`)
  правила появились для этих сетей, повторный запуск снова дал `changed=0`.
- SELinux (AlmaLinux, enforcing): nginx работает в домене `httpd_t`, PostgreSQL — в `postgresql_t`; запретов для
  них, для `dlp-server`, Tesseract и резервного копирования не было. Найденное и исправленное при проверке: nginx
  без логического параметра `httpd_can_network_relay` не может обращаться к серверу за шлюзом — установка теперь
  включает его.

**Обновление до выпуска 0.9.0** проверено в тот же день на чистой Ubuntu 24.04 (журнал —
`output/offline/update-check-ubuntu-0.9.0.log`): комплект 0.8.0 установлен без сети (схема базы 0016), сделана
резервная копия, затем `install.sh` комплекта 0.9.0, тоже без сети, заменил программы и консоль за 49 с (`changed=4`).
После него: шаг миграций успешен, схема 0017 (`0017_deployment_rollout_registry`), сервер отвечает
`{"status":"ok","version":"0.9.0"}`; пользователи, политики и журнал аудита на месте; ключи, пароли и центр
сертификации не изменились; вход с MFA, проверка документа с OCR, взаимный TLS агента (режим `required`), резервная
копия и её восстановление в отдельную базу проходят; повторный запуск — без сети и с сетью — дал `changed=0`.
На AlmaLinux комплект 0.9.0 не устанавливался: плейбук и пакеты с проверки 0.8.0 не менялись, заменены только
программы сервера и консоль.

**Не проверялось:** установка на физическом сервере или в Proxmox, на Rocky Linux и RHEL, запуск плейбука по SSH с
отдельной машины администратора, установка с собственным сертификатом университета.
