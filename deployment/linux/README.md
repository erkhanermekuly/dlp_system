# Запись сеансов SSH на серверах Linux

Регистратор `dlp-session-recorder` записывает входы по SSH на защищаемый сервер Linux и вывод терминала этих
сеансов. Он передаёт их серверу University DLP, и служба ИБ видит вход сразу. Как устроена запись, кто её видит и
по какому протоколу регистратор говорит с сервером, описано в [docs/server-sessions.md](../../docs/server-sessions.md).

> Регистратор собран и проверен модульными тестами, но на настоящем сервере Linux ни разу не запускался: на
> компьютере разработки Linux нет. Перед установкой на рабочие серверы пройдите порядок ниже на тестовом сервере
> и выполните раздел «Проверка».

## Из чего состоит

| Файл | Куда ставится | Что делает |
|---|---|---|
| `dlp-session-recorder` (собирается из `server/cmd/dlp-session-recorder`) | `/usr/local/bin/` | Одна программа: команды `enroll`, `daemon`, `shell`, `status` |
| [dlp-session-recorder.service](dlp-session-recorder.service) | `/etc/systemd/system/` | Служба `daemon` под учётной записью `dlp-recorder` без привилегий: связь с сервером DLP, очередь неотправленных частей, сокет для обёртки |
| [10-university-dlp.conf](10-university-dlp.conf) | `/etc/ssh/sshd_config.d/` | `ForceCommand`: каждый вход по SSH проходит через обёртку `shell` |

Как это работает. sshd запускает обёртку под учётной записью вошедшего вместо оболочки. Обёртка сообщает о входе
службе через сокет `/run/university-dlp/recorder.sock`, служба знает имя пользователя от ядра. Затем обёртка
запускает то, что просил клиент: оболочку входа, команду, `scp`, `rsync` или SFTP. Если есть терминал, обёртка
пропускает его через свой псевдотерминал и записывает то, что терминал показал. Ввод с клавиатуры не записывается.
Без терминала (передача файлов, `ssh host команда`) регистрируется только сам вход.

Кого записывать — всех или только привилегированные учётные записи — решает сервер DLP по правилам из консоли.
На самом сервере Linux это не настраивается.

## Требования

- Linux x86-64 или ARM64 с systemd 235 или новее.
- OpenSSH 8.2 или новее, где есть `Include`. В Debian 11+, Ubuntu 20.04+ и RHEL/Alma/Rocky 9 строка
  `Include /etc/ssh/sshd_config.d/*.conf` уже стоит в начале `/etc/ssh/sshd_config`. На более старых системах
  перенесите строки из `10-university-dlp.conf` в начало `sshd_config`.
- Отдельная программа `sftp-server` для SFTP: `/usr/lib/openssh/sftp-server` (Debian, Ubuntu) или
  `/usr/libexec/openssh/sftp-server` (RHEL). Обёртка находит её сама. Встроенный `internal-sftp` под
  `ForceCommand` не работает, обёртка подставляет вместо него `sftp-server`.
- Доступ с сервера к серверу DLP по HTTPS. Если сертификат DLP выпущен центром сертификации университета, нужен
  файл этого ЦС в формате PEM.
- Правила записи сеансов включены в консоли, реквизиты документа внесены. Без этого сервер DLP ничего не
  записывает, а регистратор только сообщает о входах.

## Сборка

На компьютере администратора с исходниками (Windows, PowerShell, папка проекта):

```powershell
$env:GOOS = 'linux'; $env:GOARCH = 'amd64'   # для ARM64: 'arm64'
.\server\go.ps1 build -trimpath -o ..\output\linux-amd64\dlp-session-recorder ./cmd/dlp-session-recorder
Remove-Item Env:GOOS, Env:GOARCH
```

Получается одна статическая программа без зависимостей. Скопируйте на сервер её и два файла из этой папки,
например `scp output\linux-amd64\dlp-session-recorder deployment\linux\* admin@srv-db1:/tmp/dlp/`.

## Установка

Все команды на сервере Linux выполняются от root.

1. **Программа и учётная запись службы.**

   ```sh
   install -m 0755 -o root -g root /tmp/dlp/dlp-session-recorder /usr/local/bin/
   useradd --system --user-group --no-create-home --home-dir /nonexistent \
           --shell "$(command -v nologin)" dlp-recorder
   install -d -m 0755 /etc/university-dlp
   ```

   Учётную запись создайте до регистрации: `enroll` отдаёт ей файл регистрации. Если учётной записи нет, файл
   останется у root, и служба его не прочитает.

2. **Сертификат ЦС**, если он нужен:

   ```sh
   install -m 0644 /tmp/dlp/kaztbu-ca.pem /etc/university-dlp/ca.pem
   ```

   Служба не видит домашние папки, `/root` и `/tmp`. Путь к ЦС оттуда `enroll` не примет.

3. **Регистрация.** В консоли DLP: «Устройства → Подключить устройство», выпустите токен (одноразовый, действует
   1 час). На сервере:

   ```sh
   read -rs DLP_ENROLLMENT_TOKEN && export DLP_ENROLLMENT_TOKEN   # вставьте токен, он не попадёт в историю
   dlp-session-recorder enroll --server https://dlp.example --ca /etc/university-dlp/ca.pem
   unset DLP_ENROLLMENT_TOKEN
   ```

   Сервер появится в реестре устройств под своим именем, `--hostname` задаёт другое. Регистрация хранится в
   `/etc/university-dlp/recorder.json` с правами `0600` у `dlp-recorder`. Если ответ сервера потерялся, повторите
   команду с тем же токеном: регистрация будет прежней.

4. **Служба.**

   ```sh
   install -m 0644 /tmp/dlp/dlp-session-recorder.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now dlp-session-recorder
   dlp-session-recorder status
   ```

   В выводе `status` должны быть строки `daemon: listening at /run/university-dlp/recorder.sock` и время связи
   с сервером. Журнал службы: `journalctl -u dlp-session-recorder`.

5. **Защищаемый сервер.** В консоли: «Расследование → Сеансы на серверах → Серверы → Добавить сервер». Выберите
   этот сервер из реестра устройств. В течение минуты `status` покажет строку `recording: on ...`.

6. **sshd.** Перед этим шагом откройте второй сеанс SSH на сервер и не закрывайте его. Если настройка окажется
   ошибочной, через этот сеанс её можно вернуть.

   ```sh
   install -m 0644 /tmp/dlp/10-university-dlp.conf /etc/ssh/sshd_config.d/
   sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }
   ```

   Служба называется `ssh` в Debian и Ubuntu, `sshd` в RHEL. Новая настройка действует для новых входов, уже
   открытые сеансы не записываются.

7. Удалите `/tmp/dlp`.

## Проверка

1. Войдите по SSH с терминалом, выполните несколько команд, выйдите. В консоли сеанс появляется сразу после входа
   («Идёт сейчас»), после выхода он «Завершён». Запись воспроизводится как терминал.
2. Если в правилах включён признак записи, при входе на экране есть строка о записи сеанса.
3. `scp` или `sftp` на сервер работает. В консоли это сеанс без записи вывода.
4. Проброс портов выключен: после `ssh -N -L 8080:localhost:80 сервер` подключение к `localhost:8080` получает
   отказ `administratively prohibited`.
5. `systemctl stop dlp-session-recorder` во время открытого сеанса: через 10 минут консоль показывает «Запись
   прервана», ИБ получает письмо. Новый вход пускается с предупреждением и попадает в журнал
   (`journalctl -t dlp-session-recorder`). После `systemctl start` о входе узнаёт и сервер DLP.
6. RHEL с SELinux: `ausearch -m avc -ts recent` не показывает отказов для `dlp-session-recorder`. С SELinux
   регистратор не проверялся. Если пользователи сопоставлены с ограниченными ролями (`staff_u`, `user_u`),
   подключение обёртки к сокету может быть запрещено.

## Если служба не работает

По умолчанию вход разрешается и без службы. Пользователь видит строку «Регистратор сеансов недоступен», в журнал
аутентификации пишется запись. Обёртка продолжает подключаться к службе, а когда служба вернётся, сервер DLP
узнает о входе. Вывод, показанный до этого, не записывается.

Строгий вариант — строка `ForceCommand ... --fail-closed` в `10-university-dlp.conf`. Пока служба не работает, вход
по SSH запрещён всем, включая root. Выбирайте его, только если на сервер можно попасть без SSH, например через
консоль гипервизора.

Части записи, которые не удалось отправить, служба хранит в `/var/lib/university-dlp/recorder/spool`: не больше
500 МБ и 7 дней. Пределы меняются ключами `--spool-max-mb` и `--spool-max-days` в `ExecStart`, удобнее через
`systemctl edit dlp-session-recorder`.

## Обновление

```sh
install -m 0755 /tmp/dlp/dlp-session-recorder /usr/local/bin/
systemctl restart dlp-session-recorder
```

Открытые сеансы не прерываются: обёртки подключаются к перезапущенной службе, и запись идёт дальше под тем же
сеансом.

## Удаление

Порядок важен: сначала sshd, иначе входы будут идти через обёртку без службы.

```sh
rm /etc/ssh/sshd_config.d/10-university-dlp.conf
sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }
systemctl disable --now dlp-session-recorder
rm /etc/systemd/system/dlp-session-recorder.service /usr/local/bin/dlp-session-recorder
rm -r /etc/university-dlp /var/lib/university-dlp/recorder
systemctl daemon-reload
userdel dlp-recorder
```

В консоли снимите сервер с записи с основанием и отзовите регистрацию в карточке устройства.

## Ограничения

- **root может остановить запись.** Он может удалить настройку sshd или остановить службу. Вход, начатый до этого,
  уже зафиксирован, а сеанс станет «Запись прервана». От этого защищает только промежуточный узел (PAM, PV-09,
  второй этап ТЗ).
- **Файлы запуска оболочки.** sshd запускает `ForceCommand` через оболочку пользователя (`bash -c ...`). Оболочка
  может прочитать файлы пользователя раньше обёртки: `~/.zshenv` у zsh всегда, `~/.bashrc` у bash в Debian и
  Ubuntu. Пользователь, который поменял свой файл запуска, может войти мимо записи. Сервер DLP о таком входе не
  узнает, вход виден только в журнале sshd. Пока это не закрыто, следите за изменением этих файлов у
  администраторов (например, auditd) или назначьте им оболочку, которая файлы пользователя не читает. Закрыть это
  можно модулем PAM, который сообщает о каждом входе службе независимо от оболочки; он ещё не сделан.
- **Отдельные блоки `Match`.** Если в `sshd_config` для части пользователей задан свой `ForceCommand`
  (например, `internal-sftp` с `ChrootDirectory`), для них действует он, и обёртка не запускается.
- **Входы без SSH** не записываются: локальная консоль, последовательный порт, консоль гипервизора, веб-консоли.
