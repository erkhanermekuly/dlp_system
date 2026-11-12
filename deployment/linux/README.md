# Запись сеансов SSH на серверах Linux

Регистратор `dlp-session-recorder` записывает входы по SSH на защищаемый сервер Linux и то, что эти сеансы
выводили. Он передаёт их серверу University DLP, и служба ИБ видит вход сразу. Как устроена запись, кто её видит и
по какому протоколу регистратор говорит с сервером, описано в [docs/server-sessions.md](../../docs/server-sessions.md).

> **Проверено на настоящем Linux** (12 ноября 2026 года, стенды в WSL 2 на ядре 6.18):
> - Ubuntu 24.04 (OpenSSH 9.6) — оболочки bash, zsh и fish;
> - AlmaLinux 9.8 (OpenSSH 9.9) с SELinux targeted в принудительном режиме, включая пользователя `staff_u`.
>
> На каждом стенде пройден порядок установки ниже и раздел «Проверка». На физическом или виртуальном сервере
> университета регистратор ещё не ставился.

## Из чего состоит

| Файл | Куда ставится | Что делает |
|---|---|---|
| `dlp-session-recorder` (собирается из `server/cmd/dlp-session-recorder`) | `/usr/local/bin/` | Одна программа: команды `enroll`, `daemon`, `shell`, `pam`, `login-shell`, `status` |
| ссылка `dlp-shell` на ту же программу | `/usr/local/bin/` (её создаёт `login-shell enable`) | Оболочка входа защищаемых учётных записей |
| [dlp-session-recorder.service](dlp-session-recorder.service) | `/etc/systemd/system/` | Служба `daemon` под учётной записью `dlp-recorder` без привилегий: связь с сервером DLP, очередь неотправленных частей, сокет для обёртки |
| [10-university-dlp.conf](10-university-dlp.conf) | `/etc/ssh/sshd_config.d/` | `ForceCommand`: каждый вход по SSH проходит через обёртку `shell` |
| [university-dlp.pam](university-dlp.pam) | дописывается в `/etc/pam.d/sshd` | Хук `pam`: сообщает службе о каждом подключении по SSH, даже если обёртка не запустилась |
| [selinux/university_dlp.te](selinux/university_dlp.te) | модуль политики (только при SELinux) | Разрешает хуку и обёрткам обращаться к службе |

### Как это работает

**Оболочка входа `dlp-shell`.** Учётным записям администраторов назначается оболочка входа
`/usr/local/bin/dlp-shell`. sshd запускает её первой, до любых файлов пользователя (`~/.bashrc`, `~/.zshenv`,
`config.fish`). Она сообщает о входе службе через сокет `/run/university-dlp/recorder.sock`; имя пользователя
служба узнаёт от ядра, а не со слов обёртки. Затем она запускает то, что просил клиент: настоящую оболочку
пользователя (она записана в `/etc/university-dlp/shells`), команду, `scp`, `rsync` или SFTP.

**Что записывается:**
- **Вход с терминалом.** Обёртка пропускает терминал через свой псевдотерминал и записывает то, что он показал.
- **Без терминала** (`ssh host команда`, `ssh -T host`). Команда и её вывод записываются как текст: двоичные данные — только размером, всего не больше 16 МБ на сеанс.
- **SFTP.** Журнал файловых операций `sftp-server`: какой файл открыт, на чтение или на запись, сколько байт.
- **scp и rsync.** Команда с путями.
- **Клавиатура** не записывается никогда.

Без SSH (локальная консоль, `su -`, `sudo -i`, cron) `dlp-shell` сразу передаёт управление настоящей оболочке.

**`ForceCommand`** оставлен для учётных записей, которым `dlp-shell` не назначен. Такую обёртку sshd запускает
через оболочку пользователя, и её можно обойти правкой своего файла запуска.

**Хук PAM.** Когда sshd открывает и закрывает сеанс подключения, он от имени root вызывает
`dlp-session-recorder pam`. Служба ждёт обёртку этого подключения и находит её по области сеанса logind (cgroup
`session-N.scope`), а без неё — по цепочке родителей в `/proc`. Оба способа работают и при `hidepid`. Что бывает
после ожидания:
- Обёртка не появилась за 30 секунд, или подключение закрылось раньше — служба сообщает серверу DLP о входе
  **мимо записи**. ИБ получает письмо, в консоли сеанс отмечен «Мимо записи».
- Для учётной записи sshd выполняет свою команду (например, `internal-sftp` только для обмена файлами) — вход
  отмечается спокойно, «Своя команда sshd».
- У учётной записи нет оболочки (`nologin`) — вход отмечается «Без оболочки».

**Если служба не работает,** хук оставляет сообщение в очереди
`/var/lib/university-dlp/recorder/pam-queue`, и служба разбирает её при запуске. Обёртка в это время держит
вывод в памяти и отдаёт его, когда служба вернётся.

Кого записывать — всех или только привилегированные учётные записи — решает сервер DLP по правилам из консоли.

## Требования

- Linux x86-64 или ARM64 с systemd 235 или новее.
- OpenSSH 8.2 или новее, где есть `Include`. В Debian 11+, Ubuntu 20.04+ и RHEL/Alma/Rocky 9 строка
  `Include /etc/ssh/sshd_config.d/*.conf` уже стоит в начале `/etc/ssh/sshd_config`. На более старых системах
  перенесите строки из `10-university-dlp.conf` в начало `sshd_config`.
- sshd с PAM (`UsePAM yes`, так по умолчанию в Debian, Ubuntu и RHEL) и модуль `pam_exec` (входит в Linux-PAM).
- `usermod` (пакет shadow) — им `login-shell` назначает оболочку входа.
- Отдельная программа `sftp-server`: `/usr/lib/openssh/sftp-server` (Debian, Ubuntu) или
  `/usr/libexec/openssh/sftp-server` (RHEL). Обёртка находит её сама и подставляет вместо `internal-sftp`.
- Доступ с сервера к серверу DLP по HTTPS. Если сертификат DLP выпущен центром сертификации университета, нужен
  файл этого ЦС в формате PEM.
- Правила записи сеансов включены в консоли, реквизиты документа внесены. Без этого сервер DLP ничего не
  записывает, а регистратор только сообщает о входах.
- При SELinux (RHEL, Alma, Rocky): пакет `checkpolicy` для сборки модуля политики.

## Сборка

На компьютере администратора с исходниками (Windows, PowerShell, папка проекта):

```powershell
$env:GOOS = 'linux'; $env:GOARCH = 'amd64'   # для ARM64: 'arm64'
.\server\go.ps1 build -trimpath -o ..\output\linux-amd64\dlp-session-recorder ./cmd/dlp-session-recorder
Remove-Item Env:GOOS, Env:GOARCH
```

Получается одна статическая программа без зависимостей. Скопируйте на сервер её и папку `deployment\linux`,
например `scp -r output\linux-amd64\dlp-session-recorder deployment\linux\* admin@srv-db1:/tmp/dlp/`.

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

6. **SELinux** (только там, где `getenforce` отвечает `Enforcing` или `Permissive`):

   ```sh
   cd /tmp && checkmodule -M -m -o university_dlp.mod /tmp/dlp/selinux/university_dlp.te \
     && semodule_package -o university_dlp.pp -m university_dlp.mod && semodule -i university_dlp.pp
   restorecon -RF /usr/local/bin /etc/university-dlp /etc/systemd/system/dlp-session-recorder.service
   ```

   Без модуля в принудительном режиме при закрытии сеанса не доходит сообщение хука. Входы пользователей,
   сопоставленных с ограниченными ролями SELinux (`staff_u`, `user_u`), вообще не попадают на сервер DLP.
   Это проверено на стенде AlmaLinux 9.8.

7. **sshd.** Перед этим шагом откройте второй сеанс SSH на сервер и не закрывайте его. Если настройка окажется
   ошибочной, через этот сеанс её можно вернуть.

   ```sh
   install -m 0644 /tmp/dlp/10-university-dlp.conf /etc/ssh/sshd_config.d/
   install -d -m 0755 /run/sshd        # Ubuntu 22.10+: sshd -t без неё жалуется, пока ssh.service не запускался
   sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }
   ```

   Служба называется `ssh` в Debian и Ubuntu, `sshd` в RHEL. Новая настройка действует для новых входов, уже
   открытые сеансы не записываются.

8. **PAM.** Строка из `university-dlp.pam` дописывается в конец `/etc/pam.d/sshd`:

   ```sh
   cp /etc/pam.d/sshd /etc/pam.d/sshd.before-dlp
   cat /tmp/dlp/university-dlp.pam >> /etc/pam.d/sshd
   restorecon -F /etc/pam.d/sshd 2>/dev/null   # при SELinux
   ```

   Перезапуск sshd не нужен: файл читается при каждом входе. Модуль подключён как `optional`, поэтому его ошибка
   вход не запрещает. Строку добавляйте только в `/etc/pam.d/sshd`, не в `common-session` и не в `system-auth`:
   хук принимает только вызовы от sshd. В конце файла она стоит после `pam_systemd`, поэтому знает область
   сеанса logind.

9. **Оболочка входа.** Назначьте `dlp-shell` учётным записям, которые входят на сервер:

   ```sh
   dlp-session-recorder login-shell enable --all        # root и учётные записи людей (UID от UID_MIN), у кого есть оболочка
   dlp-session-recorder login-shell enable a.ivanov     # или по одной
   dlp-session-recorder login-shell status
   ```

   Прежняя оболочка каждой учётной записи сохраняется в `/etc/university-dlp/shells`, и `dlp-shell` запускает
   именно её. Служебные учётные записи и учётные записи без оболочки не трогаются. Чтобы вернуть прежние оболочки,
   выполните `login-shell disable --all` или `disable ИМЯ`.

   Учётные записи из каталога университета (SSSD, LDAP) `usermod` не меняет. Для них в `/etc/sssd/sssd.conf`, в
   разделе домена, задайте `override_shell = /usr/local/bin/dlp-shell` (или `shell_fallback`), а их настоящую
   оболочку — строкой `* /bin/bash` в `/etc/university-dlp/shells`.

   `dlp-shell` никого не запирает: если что-то не так (нет файла, служба не работает), он запускает настоящую
   оболочку. Без SSH (локальная консоль, режим восстановления, `su -`) он сразу отдаёт управление ей.

10. Удалите `/tmp/dlp`.

## Проверка

Все пункты пройдены на стендах Ubuntu 24.04 и AlmaLinux 9.8 (см. «Стенд» в разделе «Ограничения»).

1. Вход с терминалом: выполните несколько команд, выйдите. Сеанс появляется в консоли сразу («Идёт сейчас»),
   после выхода он «Завершён». Запись воспроизводится как терминал.
2. Если в правилах включён признак записи, при входе на экране есть строка о записи сеанса.
3. `ssh сервер 'uptime'` и `printf 'id\n' | ssh -T сервер`: в консоли у сеанса есть команда и пометка «Терминал:
   нет», запись содержит вывод.
4. `sftp` и `scp`: в записи SFTP — строки `open "/путь" flags READ`, `close ... bytes read N`. У старого
   протокола scp (`scp -O`) — команда `scp -t /путь`.
5. Проброс портов выключен: после `ssh -N -L 8080:localhost:80 сервер` подключение к `localhost:8080` получает
   отказ `administratively prohibited`.
6. **Обход через файл запуска.** Под тестовой учётной записью добавьте первой строкой `~/.bashrc`
   `[ -n "$SSH_CONNECTION" ] && [ -z "$DLP_T" ] && DLP_T=1 exec bash -i` (у zsh — то же в `~/.zshenv` с
   `exec zsh -i`). Что должно получиться:
   - с `dlp-shell` вход записан целиком, отметки «Мимо записи» нет;
   - без `dlp-shell` (`login-shell disable ИМЯ`) через 30 секунд появляется сеанс «Мимо записи», а ИБ получает
     письмо.

   Затем верните файл.
7. Учётная запись с `Match User ... ForceCommand internal-sftp` видна как «Своя команда sshd: internal-sftp»,
   учётная запись с `nologin` — «Без оболочки». Тревоги и письма о входе мимо записи по ним нет.
8. `systemctl stop dlp-session-recorder`, вход `ssh сервер 'echo test'`, через 15 секунд
   `systemctl start dlp-session-recorder`. Вход появляется как «Мимо записи»: он был, а вывод получить было некому.
   Если служба вернулась, пока сеанс шёл, вывод записан и отметки нет.
9. При `mount -o remount,hidepid=2 /proc` и перезапуске службы входы по-прежнему сопоставляются (через cgroup).
   Ложных «Мимо записи» нет.
10. SELinux: `journalctl -k | grep 'avc:  denied' | grep dlp-` пусто, в том числе после входа пользователя
    `staff_u` (`semanage login -a -s staff_u ИМЯ`).

## Если служба не работает

По умолчанию вход разрешается и без службы. Пользователь видит строку «Регистратор сеансов недоступен», в журнал
аутентификации пишется запись, хук PAM кладёт сообщение о входе в очередь. Если служба вернётся до конца сеанса
(systemd перезапускает её через 2 секунды), обёртка отдаст ей вывод, накопленный в памяти (до 16 МБ). Иначе вход
придёт на сервер DLP как «Мимо записи».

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
сеансом. Ссылка `dlp-shell` указывает на ту же программу и обновляется вместе с ней.

## Удаление

Порядок важен: сначала оболочки входа, PAM и sshd, иначе входы будут идти через обёртку без службы.

```sh
dlp-session-recorder login-shell disable --all
sed -i '\|dlp-session-recorder pam|d' /etc/pam.d/sshd
rm /etc/ssh/sshd_config.d/10-university-dlp.conf
sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }
systemctl disable --now dlp-session-recorder
rm /etc/systemd/system/dlp-session-recorder.service /usr/local/bin/dlp-session-recorder /usr/local/bin/dlp-shell
sed -i '\|/usr/local/bin/dlp-shell|d' /etc/shells
rm -r /etc/university-dlp /var/lib/university-dlp/recorder
semodule -r university_dlp 2>/dev/null
systemctl daemon-reload
userdel dlp-recorder
```

В консоли снимите сервер с записи с основанием и отзовите регистрацию в карточке устройства.

## Ограничения

- **root может остановить запись.** Он может удалить настройку sshd или PAM, вернуть себе прежнюю оболочку или
  остановить службу. Что при этом видно:
  - вход, начатый до этого, уже зафиксирован;
  - открытый сеанс станет «Запись прервана»;
  - устройство перестанет выходить на связь.

  Защиту от root даёт только промежуточный узел управления привилегированным доступом (PV-09, второй этап ТЗ).
- **Учётные записи без `dlp-shell`.** Для них остаётся только `ForceCommand`, который обходится правкой файла
  запуска оболочки. Вход при этом виден как «Мимо записи», а вывод не записан. `login-shell status` показывает такие
  учётные записи.
- **Вывод без терминала** записывается не больше 16 МБ на сеанс, двоичные данные — только размером. Содержимое
  файлов, переданных по SFTP, scp и rsync, не записывается: только пути, направление и размер.
- **Входы без SSH** не записываются: локальная консоль, последовательный порт, консоль гипервизора, веб-консоли.
- **Стенд.** Проверки сделаны в WSL 2. Там systemd запускается не первым процессом, а политику SELinux пришлось
  загрузить вручную (`load_policy`). На обычном сервере это делает система при загрузке.
