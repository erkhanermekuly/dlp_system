# Комплект для проверки агента на других компьютерах той же локальной сети. Агент ставится службой Windows от имени
# системы — со сторожем и самозащитой, как при настоящем внедрении, а не обычной программой пользователя. В папку
# попадают: пакет установки MSI, в который уже вписаны адрес этого сервера и сертификат центра сертификации установки
# (открытые данные: агент доверяет серверу только по нему), сценарии установки и удаления, расширение браузера и
# памятка. Ключей, паролей и токенов в папке нет: токен регистрации вводится на том компьютере при установке.
#
#   deployment\agent-kit.ps1                       адрес этого компьютера в сети определяется сам
#   deployment\agent-kit.ps1 -ServerUrl https://192.168.50.27:8443
#   deployment\agent-kit.ps1 -SkipBuild            не собирать агент заново: взять готовый agent\dist
#
# Перед этим сервер запускают с доступом из сети: start.cmd -Lan (он создаёт data\tls\ca.pem).
param(
    [string]$ServerUrl = '',
    [int]$Port = 8443,
    [switch]$SkipBuild,
    [string]$Out = (Join-Path (Split-Path -Parent $PSScriptRoot) 'output\agent-kit')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$authority = Join-Path $root 'data\tls\ca.pem'
if (!(Test-Path $authority)) { throw 'Нет data\tls\ca.pem: сначала запустите сервер с доступом из сети: start.cmd -Lan' }
if (!$ServerUrl) {
    # Адрес сетевого подключения, через которое этот компьютер выходит в сеть (Wi-Fi или кабель), а не виртуальных адаптеров.
    $address = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
        ForEach-Object { $_.IPv4Address.IPAddress } | Select-Object -First 1
    if (!$address) { throw 'Не удалось определить адрес этого компьютера в сети; укажите -ServerUrl https://адрес:порт' }
    $ServerUrl = "https://${address}:$Port"
}
if (([uri]$ServerUrl).Scheme -ne 'https') { throw 'Агент на другом компьютере работает только по HTTPS' }

# Агент на Rust: программа, модуль анализа содержимого, OCR (собирает agent\package.ps1).
$dist = Join-Path $root 'agent\dist'
if (!$SkipBuild -or !(Test-Path (Join-Path $dist 'dlp-agent.exe'))) {
    & (Join-Path $root 'agent\package.ps1') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Агент не собран' }
}
$version = (& (Join-Path $dist 'dlp-agent.exe') --version) -replace '^dlp-agent\s+', ''
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Неожиданная версия агента: $version" }

New-Item -ItemType Directory -Force $Out | Out-Null
# То, что клали прежние комплекты: агент обычной программой и пакеты прежних версий.
foreach ($old in 'agent', 'browser-extension') {
    $folder = Join-Path $Out $old
    if (Test-Path $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
}
Get-ChildItem -LiteralPath $Out -File | Where-Object { $_.Name -match '^(UniversityDlp.*\.(msi|wixpdb|exe)|agent\.ps1|server-ca\.pem|Запустить агент\.cmd)$' } |
    Remove-Item -Force

# Пакет этой установки: адрес сервера и сертификат центра сертификации вписаны, уведомления пользователю включены.
$package = Join-Path $Out "UniversityDlpAgent-$version.msi"
& (Join-Path $root 'agent\installer\build-msi.ps1') -Dist $dist -Out $package -ServerUrl $ServerUrl -ServerCaFile $authority -UserNotices | Out-Null
if (!(Test-Path $package)) { throw 'Пакет установки не собран' }
Remove-Item -LiteralPath ([IO.Path]::ChangeExtension($package, '.wixpdb')) -Force -ErrorAction SilentlyContinue

# Расширение браузера: проверяет файлы, письма и текст перед отправкой на сайты.
$extension = Join-Path $Out 'browser-extension'
New-Item -ItemType Directory -Force $extension | Out-Null
Get-ChildItem (Join-Path $root 'browser-extension') -File | Copy-Item -Destination $extension -Force

$install = @'
# Установка агента University DLP на этот компьютер службой Windows. Запускается файлом «Установить агент.cmd».
param([switch]$Elevated, [string]$Folders = '')
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$server = '__URL__'
function Stop-Here([string]$text) {
    Write-Host ''
    Write-Host $text
    Write-Host ''
    Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
    exit 1
}
try {
    $package = Get-ChildItem -LiteralPath $here -Filter 'UniversityDlpAgent-*.msi' | Sort-Object Name | Select-Object -Last 1
    if (-not $package) { Stop-Here 'В папке нет пакета UniversityDlpAgent-*.msi: скопируйте папку целиком.' }

    if (-not $Elevated) {
        Write-Host "University DLP: установка агента. Сервер: $server"
        # Сервер должен быть виден с этого компьютера: иначе токен регистрации истратится впустую.
        $address = [uri]$server
        $probe = New-Object Net.Sockets.TcpClient
        try {
            $reached = $probe.BeginConnect($address.Host, $address.Port, $null, $null).AsyncWaitHandle.WaitOne(4000) -and $probe.Connected
        } catch { $reached = $false } finally { $probe.Close() }
        if (-not $reached) {
            Stop-Here ("Сервер DLP $server не отвечает с этого компьютера.`n" +
                " - компьютер должен быть в той же сети (тот же Wi-Fi или роутер), что и сервер;`n" +
                " - сервер должен быть запущен командой start.cmd -Lan;`n" +
                " - адрес сервера мог измениться: тогда папку нужно собрать заново (deployment\agent-kit.ps1).")
        }
        # Папки пользователя, за файлами в которых агент наблюдает, узнаются до запроса прав: права может дать другая
        # учётная запись, и её папки — не те.
        $list = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'), (Join-Path $env:USERPROFILE 'Downloads')) |
            Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
        Write-Host 'Сейчас Windows спросит разрешение на изменения на этом компьютере: нажмите «Да».'
        Write-Host 'Установка продолжится в новом окне.'
        $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Elevated', '-Folders', "`"$($list -join ';')`"")
        try {
            Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList $arguments
        } catch {
            Stop-Here 'Права администратора не получены: без них служба не ставится. Запустите «Установить агент» ещё раз и нажмите «Да».'
        }
        exit 0
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Here 'Нужны права администратора.'
    }
    $data = Join-Path $env:ProgramData 'UniversityDlp'
    $log = Join-Path $env:TEMP 'UniversityDlp-install.log'
    $token = ''
    if (Test-Path (Join-Path $data 'identity.bin')) {
        Write-Host 'Этот компьютер уже зарегистрирован на сервере DLP: агент будет обновлён, новый токен не нужен.'
    } else {
        Write-Host ''
        Write-Host 'Нужен токен регистрации. В консоли DLP: «Устройства» -> «Подключить устройство» -> «Создать токен регистрации».'
        Write-Host 'Одноразовый токен — на один компьютер, действует 1 час. Для нескольких компьютеров выберите вид'
        Write-Host '«Для раскатки через групповую политику»: один токен на заданное число компьютеров и часов.'
        $token = (Read-Host 'Вставьте токен и нажмите Enter').Trim()
        if ($token -notmatch '^[A-Za-z0-9_-]{16,}$') { Stop-Here 'Это не похоже на токен: скопируйте его из консоли целиком, без пробелов и кавычек.' }
    }

    Write-Host ''
    Write-Host 'Устанавливаю агент (около минуты)...'
    $arguments = @('/i', "`"$($package.FullName)`"", '/qn', '/norestart', '/l*v', "`"$log`"")
    if ($token) { $arguments += "ENROLLMENTTOKEN=$token" }
    if ($Folders) { $arguments += "WATCHDIRECTORIES=`"$Folders`"" }
    $setup = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -Wait -PassThru
    if ($setup.ExitCode -notin 0, 3010) { Stop-Here "Установка не удалась: код $($setup.ExitCode). Подробности: $log" }

    # Службы и первый обмен с сервером.
    $journal = Join-Path $data 'agent.log'
    $online = $false
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline -and -not $online) {
        Start-Sleep -Seconds 3
        if (Test-Path $journal) { $online = [bool](Select-String -LiteralPath $journal -Pattern 'Heartbeat and queue sync successful' -Quiet) }
    }
    Write-Host ''
    Get-Service UniversityDlpAgent, UniversityDlpGuard -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ("Служба {0}: {1}" -f $_.Name, $_.Status) }
    Write-Host ''
    if ($online) {
        Write-Host "ГОТОВО: агент установлен и на связи с сервером $server."
        Write-Host "Компьютер $env:COMPUTERNAME появился в консоли DLP в разделе «Устройства»."
        Write-Host 'Агент работает сам после каждого включения компьютера; это окно можно закрыть.'
    } else {
        Write-Host 'ВНИМАНИЕ: агент установлен, но за полторы минуты не вышел на связь с сервером.'
        if (Test-Path $journal) {
            Write-Host '--- последние строки журнала агента ---'
            Get-Content -LiteralPath $journal -Tail 15 | Write-Host
        }
        Write-Host 'Частые причины: токен просрочен или уже использован (создайте новый и запустите установку ещё раз),'
        Write-Host 'сервер DLP остановлен, компьютер в другой сети.'
    }
    Write-Host ''
    Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
} catch {
    Stop-Here "ОШИБКА: $($_.Exception.Message)"
}
'@

$uninstall = @'
# Удаление агента University DLP с этого компьютера. Запускается файлом «Удалить агент.cmd».
param([switch]$Elevated)
$ErrorActionPreference = 'Stop'
function Stop-Here([string]$text) {
    Write-Host ''
    Write-Host $text
    Write-Host ''
    Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
    exit 1
}
try {
    if (-not $Elevated) {
        Write-Host 'University DLP: удаление агента. Сейчас Windows спросит разрешение: нажмите «Да».'
        try {
            Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Elevated')
        } catch {
            Stop-Here 'Права администратора не получены: без них агент не удаляется.'
        }
        exit 0
    }
    $product = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' |
        Where-Object { $_.GetValue('DisplayName') -eq 'University DLP Agent' } | Select-Object -First 1
    if (-not $product) { Stop-Here 'Агент University DLP на этом компьютере не установлен.' }
    Write-Host 'Если в консоли DLP задан пароль удаления агента («Устройства» -> «Настройки агента»), введите его.'
    $password = Read-Host 'Пароль удаления (если не задан — просто Enter)'
    $log = Join-Path $env:TEMP 'UniversityDlp-uninstall.log'
    $arguments = @('/x', $product.PSChildName, '/qn', '/norestart', '/l*v', "`"$log`"")
    if ($password) { $arguments += "UNINSTALLPASSWORD=$password" }
    Write-Host 'Удаляю агент...'
    $setup = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -Wait -PassThru
    if ($setup.ExitCode -notin 0, 3010) { Stop-Here "Удаление не удалось: код $($setup.ExitCode) (неверный пароль удаления?). Подробности: $log" }
    Write-Host ''
    Write-Host 'ГОТОВО: агент удалён, службы сняты.'
    Write-Host 'Регистрация этого компьютера, очередь событий и карантин остались в C:\ProgramData\UniversityDlp:'
    Write-Host 'удалите эту папку, если компьютер больше не проверяется, и отзовите его регистрацию в консоли DLP.'
    Write-Host ''
    Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
} catch {
    Stop-Here "ОШИБКА: $($_.Exception.Message)"
}
'@
Set-Content -LiteralPath (Join-Path $Out 'install.ps1') -Value $install.Replace('__URL__', $ServerUrl) -Encoding UTF8
Set-Content -LiteralPath (Join-Path $Out 'uninstall.ps1') -Value $uninstall -Encoding UTF8

# Окно закрывается само: дальше работает окно сценария (оно ждёт Enter).
$wrapper = "@echo off`r`nchcp 65001 >nul`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0__SCRIPT__`"`r`n"
$plain = New-Object Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $Out 'Установить агент.cmd'), $wrapper.Replace('__SCRIPT__', 'install.ps1'), $plain)
[IO.File]::WriteAllText((Join-Path $Out 'Удалить агент.cmd'), $wrapper.Replace('__SCRIPT__', 'uninstall.ps1'), $plain)

$readme = @'
University DLP: проверка агента на этом компьютере
===================================================

Сервер: __URL__
Агент: версия __VERSION__, ставится службой Windows (работает от имени системы, сам запускается при включении
компьютера, не закрывается пользователем).

УСТАНОВКА
1. Скопируйте эту папку целиком на компьютер (например, на рабочий стол). С флешки не запускайте.
2. Компьютер должен быть в той же сети (тот же Wi-Fi или роутер), что и сервер DLP. Нужны права администратора.
3. В консоли DLP на сервере: «Устройства» -> «Подключить устройство» -> «Создать токен регистрации».
   Одноразовый токен — на один компьютер, действует 1 час. Для нескольких компьютеров выберите вид
   «Для раскатки через групповую политику»: один токен на заданное число компьютеров и часов.
4. Дважды щёлкните «Установить агент». Windows спросит разрешение — нажмите «Да», затем вставьте токен.
5. Через минуту окно напишет «ГОТОВО». Компьютер появится в консоли в разделе «Устройства».

РАСШИРЕНИЕ БРАУЗЕРА (чтобы файлы, письма и текст проверялись перед отправкой на сайты)
 а) в Edge откройте адрес edge://extensions (в Chrome — chrome://extensions);
 б) включите «Режим разработчика»;
 в) нажмите «Загрузить распакованное» и выберите папку browser-extension из этой папки;
 г) если расширение уже было установлено — нажмите на его карточке «Перезагрузить».
На значке University DLP не должно быть красного «!»: он значит, что агент не отвечает.
Расширение ставится в каждый браузер, которым пользуются на этом компьютере.

ЧТО ПРОВЕРИТЬ (результат смотрите в консоли: «События», «Инциденты», «Акты об инцидентах»)
1. Компьютер в разделе «Устройства» со статусом «Активен».
2. Флешка: подключите её и скопируйте на неё текстовый файл с ИИН (12 цифр) — файл уходит в карантин,
   в консоли появляется инцидент и акт.
3. Браузер: попробуйте отправить такой же файл в облако или мессенджер (Google Диск, WhatsApp Web, ChatGPT) —
   появляется окно о запрете, файл не уходит.
4. Снимок экрана (PrintScreen или Win+Shift+S), на котором виден ИИН или номер карты, — снимок убирается из буфера.
5. Самозащита: попробуйте остановить службу UniversityDlpAgent (services.msc) — служба не останавливается
   или запускается снова, в консоли появляется событие о вмешательстве.
6. Обычные файлы и обычный текст не задерживаются.
Что именно запрещено, определяют политики на сервере («Политики»).

УДАЛЕНИЕ
Дважды щёлкните «Удалить агент» и нажмите «Да». Если в консоли задан пароль удаления агента — введите его.

ЕСЛИ АГЕНТ НЕ ВЫХОДИТ НА СВЯЗЬ
 - сервер DLP должен быть запущен командой start.cmd -Lan;
 - токен мог истечь или быть уже использован: создайте новый и запустите «Установить агент» ещё раз;
 - адрес сервера мог измениться (его выдаёт роутер): тогда папку нужно собрать заново;
 - на компьютере с сервером брандмауэр должен разрешать входящие подключения на порт сервера.
Журнал установки: %TEMP%\UniversityDlp-install.log. Журнал агента: C:\ProgramData\UniversityDlp\agent.log
(читается только администратором).

Что делает агент: записывает подключение съёмных носителей и файлы, которые на них копируют, проверяет их
содержимое по политикам сервера и убирает запрещённые файлы с носителя в карантин на этом компьютере. Вместе с
расширением браузера не даёт отправить на сайт файл, письмо или текст с персональными данными, номерами карт и
ключами ЭЦП. Наблюдает за файлами в папках «Рабочий стол», «Документы» и «Загрузки» пользователя, который ставил
агент. На сервер уходят сведения о событиях (имя файла, носитель, результат проверки), но не содержимое файлов.
Специалист ИБ может смотреть экран этого компьютера (раздел консоли «Контроль»); каждый просмотр с основанием
фиксируется в журнале аудита.
'@
Set-Content -LiteralPath (Join-Path $Out 'ПРОЧТИ.txt') -Value $readme.Replace('__URL__', $ServerUrl).Replace('__VERSION__', $version) -Encoding UTF8

Write-Host "Комплект для других компьютеров: $Out"
Write-Host "Адрес сервера для агента: $ServerUrl"
Write-Host "Агент: $version, SHA-256 пакета: $((Get-FileHash $package -Algorithm SHA256).Hash.ToLower())"
Get-ChildItem $Out | ForEach-Object {
    # У папки своего размера нет: показывается сумма файлов в ней.
    $size = if ($_.PSIsContainer) { (Get-ChildItem -LiteralPath $_.FullName -Recurse -File | Measure-Object -Property Length -Sum).Sum } else { $_.Length }
    '  {0}  {1:N0} байт' -f $_.Name, $size
}
