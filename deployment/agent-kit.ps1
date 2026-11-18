# Папка с агентом для пробного запуска на другом компьютере той же локальной сети (без установки, без прав
# администратора). В папку попадают: программа агента (папка agent), сертификат центра сертификации этой установки (открытые
# данные: агент доверяет серверу только по нему), сценарий запуска и памятка. Ключей и паролей в папке нет;
# токен регистрации вводится на том компьютере при первом запуске.
#
#   deployment\agent-kit.ps1                       адрес этого компьютера в сети определяется сам
#   deployment\agent-kit.ps1 -ServerUrl https://192.168.50.27:8443
#
# Перед этим сервер запускают с доступом из сети: start.cmd -Lan (он создаёт data\tls\ca.pem).
param(
    [string]$ServerUrl = '',
    [int]$Port = 8443,
    [string]$AgentDirectory = '',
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

if (!$AgentDirectory) {
    # Комплект агента на Rust: программа, модуль анализа содержимого, OCR (собирает agent\package.ps1).
    $AgentDirectory = Join-Path $root 'agent\dist'
    if (!(Test-Path (Join-Path $AgentDirectory 'dlp-agent.exe'))) { & (Join-Path $root 'agent\package.ps1') | Out-Null }
}
$agent = Join-Path $AgentDirectory 'dlp-agent.exe'
if (!(Test-Path $agent)) { throw "Нет $agent" }

New-Item -ItemType Directory -Force $Out | Out-Null
# Прежний агент на C# в этой папке больше не нужен.
Remove-Item -LiteralPath (Join-Path $Out 'UniversityDlp.Agent.exe') -Force -ErrorAction SilentlyContinue
$program = Join-Path $Out 'agent'
if (Test-Path $program) { Remove-Item -Recurse -Force $program }
Copy-Item -Path $AgentDirectory -Destination $program -Recurse
Copy-Item -LiteralPath $authority -Destination (Join-Path $Out 'server-ca.pem') -Force
# Расширение браузера: проверяет файлы перед отправкой на сайты (веб-мессенджеры, почта, облачные диски).
$extension = Join-Path $Out 'browser-extension'
if (Test-Path $extension) { Remove-Item -Recurse -Force $extension }
New-Item -ItemType Directory -Force $extension | Out-Null
Get-ChildItem (Join-Path $root 'browser-extension') -File | Copy-Item -Destination $extension -Force

$run = @'
# Пробный запуск агента University DLP: обычной программой, без установки. Данные агента — в папке
# %LOCALAPPDATA%\UniversityDlpTrial этого пользователя; чтобы убрать агент совсем, закройте окно и удалите эту папку.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$data = Join-Path $env:LOCALAPPDATA 'UniversityDlpTrial'
New-Item -ItemType Directory -Force $data | Out-Null
$env:DLP_SERVER_URL = '__URL__'
# Агент доверяет серверу только по сертификату центра сертификации этой установки.
$env:DLP_SERVER_CA_FILE = Join-Path $here 'server-ca.pem'
$env:DLP_AGENT_DATA = $data
# Папки, за файлами в которых агент наблюдает (съёмные носители наблюдаются всегда). Список можно изменить.
$folders = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'), (Join-Path $env:USERPROFILE 'Downloads')) |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
$env:DLP_WATCH_DIRECTORIES = ($folders -join ';')
$env:DLP_USER_NOTICES_ENABLED = 'true'
$env:DLP_POLL_SECONDS = '15'
if (-not (Test-Path (Join-Path $data 'identity.bin'))) {
    Write-Host ''
    Write-Host 'Первый запуск на этом компьютере: нужен токен регистрации.'
    Write-Host 'В консоли DLP: «Устройства» -> «Подключить устройство» -> скопируйте токен (действует 1 час).'
    $token = (Read-Host 'Вставьте токен и нажмите Enter').Trim()
    if (-not $token) { throw 'Токен не введён' }
    $env:DLP_ENROLLMENT_TOKEN = $token
}
Write-Host ''
Write-Host "Агент работает. Сервер: $env:DLP_SERVER_URL"
Write-Host 'Не закрывайте это окно: пока оно открыто, агент работает. Остановить: закройте окно.'
Write-Host ''
& (Join-Path $here 'agent\dlp-agent.exe')
'@
Set-Content -LiteralPath (Join-Path $Out 'agent.ps1') -Value $run.Replace('__URL__', $ServerUrl) -Encoding UTF8

$start = "@echo off`r`nchcp 65001 >nul`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0agent.ps1`"`r`necho.`r`necho Агент остановлен.`r`npause`r`n"
[IO.File]::WriteAllText((Join-Path $Out 'Запустить агент.cmd'), $start, (New-Object Text.UTF8Encoding($false)))

$readme = @'
University DLP: пробный запуск агента на этом компьютере
=========================================================

Сервер: __URL__

1. Скопируйте эту папку целиком на компьютер (например, на рабочий стол). С флешки не запускайте.
2. Этот компьютер должен быть в той же сети (тот же Wi-Fi или роутер), что и сервер DLP.
3. Дважды щёлкните «Запустить агент». Права администратора не нужны.
4. При первом запуске окно попросит токен регистрации. Его выдаёт консоль DLP:
   «Устройства» -> «Подключить устройство». Токен одноразовый и действует 1 час.
5. Не закрывайте окно: пока оно открыто, агент работает. Компьютер появится в консоли в разделе «Устройства».

Расширение браузера (чтобы файлы и текст проверялись перед отправкой на сайты: WhatsApp Web, Telegram Web,
ИИ-сервисы, почта, облака):
 а) в Edge откройте адрес edge://extensions (в Chrome — chrome://extensions);
 б) включите «Режим разработчика»;
 в) нажмите «Загрузить распакованное» и выберите папку browser-extension из этой папки;
 г) если расширение уже было установлено — нажмите на его карточке «Перезагрузить» (↻).
Проверка: на значке University DLP (кнопка «Расширения» справа от адресной строки) нет красного «!»,
подсказка на значке — «файлы проверяются перед отправкой». «!» значит, что агент не запущен: тогда всё уходит
без проверки.
Расширение работает только вместе с запущенным агентом. Отдельные программы-мессенджеры (не в браузере) оно не видит.
Задерживается только то, что запрещают политики: ИИН, номера карт, IBAN, ключи ЭЦП, пароли, документы с грифом
и т. п. Обычный текст и файлы уходят как всегда.
Запуск настольных мессенджеров может быть запрещён политикой: тогда агент закрывает программу и сообщает причину.

Что делает агент: записывает подключение съёмных носителей и файлы, которые на них копируют, проверяет их
содержимое по политикам сервера и убирает запрещённые файлы с носителя в карантин на этом компьютере.
Вместе с расширением браузера не даёт отправить на сайт файл с персональными данными, номерами карт и ключами ЭЦП,
а в веб-почте — и письмо с такими данными в теме или тексте.
Наблюдает также за файлами в папках «Рабочий стол», «Документы» и «Загрузки» этого пользователя.
На сервер уходят сведения о событиях (имя файла, носитель, результат проверки), но не содержимое файлов.
Специалист ИБ может смотреть экран этого компьютера в реальном времени (раздел консоли «Контроль»): изображение
не записывается, каждый просмотр с основанием фиксируется в журнале аудита. Пока экран смотрят, вверху экрана
видна надпись «Экран просматривается службой ИБ (контроль)», если это предусмотрено правилами университета.

Остановить: закройте окно. Убрать совсем: удалите эту папку и папку
%LOCALAPPDATA%\UniversityDlpTrial (в ней очередь событий и карантин).

Если агент пишет, что нет связи с сервером:
 - сервер DLP должен быть запущен командой start.cmd -Lan;
 - адрес сервера мог измениться (его выдаёт роутер): тогда папку нужно собрать заново;
 - на компьютере с сервером брандмауэр должен разрешать входящие подключения на порт сервера.

Это пробный запуск: агент работает от имени пользователя и останавливается при выходе из Windows.
Постоянная установка службой описана в docs/installation.md.
'@
Set-Content -LiteralPath (Join-Path $Out 'ПРОЧТИ.txt') -Value $readme.Replace('__URL__', $ServerUrl) -Encoding UTF8

Write-Host "Папка с агентом: $Out"
Write-Host "Адрес сервера для агента: $ServerUrl"
Get-ChildItem $Out | ForEach-Object {
    # У папки своего размера нет: показывается сумма файлов в ней.
    $size = if ($_.PSIsContainer) { (Get-ChildItem -LiteralPath $_.FullName -Recurse -File | Measure-Object -Property Length -Sum).Sum } else { $_.Length }
    '  {0}  {1:N0} байт' -f $_.Name, $size
}
