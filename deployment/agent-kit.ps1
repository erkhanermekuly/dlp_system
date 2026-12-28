# Комплект для проверки агента на других компьютерах той же локальной сети. Агент ставится службой Windows от имени
# системы — со сторожем и самозащитой, как при настоящем внедрении. На другом компьютере ничего, кроме самого пакета,
# не нужно: пакет открывают двойным щелчком, он сам спрашивает токен регистрации в своём окне, проверяет, что сервер
# виден, и ставит службу. Сценариев и PowerShell на том компьютере комплект не требует.
#
# В папку попадают: пакет установки MSI, в который уже вписаны адрес этого сервера и сертификат центра сертификации
# установки (открытые данные: агент доверяет серверу только по нему), расширение браузера, проверка связи и памятка; рядом с папкой —
# тот же комплект одним архивом для пересылки. Ключей, паролей и токенов в комплекте нет: токен регистрации вводится
# на том компьютере при установке.
#
#   deployment\agent-kit.ps1                       адрес этого компьютера в сети определяется сам
#   deployment\agent-kit.ps1 -ServerUrl https://192.168.1.10:8443
#   deployment\agent-kit.ps1 -SkipBuild            не собирать агент заново: взять готовый agent\dist
#
# Перед этим сервер запускают с доступом для агентов из сети: start.cmd -AgentLan (он создаёт data\tls\ca.pem).
param(
    [string]$ServerUrl = '',
    [int]$Port = 8443,
    [switch]$SkipBuild,
    [string]$Out = (Join-Path (Split-Path -Parent $PSScriptRoot) 'output\agent-kit')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$authority = Join-Path $root 'data\tls\ca.pem'
if (!(Test-Path $authority)) { throw 'Нет data\tls\ca.pem: сначала запустите сервер с доступом для агентов: start.cmd -AgentLan' }
if (!$ServerUrl) {
    # Адрес сетевого подключения, через которое этот компьютер выходит в сеть (Wi-Fi или кабель), а не виртуальных адаптеров.
    $address = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
        ForEach-Object { $_.IPv4Address.IPAddress } | Select-Object -First 1
    if (!$address) { throw 'Не удалось определить адрес этого компьютера в сети; укажите -ServerUrl https://адрес:порт' }
    $ServerUrl = "https://${address}:$Port"
}
if (([uri]$ServerUrl).Scheme -ne 'https') { throw 'Агент на другом компьютере работает только по HTTPS' }

# Агент на Rust: программа, модуль анализа содержимого, OCR и библиотека окна установщика (собирает agent\package.ps1).
$dist = Join-Path $root 'agent\dist'
if (!$SkipBuild -or !(Test-Path (Join-Path $dist 'dlp-agent.exe'))) {
    & (Join-Path $root 'agent\package.ps1') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Агент не собран' }
}
$version = (& (Join-Path $dist 'dlp-agent.exe') --version) -replace '^dlp-agent\s+', ''
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Неожиданная версия агента: $version" }

New-Item -ItemType Directory -Force $Out | Out-Null
# То, что клали прежние комплекты: агент обычной программой, сценарии установки на PowerShell, пакеты прежних версий.
foreach ($old in 'agent', 'browser-extension') {
    $folder = Join-Path $Out $old
    if (Test-Path $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
}
$retired = '^(UniversityDlp.*\.(msi|wixpdb|exe)|agent\.ps1|install\.ps1|uninstall\.ps1|server-ca\.pem|(Запустить|Установить|Удалить) агент\.cmd)$'
Get-ChildItem -LiteralPath $Out -File | Where-Object { $_.Name -match $retired } | Remove-Item -Force

# Пакет этой установки: адрес сервера и сертификат центра сертификации вписаны, уведомления пользователю включены.
$package = Join-Path $Out "UniversityDlpAgent-$version.msi"
& (Join-Path $root 'agent\installer\build-msi.ps1') -Dist $dist -Out $package -ServerUrl $ServerUrl -ServerCaFile $authority -UserNotices | Out-Null
if (!(Test-Path $package)) { throw 'Пакет установки не собран' }
Remove-Item -LiteralPath ([IO.Path]::ChangeExtension($package, '.wixpdb')) -Force -ErrorAction SilentlyContinue

# Расширение браузера: проверяет файлы, письма и текст перед отправкой на сайты.
$extension = Join-Path $Out 'browser-extension'
New-Item -ItemType Directory -Force $extension | Out-Null
Get-ChildItem (Join-Path $root 'browser-extension') -File | Copy-Item -Destination $extension -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'agent-status.ps1') -Destination $Out -Force

$readme = @'
University DLP: установка агента на этот компьютер
===================================================

Сервер: __URL__
Агент: версия __VERSION__. Ставится службой Windows: работает от имени системы, сам запускается при включении
компьютера, пользователь его не закрывает.

УСТАНОВКА (нужен только файл __PACKAGE__; PowerShell и другие программы не нужны)
1. Компьютер должен быть в той же сети (тот же Wi-Fi или роутер), что и сервер DLP. Нужны права администратора.
2. Получите у администратора DLP токен регистрации. В консоли DLP его создают так: «Устройства» ->
   «Подключить устройство» -> «Создать токен регистрации». Одноразовый токен — на один компьютер, действует 1 час.
   Для нескольких компьютеров выбирают вид «Для раскатки через групповую политику»: один токен на заданное число
   компьютеров и часов.
3. Дважды щёлкните файл __PACKAGE__.
   Если Windows покажет синее окно «Система Windows защитила ваш компьютер», нажмите «Подробнее», затем
   «Выполнить в любом случае»: пакет пока не подписан сертификатом университета.
4. В окне установки вставьте токен и нажмите «Установить». Windows спросит разрешение — нажмите «Да».
5. Через минуту окно напишет, что установка завершена. Компьютер появится в консоли DLP в разделе «Устройства».

ЕСЛИ ОКНО УСТАНОВКИ ПИШЕТ «СЕРВЕР DLP НЕ ОТВЕЧАЕТ» (агент при этом не ставится)
 - компьютер в другой сети: подключите его к тому же Wi-Fi или роутеру, что и сервер;
 - сервер DLP остановлен: администратор запускает его командой start.cmd -AgentLan;
 - адрес сервера изменился (его выдаёт роутер): спросите новый адрес у администратора и исправьте его в окне
   установки;
 - на компьютере с сервером брандмауэр должен разрешать входящие подключения на порт сервера.

ЕСЛИ АГЕНТ УСТАНОВЛЕН, А КОМПЬЮТЕР НЕ ПОЯВИЛСЯ В КОНСОЛИ
Токен истёк или уже был использован. Попросите новый токен, дважды щёлкните тот же файл __PACKAGE__,
вставьте токен и нажмите «Зарегистрировать».

РАСШИРЕНИЕ БРАУЗЕРА (чтобы файлы, письма и текст проверялись перед отправкой на сайты)
 а) в Edge откройте адрес edge://extensions (в Chrome — chrome://extensions);
 б) включите «Режим разработчика»;
 в) нажмите «Загрузить распакованное» и выберите папку browser-extension из этого комплекта (если комплект пришёл
    архивом, сначала распакуйте его в обычную папку, например на рабочий стол);
 г) если расширение уже было установлено — нажмите на его карточке «Перезагрузить».
На значке University DLP не должно быть красного «!»: он значит, что агент не отвечает.
Расширение ставится в каждый браузер, которым пользуются на этом компьютере. Пока его нет, компьютер виден в
консоли со статусом «Требует внимания».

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
Обратитесь к специалисту ИБ. Он открывает карточку компьютера в консоли DLP и нажимает «Удалить агент». Агент удаляется
при следующей связи с сервером, обычно в течение минуты; выключенный компьютер команда ждёт 30 дней. Ход удаления виден
в карточке компьютера. Регистрация компьютера, очередь событий и карантин сохраняются в папке
C:\ProgramData\UniversityDlp.

Журнал агента: C:\ProgramData\UniversityDlp\agent.log (читается только администратором).
Для проверки служб, версии и доступности порта сервера запустите из папки комплекта:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\agent-status.ps1
Если настройки агента недоступны, передайте адрес сервера, указанный в начале памятки, через -ServerUrl.
Свежесть принятого отчёта смотрите в карточке устройства в разделе «Диагностика связи».

Что делает агент: записывает подключение съёмных носителей и файлы, которые на них копируют, проверяет их
содержимое по политикам сервера и убирает запрещённые файлы с носителя в карантин на этом компьютере. Вместе с
расширением браузера не даёт отправить на сайт файл, письмо или текст с персональными данными, номерами карт и
ключами ЭЦП. Наблюдает за файлами в папках «Рабочий стол», «Документы» и «Загрузки» пользователя, который ставил
агент. На сервер уходят сведения о событиях (имя файла, носитель, результат проверки), но не содержимое файлов.
Специалист ИБ может смотреть экран этого компьютера (раздел консоли «Контроль»); каждый просмотр с основанием
фиксируется в журнале аудита.
'@
$readme = $readme.Replace('__URL__', $ServerUrl).Replace('__VERSION__', $version).Replace('__PACKAGE__', (Split-Path -Leaf $package))
Set-Content -LiteralPath (Join-Path $Out 'ПРОЧТИ.txt') -Value $readme -Encoding UTF8

# Тот же комплект одним файлом — для пересылки. Пакет в нём можно открыть и прямо из архива; расширению браузера
# нужна обычная папка.
$archive = "$Out.zip"
if (Test-Path $archive) { Remove-Item -LiteralPath $archive -Force }
# Имена в архиве — в UTF-8 и с «/» между папками, как требует формат (Compress-Archive из Windows PowerShell 5.1
# пишет «\», и не всякая программа раскладывает такие файлы по папкам).
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Create, [Text.Encoding]::UTF8)
try {
    $base = (Resolve-Path -LiteralPath $Out).Path.TrimEnd('\') + '\'
    Get-ChildItem -LiteralPath $Out -Recurse -File | Sort-Object FullName | ForEach-Object {
        $name = $_.FullName.Substring($base.Length).Replace('\', '/')
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $name, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
}
finally { $zip.Dispose() }

Write-Host "Комплект для других компьютеров: $Out"
Write-Host "Тот же комплект одним файлом:   $archive"
Write-Host "Адрес сервера для агента: $ServerUrl"
Write-Host "Агент: $version, SHA-256 пакета: $((Get-FileHash $package -Algorithm SHA256).Hash.ToLower())"
Get-ChildItem $Out | ForEach-Object {
    # У папки своего размера нет: показывается сумма файлов в ней.
    $size = if ($_.PSIsContainer) { (Get-ChildItem -LiteralPath $_.FullName -Recurse -File | Measure-Object -Property Length -Sum).Sum } else { $_.Length }
    '  {0}  {1:N0} байт' -f $_.Name, $size
}
Write-Host 'На другом компьютере: двойной щелчок по пакету .msi, вставить токен, «Установить», «Да».'
