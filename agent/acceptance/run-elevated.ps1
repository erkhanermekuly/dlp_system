# Приёмочная проверка агента на этом компьютере с правами администратора (ТЗ 2.1: AG-08, SP-01 … SP-04, MS-03,
# испытания 2 и 11). Запускается из PowerShell «от имени администратора»:
#
#   powershell -ExecutionPolicy Bypass -File agent\acceptance\run-elevated.ps1
#
# Что делает: поднимает отдельный проверочный сервер на 127.0.0.1 со своей пустой базой (рабочий сервер и его база
# не затрагиваются), тихо ставит агент из MSI, проверяет службы и их защиту, пробует остановить, убить, испортить
# и удалить агент локально, проверяет удаление командой специалиста ИБ, убирает за собой.
# Протокол пишется в output\acceptance. Параметры проверки в HKLM\SOFTWARE\Policies\UniversityDlp\Agent
# восстанавливаются в конце. -IncludeUsbEnforcement включает проверку общей Windows-политики на выделенном стенде.
# -IncludeClipboard включает сквозную проверку буфера в отдельном интерактивном сеансе стенда с пустым буфером.
#
# Перед запуском (без прав администратора): agent\acceptance\prepare.ps1 — собирает MSI и проверочный сервер.
param(
    [string]$Msi = '',
    [string]$ServerExe = '',
    [switch]$IncludeScreenRecording,
    [switch]$IncludeUsbEnforcement,
    [switch]$IncludeClipboard,
    [switch]$KeepInstalled
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'registry-check.ps1')
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Запустите PowerShell от имени администратора.'
}
$out = Join-Path $root 'output\acceptance'
if (-not $Msi) { $Msi = (Get-ChildItem (Join-Path $root 'output\agent') -Filter 'UniversityDlpAgent-*.msi' | Sort-Object LastWriteTime | Select-Object -Last 1).FullName }
if (-not $ServerExe) { $ServerExe = Join-Path $out 'dlp-server.exe' }
if (-not $Msi -or -not (Test-Path $Msi)) { throw 'Нет пакета MSI: сначала выполните agent\acceptance\prepare.ps1' }
if (-not (Test-Path $ServerExe)) { throw 'Нет проверочного сервера: сначала выполните agent\acceptance\prepare.ps1' }
foreach ($service in 'UniversityDlpAgent', 'UniversityDlpGuard') {
    if (Get-Service $service -ErrorAction SilentlyContinue) { throw "Служба $service уже установлена на этом компьютере. Проверка ставит и удаляет агент сама; на компьютере с рабочим агентом её не запускают." }
}
if ($IncludeClipboard) {
    if ((Get-Process -Id $PID).SessionId -eq 0 -or [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        throw 'Для проверки буфера запустите Windows PowerShell с ключом -STA в интерактивном сеансе выделенного стенда.'
    }
    Add-Type -AssemblyName System.Windows.Forms
    $initialClipboard = [Windows.Forms.Clipboard]::GetDataObject()
    if ($initialClipboard -and $initialClipboard.GetFormats().Length -gt 0) {
        throw 'Для проверки буфера нужен отдельный сеанс стенда с пустым буфером обмена.'
    }
}

$stamp = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$work = Join-Path $env:ProgramData "UniversityDlpAcceptance-$stamp"
$agentData = Join-Path $work 'agent-data'
$installFolder = Join-Path $env:ProgramFiles 'UniversityDlp'
$agentExe = Join-Path $installFolder 'dlp-agent.exe'
$policyKey = 'HKLM:\SOFTWARE\Policies\UniversityDlp\Agent'
$restrictions = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
$firewallRule = "University DLP acceptance $stamp"
$protocol = Join-Path $out "agent-acceptance-$stamp.md"
$results = New-Object System.Collections.ArrayList
$started = Get-Date

function Free-Port {
    $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop(); $port
}

function Note([string]$name, [bool]$passed, [string]$detail = '') {
    [void]$results.Add([pscustomobject]@{ Name = $name; Passed = $passed; Detail = $detail; At = (Get-Date) })
    $mark = if ($passed) { 'ПРОЙДЕНО ' } else { 'НЕ ПРОЙДЕНО' }
    Write-Host ("[{0}] {1}{2}" -f $mark, $name, $(if ($detail) { " — $detail" } else { '' })) -ForegroundColor $(if ($passed) { 'Green' } else { 'Red' })
}

# Одна проверка: блок возвращает строку с подробностями или бросает исключение с причиной отказа.
function Check([string]$name, [scriptblock]$body) {
    try { Note $name $true ([string](& $body)) }
    catch { Note $name $false $_.Exception.Message }
}

function Wait-Until([scriptblock]$probe, [int]$seconds, [string]$what) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ($true) {
        $found = & $probe
        if ($found) { return $found }
        if ((Get-Date) -gt $deadline) { throw "за $seconds с не дождались: $what" }
        Start-Sleep -Milliseconds 700
    }
}

# --- проверочный сервер ---
New-Item -ItemType Directory -Force $out, $work, (Join-Path $work 'server') | Out-Null
$port = Free-Port
$adminPassword = 'Acceptance-' + [guid]::NewGuid().ToString('N')
$serverFolder = Join-Path $work 'server'
$environment = @{
    DATABASE_URL = 'sqlite:///' + ((Join-Path $serverFolder 'acceptance.db') -replace '\\', '/')
    DLP_ADMIN_PASSWORD = $adminPassword; DLP_LISTEN = "127.0.0.1:$port"; REQUIRE_MFA = 'false'; DLP_DEFAULT_POLICIES = 'off'
    DLP_KEY_FILE = (Join-Path $serverFolder 'mfa.key'); DLP_AUDIT_KEY_FILE = (Join-Path $serverFolder 'audit.key'); DLP_EVIDENCE_KEY_FILE = (Join-Path $serverFolder 'evidence.key')
}
$server = $null
function Start-AcceptanceServer([string]$phase) {
    $saved = @{}
    try {
        foreach ($name in $environment.Keys) {
            $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
            [Environment]::SetEnvironmentVariable($name, $environment[$name], 'Process')
        }
        Start-Process -FilePath $ServerExe -WorkingDirectory $serverFolder -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $out "server-$stamp-$phase.log") -RedirectStandardError (Join-Path $out "server-$stamp-$phase.err.log")
    } finally {
        foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
    }
}
$base = "http://127.0.0.1:$port"
$session = $null

function Api([string]$method, [string]$path, $body = $null) {
    $arguments = @{ Uri = $base + $path; Method = $method; UseBasicParsing = $true; TimeoutSec = 60 }
    if ($script:session) { $arguments.WebSession = $script:session } else { $arguments.SessionVariable = 'made' }
    if ($null -ne $body) {
        $arguments.Body = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 8 -Compress))
        $arguments.ContentType = 'application/json; charset=utf-8'
    }
    $response = Invoke-WebRequest @arguments
    if (-not $script:session) { $script:session = $made }
    # Ответы сервера — UTF-8; Windows PowerShell 5.1 без этого читает кириллицу неверно.
    $text = [Text.Encoding]::UTF8.GetString($response.RawContentStream.ToArray())
    if ($text) { $text | ConvertFrom-Json }
}

function Incident([string]$title) {
    @(Api GET '/api/v1/incidents') | Where-Object { $_.endpoint_id -eq $script:endpointId -and $_.title -eq $title } | Select-Object -First 1
}

# Инцидент должен появиться не позднее чем через 5 минут (испытание 11); обычно — за секунды.
function Wait-Incident([string]$title, [int]$seconds = 300) {
    $since = Get-Date
    Wait-Until { Incident $title } $seconds "инцидент «$title»" | Out-Null
    'инцидент «{0}» через {1:N0} с' -f $title, ((Get-Date) - $since).TotalSeconds
}

function Service-State([string]$name) { (Get-Service $name -ErrorAction SilentlyContinue).Status }
function Service-Pid([string]$name) { (Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId }

function Run-Msi([string]$arguments, [string]$log) {
    (Start-Process msiexec.exe -ArgumentList ($arguments + " /qn /norestart /l*v `"$log`"") -WindowStyle Hidden -Wait -PassThru).ExitCode
}

# Режим командной строки агента (--unlock, --stop): нужен только код возврата. Отказ программа пишет в поток ошибок,
# а Windows PowerShell 5.1 при $ErrorActionPreference = 'Stop' превращает такую строку в исключение — поэтому
# программа запускается отдельным процессом, а не оператором вызова.
function Agent-Code([string[]]$arguments) {
    $process = Start-Process -FilePath $agentExe -ArgumentList $arguments -WindowStyle Hidden -PassThru
    $null = $process.Handle
    $process.WaitForExit()
    $process.ExitCode
}

function Remove-AcceptanceAgent {
    if (!$script:endpointId) { throw 'Агент не зарегистрирован; отправить команду удаления невозможно' }
    Api POST '/api/v1/auth/confirm' @{ password = $adminPassword } | Out-Null
    Api POST "/api/v1/endpoints/$script:endpointId/allow-uninstall" @{ minutes = 5; reason = 'Приёмочная проверка удаления' } | Out-Null
    Wait-Until {
        -not (Get-Service 'UniversityDlpAgent','UniversityDlpGuard' -ErrorAction SilentlyContinue) -and
        -not (Test-Path $agentExe)
    } 120 'Windows Installer удалит службы и программу' | Out-Null
    if (!(Api GET "/api/v1/endpoints/$script:endpointId").uninstall_claimed_at) { throw 'Сервер не зафиксировал получение команды' }
    'Windows Installer удалил службы и программу; сервер зарегистрировал команду'
}

$agentPolicyBefore = Get-AcceptanceRegistryValues $policyKey
$agentPolicyWritten = @{}
$script:usbPolicyBefore = $null
try {
    $environment.DLP_AGENT_UNINSTALL_OFFICER_IDS = ''
    $server = Start-AcceptanceServer 'bootstrap'
    Wait-Until { try { (Invoke-WebRequest "$base/api/v1/health" -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200 } catch { $false } } 60 'проверочный сервер' | Out-Null
    Api POST '/api/v1/auth/login' @{ username = 'admin'; password = $adminPassword } | Out-Null
    $environment.DLP_AGENT_UNINSTALL_OFFICER_IDS = (Api GET '/api/v1/auth/me').id
    if (!$environment.DLP_AGENT_UNINSTALL_OFFICER_IDS) { throw 'Сервер не выдал ID учётной записи ИБ для стенда' }
    $server.Kill()
    $server.WaitForExit()
    $script:session = $null
    $server = Start-AcceptanceServer 'officer'
    Wait-Until { try { (Invoke-WebRequest "$base/api/v1/health" -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200 } catch { $false } } 60 'проверочный сервер с учётной записью ИБ' | Out-Null
    Api POST '/api/v1/auth/login' @{ username = 'admin'; password = $adminPassword } | Out-Null
    $token = (Api POST '/api/v1/enrollment-tokens' @{ department = 'Приёмка' }).token

    # Параметры только на время проверки: свой каталог данных, частый опрос, свободный порт шлюза браузера.
    if (!(Test-Path -LiteralPath $policyKey)) { New-Item -Path $policyKey -Force | Out-Null }
    $watched = Join-Path $work 'watched'
    New-Item -ItemType Directory -Force $watched | Out-Null
    $settings = @{
        DLP_AGENT_DATA = $agentData
        DLP_POLL_SECONDS = '5'
        DLP_BROWSER_PORT = [string](Free-Port)
        DLP_AI_PROGRAMS = 'dlp-acceptance-ai.exe=chatgpt.com'
        DLP_WATCH_DIRECTORIES = $watched
        DLP_USB_ENFORCEMENT_ENABLED = ([bool]$IncludeUsbEnforcement).ToString().ToLowerInvariant()
    }
    foreach ($name in $settings.Keys) {
        New-ItemProperty -LiteralPath $policyKey -Name $name -Value $settings[$name] -PropertyType String -Force | Out-Null
        $agentPolicyWritten[$name] = $settings[$name]
    }

    # Папку данных заранее «готовит» обычный пользователь (в ProgramData папку может создать любой): владелец — он,
    # доступ открыт всем, внутри ссылка, уводящая карантин наружу. Служба при первом запуске должна забрать папку
    # себе (AG-04) — это проверяется ниже, после установки.
    $leakTarget = Join-Path $work 'leak-target'
    New-Item -ItemType Directory -Force $agentData, $leakTarget | Out-Null
    Set-Content -Path (Join-Path $leakTarget 'outside.txt') -Value 'outside'
    & cmd.exe /c mklink /J (Join-Path $agentData 'quarantine') $leakTarget | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'не удалось создать ссылку для проверки папки данных' }
    & icacls.exe $agentData /inheritance:r /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'не удалось открыть папку данных всем для проверки' }
    & icacls.exe $agentData /setowner $identity.Name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'не удалось назначить владельца папки данных для проверки' }

    # --- испытание 2: тихая установка без участия пользователя ---
    Check 'Тихая установка MSI (msiexec /qn) завершилась успешно' {
        $code = Run-Msi "/i `"$Msi`" SERVERURL=$base ENROLLMENTTOKEN=$token" (Join-Path $out "msi-install-$stamp.log")
        if ($code -ne 0) { throw "msiexec вернул $code, журнал msi-install-$stamp.log" }
        'код возврата 0'
    }
    Check 'Службы агента и наблюдателя установлены, запущены, запуск автоматический (AG-01, SP-01, SP-02)' {
        foreach ($name in 'UniversityDlpAgent', 'UniversityDlpGuard') {
            Wait-Until { (Service-State $name) -eq 'Running' } 60 "служба $name запущена" | Out-Null
            $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
            if ($service.StartMode -ne 'Auto') { throw "${name}: тип запуска $($service.StartMode)" }
            if ($service.StartName -ne 'LocalSystem') { throw "${name}: учётная запись $($service.StartName)" }
        }
        'обе службы Running, Auto, LocalSystem'
    }
    Check 'Компьютер зарегистрирован на сервере и на связи (испытание 1)' {
        $script:endpointId = Wait-Until { (@(Api GET '/api/v1/endpoints') | Where-Object { $_.hostname -eq $env:COMPUTERNAME -and $_.status -eq 'active' } | Select-Object -First 1).id } 90 'устройство в реестре'
        $endpoint = Wait-Until {
            $e = Api GET "/api/v1/endpoints/$script:endpointId"
            if ($e.capabilities -contains 'selfprotect.guard' -and $e.capabilities -contains 'selfprotect.console_uninstall') { $e }
        } 90 'возможности агента'
        'версия агента ' + $endpoint.agent_version + '; возможности: ' + ($endpoint.capabilities -join ', ')
    }
    Check 'Токен регистрации после регистрации убран из реестра' {
        Wait-Until { -not (Get-ItemProperty 'HKLM:\SOFTWARE\UniversityDlp\Agent' -ErrorAction SilentlyContinue).DLP_ENROLLMENT_TOKEN } 30 'удаление токена' | Out-Null
        'значение DLP_ENROLLMENT_TOKEN отсутствует'
    }
    Check 'Обычный пользователь не может остановить, запустить или удалить службу (SP-01)' {
        foreach ($name in 'UniversityDlpAgent', 'UniversityDlpGuard') {
            $sddl = ((& sc.exe sdshow $name) -join '').Trim()
            foreach ($ace in [regex]::Matches($sddl, '\(A;;([A-Z]+);;;(IU|AU|BU|WD)\)')) {
                # Права в дескрипторе записаны парами букв: сравниваются пары, а не подстроки.
                $rights = [regex]::Matches($ace.Groups[1].Value, '..') | ForEach-Object { $_.Value }
                if ($rights | Where-Object { $_ -in 'RP', 'WP', 'DT', 'DC', 'SD', 'WD', 'WO' }) { throw "${name}: у $($ace.Groups[2].Value) есть права $($ace.Groups[1].Value)" }
            }
            if ($sddl -notmatch ';;;SY\)' -or $sddl -notmatch ';;;BA\)') { throw "${name}: неожиданный дескриптор $sddl" }
        }
        'дескрипторы служб: пользователям — только запрос состояния'
    }
    Check 'Данные и настройки агента закрыты от обычных пользователей; папка, созданная заранее пользователем, взята под контроль (AG-04)' {
        # Система и администраторы компьютера. Правила читаются сразу идентификаторами: имена некоторых записей
        # Windows (пакеты приложений) обратно в идентификатор не переводятся.
        $computer = 'S-1-5-18', 'S-1-5-32-544'
        $sid = [Security.Principal.SecurityIdentifier]
        function Closed([string]$path, [bool]$own) {
            # Раздел реестра Windows PowerShell 5.1 находит только через -Path; у файлов имя берётся буквально.
            $acl = if ($path -like 'HKLM:*') { Get-Acl -Path $path } else { Get-Acl -LiteralPath $path }
            $owner = $acl.GetOwner($sid).Value
            if ($owner -notin $computer) { throw "${path}: владелец $owner — не система и не администраторы" }
            if ($own -and -not $acl.AreAccessRulesProtected) { throw "${path}: действуют правила папки выше" }
            $others = @($acl.GetAccessRules($true, $true, $sid) | Where-Object { $_.IdentityReference.Value -notin $computer })
            if ($others) { throw "${path} доступен: " + (($others | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique) -join ', ') }
        }
        foreach ($path in $agentData, (Join-Path $env:ProgramData 'UniversityDlp'), 'HKLM:\SOFTWARE\UniversityDlp\Agent') { Closed $path $true }
        $inside = @(Get-ChildItem -LiteralPath $agentData -Recurse -Force)
        foreach ($entry in $inside) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$($entry.FullName): в папке данных осталась ссылка" }
            Closed $entry.FullName $false
        }
        if (-not (Test-Path (Join-Path $agentData 'identity.bin'))) { throw 'регистрация агента лежит не в папке данных проверки' }
        if (-not (Test-Path (Join-Path $leakTarget 'outside.txt'))) { throw 'вместе со ссылкой удалено то, на что она вела' }
        "владелец — администраторы, доступ только у системы и администраторов (папка данных и $($inside.Count) объектов в ней, папка установщика, раздел реестра); подложенная ссылка убрана"
    }

    # --- испытание 11: локальная остановка и удаление отклоняются ---
    Check 'Локальная остановка службы администратором отклонена и создаёт инцидент (SP-01, SP-04)' {
        & sc.exe stop UniversityDlpAgent | Out-Null
        Start-Sleep -Seconds 12
        if ((Service-State 'UniversityDlpAgent') -ne 'Running') { Wait-Until { (Service-State 'UniversityDlpAgent') -eq 'Running' } 60 'служба снова запущена' | Out-Null }
        'служба работает; ' + (Wait-Incident 'Самозащита агента: попытка остановить службу агента')
    }
    Check 'Завершённый процесс агента перезапускается наблюдателем, создаётся инцидент (SP-02)' {
        $before = Service-Pid 'UniversityDlpAgent'
        Stop-Process -Id $before -Force
        $since = Get-Date
        $after = Wait-Until { $now = Service-Pid 'UniversityDlpAgent'; if ($now -and $now -ne $before -and (Service-State 'UniversityDlpAgent') -eq 'Running') { $now } } 90 'перезапуск агента'
        ('перезапущен через {0:N0} с; ' -f ((Get-Date) - $since).TotalSeconds) + (Wait-Incident 'Самозащита агента: процесс агента был завершён')
    }
    Check 'Завершённый наблюдатель перезапускается агентом, создаётся инцидент (SP-02)' {
        $before = Service-Pid 'UniversityDlpGuard'
        Stop-Process -Id $before -Force
        Wait-Until { $now = Service-Pid 'UniversityDlpGuard'; $now -and $now -ne $before } 120 'перезапуск наблюдателя' | Out-Null
        Wait-Incident 'Самозащита агента: вмешательство в работу службы-наблюдателя'
    }
    Check 'Локальное изменение параметров службы администратором отклонено (SP-01)' {
        & sc.exe config UniversityDlpAgent start= disabled | Out-Null
        $code = $LASTEXITCODE
        if ($code -eq 0) { throw 'sc config выполнился от имени локального администратора' }
        if ((Get-CimInstance Win32_Service -Filter "Name='UniversityDlpAgent'").StartMode -ne 'Auto') { throw 'тип запуска изменён' }
        "sc config отклонён (код $code)"
    }
    Check 'Параметры службы, изменённые в реестре, возвращаются, создаётся инцидент (SP-01, SP-03)' {
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\UniversityDlpAgent'
        Set-ItemProperty $key -Name Start -Value 4
        Wait-Until { (Get-ItemProperty $key).Start -eq 2 } 120 'тип запуска снова автоматический' | Out-Null
        Wait-Incident 'Самозащита агента: изменены параметры службы'
    }
    Check 'Подмена файлов агента обнаруживается (SP-03)' {
        $foreign = Join-Path $installFolder 'acceptance-foreign.dll'
        Set-Content -Path $foreign -Value 'not a library'
        try { Wait-Incident 'Самозащита агента: изменены файлы агента' } finally { Remove-Item $foreign -Force -ErrorAction SilentlyContinue }
    }
    Check 'Правило брандмауэра против агента обнаруживается (SP-04)' {
        & netsh.exe advfirewall firewall add rule "name=$firewallRule" dir=out action=block "program=$agentExe" enable=yes | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'не удалось добавить проверочное правило брандмауэра' }
        try { Wait-Incident 'Самозащита агента: брандмауэр блокирует связь агента' } finally { & netsh.exe advfirewall firewall delete rule "name=$firewallRule" | Out-Null }
    }

    # --- MS-03: запрет запуска программы политикой ---
    Check 'Программа, запрещённая политикой, закрывается (MS-03)' {
        $probe = Join-Path $work 'dlp-acceptance-probe.exe'
        Copy-Item (Join-Path $env:WINDIR 'System32\PING.EXE') $probe -Force
        $policy = Api POST '/api/v1/policies' @{ name = 'Приёмка: запрет программы'; channel = 'app'; condition = 'application'; value = 'dlp-acceptance-probe.exe'; mode = 'block'; severity = 'high'; department = 'Приёмка' }
        Api POST "/api/v1/policies/$($policy.id)/review" @{ version = $policy.version; comment = 'Приёмочная проверка' } | Out-Null
        Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'active' } | Out-Null
        Wait-Until { (Api GET "/api/v1/endpoints/$script:endpointId").policy_state.($policy.id) } 60 'доставка политики' | Out-Null
        # Программу запускает человек в своей сессии, а не эта проверка от имени администратора.
        $process = Start-Process $probe -ArgumentList '-n 120 127.0.0.1' -WindowStyle Hidden -PassThru
        $since = Get-Date
        try { Wait-Until { $process.HasExited } 30 'закрытие запрещённой программы' | Out-Null } finally { if (-not $process.HasExited) { $process.Kill() } }
        Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'archived' } | Out-Null
        'закрыта через {0:N1} с' -f ((Get-Date) - $since).TotalSeconds
    }

    # --- PR-01, WT-03: печать регистрируется по журналу службы печати, который агент включает сам ---
    Check 'Печать документа регистрируется: пользователь, компьютер, документ, принтер, время, страницы (PR-01)' {
        Wait-Until { (Get-WinEvent -ListLog 'Microsoft-Windows-PrintService/Operational').IsEnabled } 60 'включение журнала печати агентом' | Out-Null
        # Принтер «Microsoft Print To PDF» с портом-файлом печатает без окна выбора файла.
        $printFile = Join-Path $work 'dlp-acceptance-print.pdf'
        $printer = 'University DLP acceptance printer'
        Add-PrinterPort -Name $printFile
        Add-Printer -Name $printer -DriverName 'Microsoft Print To PDF' -PortName $printFile
        $document = 'Приёмка печати ' + [guid]::NewGuid().ToString('N').Substring(0, 6)
        try {
            Add-Type -AssemblyName System.Drawing
            $job = New-Object System.Drawing.Printing.PrintDocument
            $job.DocumentName = $document
            $job.PrinterSettings.PrinterName = $printer
            $script:printedPages = 0
            $job.add_PrintPage({
                param($source, $page)
                $page.Graphics.DrawString('University DLP: приёмка печати', (New-Object System.Drawing.Font('Arial', 20)), [System.Drawing.Brushes]::Black, 100, 100)
                $script:printedPages++
                $page.HasMorePages = $script:printedPages -lt 2
            })
            $job.Print()
            $printedEvent = Wait-Until {
                $found = Api GET "/api/v1/events?channel=print&endpoint_id=$script:endpointId"
                @($(if ($found.items) { $found.items } else { $found })) | Where-Object { $_.details.document -eq $document } | Select-Object -First 1
            } 120 'событие печати на сервере'
            if ($printedEvent.details.printer -ne $printer) { throw "принтер в событии: $($printedEvent.details.printer)" }
            if ([int]$printedEvent.details.pages -lt 1) { throw "страниц в событии: $($printedEvent.details.pages)" }
            if (-not $printedEvent.username) { throw 'в событии нет пользователя' }
            'документ «{0}», принтер «{1}», страниц {2}, пользователь {3}, время {4}' -f $printedEvent.details.document, $printedEvent.details.printer, $printedEvent.details.pages, $printedEvent.username, $printedEvent.occurred_at
        } finally {
            Remove-Printer -Name $printer -ErrorAction SilentlyContinue
            Remove-PrinterPort -Name $printFile -ErrorAction SilentlyContinue
            Remove-Item $printFile -ErrorAction SilentlyContinue
        }
    }

    # --- FL-02, MS-02: процесс файловой операции по событиям ядра (ETW), файл, открытый мессенджером ---
    Check 'Файловое событие называет процесс, который создал, изменил и удалил файл; файл, открытый мессенджером, регистрируется (FL-02, MS-02)' {
        $policy = Api POST '/api/v1/policies' @{ name = 'Приёмка: файловые операции'; channel = 'file'; condition = 'any'; mode = 'audit'; severity = 'low'; department = 'Приёмка'; create_incident = $false }
        Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'active' } | Out-Null
        $messenger = Join-Path $work 'telegram.exe'
        try {
            Wait-Until { (Api GET "/api/v1/endpoints/$script:endpointId").policy_state.($policy.id) } 60 'доставка политики' | Out-Null
            Wait-Until { (Api GET "/api/v1/endpoints/$script:endpointId").capabilities -contains 'file.process' } 90 'возможность file.process (сеанс событий ядра)' | Out-Null
            $name = 'fl02-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt'
            $file = Join-Path $watched $name
            # Создаёт cmd.exe, дописывает этот PowerShell, удаляет cmd.exe.
            Start-Process cmd.exe -ArgumentList '/c', "echo University DLP> `"$file`"" -WindowStyle Hidden -Wait
            Start-Sleep -Seconds 3
            Add-Content -LiteralPath $file -Value 'вторая строка'
            Start-Sleep -Seconds 3
            # «Мессенджер»: программа с именем telegram.exe открывает файл, как при отправке.
            Copy-Item (Join-Path $PSHOME 'powershell.exe') $messenger -Force
            Start-Process $messenger -ArgumentList '-NoProfile', '-Command', "Get-Content -LiteralPath '$file' | Out-Null" -WindowStyle Hidden -Wait
            Start-Sleep -Seconds 3
            Start-Process cmd.exe -ArgumentList '/c', "del `"$file`"" -WindowStyle Hidden -Wait
            $of = {
                param([string]$type)
                $found = Api GET "/api/v1/events?endpoint_id=$script:endpointId&limit=200"
                @($(if ($found.items) { $found.items } else { $found })) | Where-Object { $_.event_type -eq $type -and ($_.details.path -like "*$name") } | Select-Object -First 1
            }
            $created = Wait-Until { & $of 'file.created' } 90 'событие file.created'
            $modified = Wait-Until { & $of 'file.modified' } 90 'событие file.modified'
            $deleted = Wait-Until { & $of 'file.deleted' } 90 'событие file.deleted'
            $transfer = Wait-Until { & $of 'app.file_transfer' } 90 'событие app.file_transfer'
            if ($created.details.process -ne 'cmd.exe') { throw "создание: процесс «$($created.details.process)»" }
            if ($modified.details.process -ne 'powershell.exe') { throw "изменение: процесс «$($modified.details.process)»" }
            if ($deleted.details.process -ne 'cmd.exe') { throw "удаление: процесс «$($deleted.details.process)»" }
            if ($transfer.details.application -ne 'telegram' -or -not $transfer.details.sha256) { throw "передача: приложение «$($transfer.details.application)», хеш «$($transfer.details.sha256)»" }
            'создал {0} (pid {1}), изменил {2}, удалил {3}; telegram.exe открыл файл: app.file_transfer, SHA-256 {4}' -f $created.details.process, $created.details.process_id, $modified.details.process, $deleted.details.process, $transfer.details.sha256.Substring(0, 12)
        } finally {
            Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'archived' } | Out-Null
            Remove-Item $messenger -Force -ErrorAction SilentlyContinue
        }
    }

    if ($IncludeUsbEnforcement) {
      Check 'Ограничения установки USB-накопителей применяются и откатываются (US-02)' {
        $before = Get-AcceptanceUsbState $restrictions
        if (@($before.Denied.Values | Where-Object { $_.Value -in @('USBSTOR\Disk', 'USBSTOR\RAW') }).Count) {
            throw 'В Windows уже заданы проверяемые USB-ограничения. Для испытания нужен исходный список без этих идентификаторов.'
        }
        $script:usbPolicyBefore = $before
        $before | Export-Clixml -LiteralPath (Join-Path $work 'usb-policy-before.xml')
        $policy = Api POST '/api/v1/policies' @{ name = 'Приёмка: носители только разрешённые'; channel = 'usb'; condition = 'untrusted'; mode = 'block'; severity = 'medium'; department = 'Приёмка'; create_incident = $false }
        $archived = $false
        try {
            Api POST "/api/v1/policies/$($policy.id)/review" @{ version = $policy.version; comment = 'Приёмочная проверка' } | Out-Null
            Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'active' } | Out-Null
            Wait-Until { (Api GET "/api/v1/endpoints/$script:endpointId").capabilities -contains 'usb.install_policy' } 90 'возможность usb.install_policy' | Out-Null
            $applied = Wait-Until {
                $key = Get-ItemProperty $restrictions -ErrorAction SilentlyContinue
                $denied = @((Get-ItemProperty "$restrictions\DenyDeviceIDs" -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { $_.Value })
                if ($key.DenyDeviceIDs -eq 1 -and $key.AllowDenyLayered -eq 1 -and $key.AllowDeviceInstanceIDs -eq 1 -and $denied -contains 'USBSTOR\Disk') { $denied }
            } 90 'ограничения установки устройств в реестре'
            Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'archived' } | Out-Null
            $archived = $true
            'запрещены: {0}; проверка флешкой проводится отдельно на выделенном стенде' -f ($applied -join ', ')
        } finally {
            if (-not $archived) { Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'archived' } | Out-Null }
            Wait-Until {
                $denied = (Get-AcceptanceUsbState $restrictions).Denied.Values
                !@($denied | Where-Object { $_.Value -in @('USBSTOR\Disk', 'USBSTOR\RAW') }).Count
            } 90 'снятие ограничений после снятия политики' | Out-Null
        }
      }
    } else {
        Write-Host 'US-02 пропущен. Для испытания ограничений Windows на выделенном стенде укажите -IncludeUsbEnforcement.'
    }

    # --- WB-05: настольные приложения ИИ-сервисов — буфер обмена проверяет помощник службы в сеансе человека ---
    # Проверка на время меняет буфер обмена этого компьютера: текст, который в нём был, в конце возвращается.
    Check 'Запрещённый текст убирается из буфера обмена, пока перед человеком ИИ-приложение, и возвращается в другой программе (WB-05)' {
        $secret = 'Приёмка: студент Иванов, ИИН 900515300018'
        $kept = $null
        try { $kept = Get-Clipboard -Raw } catch { }
        $policy = Api POST '/api/v1/policies' @{ name = 'Приёмка: ИИН в ИИ-сервисах'; channel = 'web'; condition = 'classifier'; value = 'kz_iin'; mode = 'block'; severity = 'high'
            inspect_content = $true; department = 'Приёмка'; sites = @('chatgpt.com') }
        Api POST "/api/v1/policies/$($policy.id)/review" @{ version = $policy.version; comment = 'Приёмочная проверка' } | Out-Null
        Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'active' } | Out-Null
        $probe = Join-Path $work 'dlp-acceptance-ai.exe'
        $window = $null
        try {
            Wait-Until { (Api GET "/api/v1/endpoints/$script:endpointId").policy_state.($policy.id) } 60 'доставка политики' | Out-Null
            if ((Api GET "/api/v1/endpoints/$script:endpointId").capabilities -notcontains 'clipboard.ai') { throw 'агент не сообщил возможность clipboard.ai' }
            # Помощник: та же программа агента в сеансе человека, от имени системы.
            $helper = Wait-Until { Get-CimInstance Win32_Process -Filter "Name='dlp-agent.exe'" | Where-Object { $_.CommandLine -like '*--clipboard-guard*' } | Select-Object -First 1 } 60 'помощник буфера обмена в сеансе человека'
            $mine = (Get-Process -Id $PID).SessionId
            if ($helper.SessionId -ne $mine) { throw "помощник запущен в сеансе $($helper.SessionId), человек работает в сеансе $mine" }
            $owner = Invoke-CimMethod -InputObject $helper -MethodName GetOwnerSid
            if ($owner.Sid -ne 'S-1-5-18') { throw "помощник работает от имени $($owner.Sid), а не системы" }

            Set-Clipboard -Value $secret
            # «ИИ-приложение»: окно программы, названной агенту настройкой DLP_AI_PROGRAMS.
            Copy-Item (Join-Path $PSHOME 'powershell.exe') $probe -Force
            $form = 'Add-Type -AssemblyName System.Windows.Forms; $f = New-Object Windows.Forms.Form; $f.Text = ''University DLP: проверочное ИИ-приложение''; $f.TopMost = $true; $f.Add_Shown({ $f.Activate() }); [Windows.Forms.Application]::Run($f)'
            $window = Start-Process $probe -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($form))) -PassThru
            $since = Get-Date
            Wait-Until { $now = $null; try { $now = Get-Clipboard -Raw } catch { }; -not $now } 30 'запрещённый текст убран из буфера обмена (окно проверочного приложения должно быть впереди)' | Out-Null
            $taken = ((Get-Date) - $since).TotalSeconds
            $blocked = Wait-Until {
                $found = Api GET "/api/v1/events?channel=web&endpoint_id=$script:endpointId"
                @($(if ($found.items) { $found.items } else { $found })) | Where-Object { $_.details.enforcement_mechanism -eq 'agent.clipboard' } | Select-Object -First 1
            } 120 'событие о буфере обмена на сервере'
            if ($blocked.outcome -ne 'blocked') { throw "результат события: $($blocked.outcome)" }
            if ($blocked.details.domain -ne 'chatgpt.com' -or $blocked.details.how -ne 'clipboard') { throw "событие: сайт $($blocked.details.domain), вид $($blocked.details.how)" }
            if (($blocked | ConvertTo-Json -Depth 8) -match '900515300018') { throw 'в событии оказался сам текст' }

            # Человек уходит из «приложения»: в другой программе текст снова в буфере обмена.
            $window.Kill(); $window = $null
            [void](New-Object -ComObject WScript.Shell).AppActivate($PID)
            Wait-Until { $now = $null; try { $now = Get-Clipboard -Raw } catch { }; $now -and $now.Trim() -eq $secret } 90 'текст снова в буфере обмена после ухода из приложения (сделайте активным окно этой проверки)' | Out-Null
            'помощник в сеансе {0} от имени системы; текст убран через {1:N1} с, событие «{2}» с результатом «Заблокировано», текст возвращён' -f $mine, $taken, $blocked.event_type
        } finally {
            if ($window -and -not $window.HasExited) { $window.Kill() }
            Remove-Item $probe -Force -ErrorAction SilentlyContinue
            Api POST "/api/v1/policies/$($policy.id)/status" @{ status = 'archived' } | Out-Null
            if ($kept) { Set-Clipboard -Value $kept } else { try { Set-Clipboard -Value $null } catch { } }
        }
    }

    if ($IncludeClipboard) {
        Check 'Установленный агент применяет правила буфера и передаёт события без скопированного текста' {
            $examples = @(
                @{ Key = 'clipboard_iin_block'; Classifier = 'kz_iin'; Label = 'ИИН'; Value = '900515300018' }
                @{ Key = 'clipboard_id_document_block'; Classifier = 'kz_id_document'; Label = 'Удостоверение личности №'; Value = '123456789' }
                @{ Key = 'clipboard_phone_block'; Classifier = 'kz_phone'; Label = 'Телефон'; Value = '+7 (700) 000-00-00' }
                @{ Key = 'clipboard_iban_block'; Classifier = 'iban_kz'; Label = 'Счёт IBAN'; Value = 'KZ86 125K ZT50 0410 0100' }
                @{ Key = 'clipboard_card_block'; Classifier = 'payment_card'; Label = 'Учебная карта'; Value = '4111 1111 1111 1111' }
            )
            $policies = @{}
            $diagnosticTag = 'clipboard-acceptance-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $testedClipboard = $false
            try {
                $templates = (Api POST '/api/v1/policy-templates/apply' @{ keys = @($examples.Key) }).templates
                $published = @(Api GET '/api/v1/policies')
                foreach ($entry in $templates) {
                    if ($entry.key -in $examples.Key -and $entry.state -eq 'active' -and $entry.policy_id) {
                        $rule = $published | Where-Object { $_.id -eq $entry.policy_id } | Select-Object -First 1
                        if ($rule.published_version) { $policies[$entry.key] = $rule }
                    }
                }
                if ($policies.Count -ne $examples.Count) { throw 'Не все готовые политики буфера опубликованы.' }
                $live = Wait-Until {
                    $device = Api GET "/api/v1/endpoints/$script:endpointId"
                    if ($device.agent_version -match '^\d+\.\d+\.\d+$' -and [version]$device.agent_version -ge [version]'0.9.13' -and
                        $device.capabilities -contains 'clipboard.copy') {
                        $applied = @($policies.Values | Where-Object {
                            $receipt = $device.policy_state.($_.id)
                            $receipt.version -eq $_.published_version -and $receipt.status -eq 'clipboard'
                        })
                        if ($applied.Count -eq $policies.Count) { $device }
                    }
                } 90 'агент 0.9.13 или новее подтвердил применение всех правил буфера'

                $benign = 'Обычный текст для приёмочной проверки. ' + $diagnosticTag
                Set-Clipboard -Value $benign
                $testedClipboard = $true
                Start-Sleep -Milliseconds 1500
                if ((Get-Clipboard -Raw) -cne $benign) { throw 'Обычный текст отсутствует в буфере.' }

                foreach ($example in $examples) {
                    $ruleId = $policies[$example.Key].id
                    $seen = @((Api GET "/api/v1/events?channel=clipboard&endpoint_id=$script:endpointId").items | ForEach-Object { $_.id })
                    Set-Clipboard -Value "$diagnosticTag. $($example.Label) $($example.Value)"
                    Wait-Until {
                        try { [string]::IsNullOrEmpty((Get-Clipboard -Raw -ErrorAction Stop)) } catch { $false }
                    } 10 'агент очистил буфер обмена' | Out-Null
                    $event = Wait-Until {
                        (Api GET "/api/v1/events?channel=clipboard&endpoint_id=$script:endpointId").items | Where-Object {
                            $_.id -notin $seen -and $_.event_type -eq 'clipboard.copy' -and $_.outcome -eq 'blocked' -and
                            $_.details.enforcement_status -eq 'blocked' -and $_.details.enforcement_mechanism -eq 'agent.clipboard' -and
                            $_.matches.id -contains $ruleId -and
                            (@($_.details.classifications | Where-Object { $_.id -eq $example.Classifier -and $_.count -eq 1 }).Count -eq 1)
                        } | Select-Object -First 1
                    } 45 'сервер зарегистрировал подтверждённую блокировку'
                    $json = $event | ConvertTo-Json -Depth 8 -Compress
                    $canonical = $example.Value -replace '[^A-Za-z0-9]', ''
                    if ($json.Contains($diagnosticTag) -or $json.Contains($example.Value) -or $json.Contains($canonical)) {
                        throw 'Скопированный текст или значение классификатора попало в событие.'
                    }
                    Wait-Until {
                        (Api GET "/api/v1/incidents?endpoint_id=$script:endpointId&limit=100").items | Where-Object {
                            $_.policy_id -eq $ruleId
                        } | Select-Object -First 1
                    } 45 'сервер зарегистрировал инцидент по политике' | Out-Null
                }
                "агент $($live.agent_version) подтвердил все пять правил; обычный текст доступен, тестовые значения удалены, события и инциденты найдены"
            } finally {
                try {
                    foreach ($rule in $policies.Values) {
                        Api POST "/api/v1/policies/$($rule.id)/status" @{ status = 'archived' } | Out-Null
                    }
                } finally {
                    if ($testedClipboard) {
                        Wait-Until {
                            try {
                                $remaining = [Windows.Forms.Clipboard]::GetText()
                                if ($remaining.Contains($diagnosticTag)) { [Windows.Forms.Clipboard]::Clear() }
                                $true
                            } catch { $false }
                        } 10 'очистка тестового буфера' | Out-Null
                    }
                }
            }
        }
    }

    # --- AG-08: только команда специалиста ИБ из консоли ---
    Check 'Локальное открытие самозащиты через старый параметр отклонено' {
        $code = Agent-Code '--unlock', 'retired-password'
        if ($code -ne 1) { throw "dlp-agent --unlock вернул $code, ожидался отказ (1)" }
    }
    Check 'Локальное удаление MSI отклонено, агент работает, создан инцидент (AG-08)' {
        $code = Run-Msi "/x `"$Msi`"" (Join-Path $out "msi-remove-denied-$stamp.log")
        if ($code -eq 0) { throw 'прямой вызов msiexec /x завершился успешно' }
        if ((Service-State 'UniversityDlpAgent') -ne 'Running' -or (Service-State 'UniversityDlpGuard') -ne 'Running') { throw 'службы остановлены' }
        "msiexec вернул $code; " + (Wait-Incident 'Самозащита агента: попытка удалить агент без разрешения ИБ')
    }
    Check 'Старый параметр пароля не разрешает удаление (AG-08)' {
        $code = Run-Msi "/x `"$Msi`" UNINSTALLPASSWORD=retired-password" (Join-Path $out "msi-remove-legacy-password-$stamp.log")
        if ($code -eq 0) { throw 'msiexec /x со старым параметром пароля завершился успешно' }
        if ((Service-State 'UniversityDlpAgent') -ne 'Running') { throw 'служба остановлена' }
        "msiexec вернул $code"
    }
    Check 'Команда из консоли удаляет агент (AG-08)' { Remove-AcceptanceAgent }
    Check 'Повторная установка сохраняет регистрацию компьютера' {
        $reinstalledAt = Get-Date
        $code = Run-Msi "/i `"$Msi`" SERVERURL=$base" (Join-Path $out "msi-reinstall-$stamp.log")
        if ($code -ne 0) { throw "msiexec вернул $code" }
        Wait-Until { (Service-State 'UniversityDlpAgent') -eq 'Running' } 60 'служба запущена' | Out-Null
        $seen = (Api GET "/api/v1/endpoints/$script:endpointId").last_seen
        Wait-Until { (Api GET "/api/v1/endpoints/$script:endpointId").last_seen -ne $seen } 90 'обмен с сервером после переустановки' | Out-Null
        if (@(Api GET '/api/v1/endpoints' | Where-Object { $_.hostname -eq $env:COMPUTERNAME }).Count -ne 1) { throw 'компьютер зарегистрирован дважды' }
        # SP-03: эталон целостности прежней установки не остаётся. Иначе агент другой версии при каждом запуске
        # сообщал бы об установленных файлах как об изменённых.
        $baseline = Join-Path $env:ProgramData 'UniversityDlp\integrity-baseline.json'
        Wait-Until {
            (Test-Path -LiteralPath $baseline) -and (Get-Item -LiteralPath $baseline).LastWriteTime -ge $reinstalledAt
        } 60 'новый эталон целостности после переустановки' | Out-Null
        'то же устройство на связи; эталон целостности взят заново'
    }
    if ($IncludeScreenRecording) {
        Check 'Особый контроль: запись экрана ведётся из службы (7.18)' {
            $user = (Get-CimInstance Win32_ComputerSystem).UserName -replace '^.*\\', ''
            $order = Api POST '/api/v1/watch/orders' @{ username = $user; endpoint_id = $script:endpointId; basis = 'internal_review'; reason = 'Приёмочная проверка записи экрана'; days = 1; interval_seconds = 5 }
            Wait-Until { (Api GET "/api/v1/watch/orders/$($order.id)").frames -gt 0 } 120 'первые кадры записи' | Out-Null
            Api POST "/api/v1/watch/orders/$($order.id)/end" @{ outcome = 'Приёмочная проверка окончена' } | Out-Null
            'кадры получены сервером; постановка снята'
        }
    }
    if (-not $KeepInstalled) {
        Check 'Команда из консоли удаляет повторно установленный агент (AG-08)' { Remove-AcceptanceAgent }
    }
}
catch {
    Note 'Проверка прервана' $false $_.Exception.Message
}
finally {
    # Уборка: параметры проверки, правило брандмауэра, проверочный сервер, каталог проверки.
    & netsh.exe advfirewall firewall delete rule "name=$firewallRule" 2>$null | Out-Null
    $preserveWork = [bool]$KeepInstalled
    try {
        if (-not $KeepInstalled -and (Get-Service 'UniversityDlpAgent' -ErrorAction SilentlyContinue)) {
            Remove-AcceptanceAgent | Out-Null
        }
    } catch {
        $preserveWork = $true
        Note 'Уборка: удаление агента' $false $_.Exception.Message
    }
    if ($script:usbPolicyBefore) {
        try { Restore-AcceptanceUsbState $restrictions $script:usbPolicyBefore }
        catch {
            $preserveWork = $true
            Note 'Уборка: восстановление ограничений USB' $false ($_.Exception.Message + " Снимок исходных значений в $work\usb-policy-before.xml.")
        }
    }
    try {
        if (!$preserveWork) { Restore-AcceptanceRegistryValues $policyKey $agentPolicyBefore $agentPolicyWritten }
        elseif ($agentPolicyWritten.ContainsKey('DLP_USB_ENFORCEMENT_ENABLED')) {
            Restore-AcceptanceRegistryValues $policyKey $agentPolicyBefore @{ DLP_USB_ENFORCEMENT_ENABLED = $agentPolicyWritten.DLP_USB_ENFORCEMENT_ENABLED }
        }
    } catch {
        $preserveWork = $true
        Note 'Уборка: восстановление параметров агента' $false $_.Exception.Message
    }
    if ($server -and -not $server.HasExited) { $server.Kill() }
    if (!$preserveWork) {
        Start-Sleep -Seconds 2
        $rootPath = (Resolve-Path -LiteralPath $env:ProgramData).Path
        $workDir = Get-Item -LiteralPath $work
        if ($workDir.FullName -ne (Join-Path $rootPath "UniversityDlpAcceptance-$stamp") -or
            ($workDir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Note 'Уборка: проверка пути каталога' $false "Проверьте каталог $work"
        } else {
            Remove-Item -LiteralPath $workDir.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# --- протокол ---
$failed = @($results | Where-Object { -not $_.Passed })
$lines = @(
    '# Протокол приёмочной проверки агента University DLP', '',
    ('Дата: {0:dd.MM.yyyy HH:mm}. Компьютер: {1}. Система: {2}.' -f $started, $env:COMPUTERNAME, (Get-CimInstance Win32_OperatingSystem).Caption),
    ('Пакет: {0} (SHA-256 {1}).' -f (Split-Path -Leaf $Msi), (Get-FileHash $Msi -Algorithm SHA256).Hash.ToLower()),
    $(if (!$IncludeUsbEnforcement) { 'Проверка US-02 пропущена. Для запуска на выделенном стенде используется -IncludeUsbEnforcement.' }),
    $(if (!$IncludeClipboard) { 'Проверка общих политик буфера пропущена. Для запуска в отдельном сеансе стенда используется -IncludeClipboard.' }),
    ('Итог: пройдено {0} из {1}.' -f ($results.Count - $failed.Count), $results.Count), '',
    '| № | Проверка | Итог | Подробности |', '|---|---|---|---|'
)
$number = 0
foreach ($result in $results) {
    $number++
    $lines += ('| {0} | {1} | {2} | {3} |' -f $number, $result.Name, $(if ($result.Passed) { 'пройдено' } else { '**не пройдено**' }), ($result.Detail -replace '\|', '/' -replace '\r?\n', ' '))
}
[IO.File]::WriteAllLines($protocol, $lines, (New-Object Text.UTF8Encoding($false)))
Write-Host ''
Write-Host "Протокол: $protocol"
Write-Host ('Итог: пройдено {0} из {1}.' -f ($results.Count - $failed.Count), $results.Count) -ForegroundColor $(if ($failed.Count) { 'Red' } else { 'Green' })
exit $(if ($failed.Count) { 1 } else { 0 })
