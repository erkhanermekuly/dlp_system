param([switch]$Demo, [int]$Port=8000, [ValidateSet('on','off')][string]$Mfa, [switch]$Lan, [int]$LanPort=8443)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
New-Item -ItemType Directory -Force data | Out-Null
# Двухфакторная аутентификация для ЛОКАЛЬНОГО запуска (сервер слушает только 127.0.0.1).
# Выбор запоминается в data/local-mfa.txt: "start.cmd -Mfa off" выключает её полностью — она не требуется,
# не предлагается и в консоли не показывается; "start.cmd -Mfa on" возвращает обязательную MFA.
# Без файла MFA обязательна. Сетевое развёртывание (compose.yaml) этой настройкой не управляется: там MFA обязательна всегда.
$mfaPath=Join-Path $PSScriptRoot 'data/local-mfa.txt'
if ($Mfa) { [IO.File]::WriteAllText($mfaPath,$Mfa) }
$mfaRequired=!((Test-Path $mfaPath) -and ([IO.File]::ReadAllText($mfaPath).Trim().ToLowerInvariant() -eq 'off'))
if ($mfaRequired) { Write-Host 'MFA: обязательна для администраторов.' }
else { Write-Host 'MFA: ВЫКЛЮЧЕНА (локальная настройка data/local-mfa.txt), вход только по паролю. Вернуть: start.cmd -Mfa on' }
# Сервер, уже работающий на этом порту, продолжал бы отдавать старый код, пока под ним обновляется база.
# Прежний сервер этой же установки останавливается; чужая программа на порту — причина не запускаться.
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "Порт $Port уже занят. Проверяю, не прежний ли это сервер DLP..."
    & (Join-Path $PSScriptRoot 'stop.ps1') -Port $Port
    if ($LASTEXITCODE -ne 0) { throw "Порт $Port занят, сервер не запущен. Освободите порт или укажите другой: start.cmd -Port 8001" }
}
& icacls.exe (Join-Path $PSScriptRoot 'data') /inheritance:r /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if($LASTEXITCODE -ne 0){throw 'Failed to restrict local data directory ACL'}

# Сервер — одна программа на Go: data/bin/dlp-server.exe. Она собирается из папки server, когда на компьютере
# есть Go (в data/go или в PATH); готовая программа запускается и без него.
$server=Join-Path $PSScriptRoot 'data/bin/dlp-server.exe'
$go=Join-Path $PSScriptRoot 'data/go/bin/go.exe'
if (!(Test-Path $go)) { $found=Get-Command go.exe -ErrorAction SilentlyContinue; $go=if($found){$found.Source}else{$null} }
if ($go) {
    New-Item -ItemType Directory -Force (Split-Path $server) | Out-Null
    if ($go -like (Join-Path $PSScriptRoot 'data\*')) { $env:GOROOT=Join-Path $PSScriptRoot 'data/go' }
    $env:GOPATH=Join-Path $PSScriptRoot 'data/gopath'; $env:GOCACHE=Join-Path $PSScriptRoot 'data/gocache'
    $env:GOFLAGS='-mod=mod'; $env:GOTOOLCHAIN='local'; $env:CGO_ENABLED='0'
    & (Join-Path $PSScriptRoot 'server\materialize.ps1')  # OneDrive cloud files break the Go build
    Push-Location server
    try { & $go build -trimpath -o (Split-Path $server) ./cmd/...; if($LASTEXITCODE -ne 0){throw 'Не удалось собрать сервер (go build)'} } finally { Pop-Location }
} elseif (!(Test-Path $server)) {
    throw 'Нет ни готового сервера (data/bin/dlp-server.exe), ни Go для его сборки. Установите Go с https://go.dev/dl/ или распакуйте его в data/go.'
}

$credentialPath=Join-Path $PSScriptRoot 'data/local-admin.txt'
if (!(Test-Path $credentialPath)) {
    $bytes=New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password=[Convert]::ToBase64String($bytes)
    [IO.File]::WriteAllText($credentialPath,$password)
    & icacls.exe $credentialPath /inheritance:r /grant:r "$($env:USERNAME):(F)" | Out-Null
}
$env:DLP_ADMIN_PASSWORD=[IO.File]::ReadAllText($credentialPath).Trim()
$env:DLP_KEY_FILE=Join-Path $PSScriptRoot 'data/mfa.key'
$env:DLP_AUDIT_KEY_FILE=Join-Path $PSScriptRoot 'data/audit.key'
$env:DLP_EVIDENCE_KEY_FILE=Join-Path $PSScriptRoot 'data/evidence.key'
# Записи экрана особого контроля: ключ отдельно от папки с записями; у демонстрационной базы своя папка.
$env:DLP_RECORDING_KEY_FILE=Join-Path $PSScriptRoot 'data/recordings.key'
$env:DLP_RECORDINGS_DIR=Join-Path $PSScriptRoot $(if($Demo){'data/demo-recordings'}else{'data/recordings'})
$env:DATABASE_URL=if($Demo){'sqlite:///./data/demo.db'}else{'sqlite:///./data/local.db'}
$env:DLP_MFA=if($mfaRequired){'required'}else{'off'}
$env:DLP_LISTEN="127.0.0.1:$Port"
$env:DLP_STATIC_DIR=Join-Path $PSScriptRoot 'frontend/dist'
# Готовые политики (блокировка ИИН, счетов, паролей и грифа на съёмных носителях, учёт записи): включаются один раз,
# политику, которую администратор потом убрал, сервер заново не создаёт. Отключить: $env:DLP_DEFAULT_POLICIES='off'
if(-not $env:DLP_DEFAULT_POLICIES){$env:DLP_DEFAULT_POLICIES='recommended'}
# Пилот в локальной сети (-Lan): кроме локального адреса сервер слушает защищённый адрес (HTTPS) для других
# компьютеров сети. Центр сертификации установки и сертификат сервера создаются в data/tls; агентам передаётся
# только data/tls/ca.pem — его кладёт в папку с агентом deployment\agent-kit.ps1.
$lanAddresses=@()
if ($Lan) {
    $lanAddresses=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.IPAddress })
    $tls=Join-Path $PSScriptRoot 'data/tls'
    & $server tls-init $tls $env:COMPUTERNAME localhost 127.0.0.1 @lanAddresses
    if($LASTEXITCODE -ne 0){throw 'Не удалось подготовить сертификаты сервера'}
    $env:DLP_TLS_CERT_FILE=Join-Path $tls 'server.pem'
    $env:DLP_TLS_KEY_FILE=Join-Path $tls 'server.key'
    $env:DLP_TLS_LISTEN="0.0.0.0:$LanPort"
    # Входящие подключения — только из локальной подсети. Правило брандмауэра создаётся один раз, нужны права администратора.
    $rule="University DLP $LanPort"
    if (-not (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) {
        Write-Host "Брандмауэр Windows: разрешаю входящие подключения на порт $LanPort из локальной сети. Подтвердите запрос Windows."
        $command="New-NetFirewallRule -DisplayName '$rule' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $LanPort -RemoteAddress LocalSubnet -Profile Any | Out-Null"
        # Запрос Windows показывает отдельный процесс: сервер запускается, не дожидаясь ответа на него.
        $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',"Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile','-EncodedCommand','$encoded'"
        Write-Host "Если запрос отклонён, другие компьютеры не подключатся, пока администратор не выполнит: $command" 
    }
}
# База приводится к версии сервера до запуска; перед изменением структуры её копия остаётся в data/backups.
& $server migrate
if($LASTEXITCODE -ne 0){throw 'Database migration failed; server was not started'}
if (!(Test-Path 'frontend/dist/index.html')) {
    Push-Location frontend
    try { npm.cmd ci; if($LASTEXITCODE -ne 0){throw 'npm ci failed'}; npm.cmd run build; if($LASTEXITCODE -ne 0){throw 'Frontend build failed'} } finally { Pop-Location }
}
if($Demo){ & $server seed-demo; if($LASTEXITCODE -ne 0){throw 'Не удалось создать демонстрационные данные'}; Write-Host 'DEMO: используются синтетические данные.' }
Write-Host "University DLP: http://127.0.0.1:$Port"
Write-Host "Логин: admin. Первоначальный пароль находится в $credentialPath (если вы его не меняли)."
if ($mfaRequired) { Write-Host 'После первого входа консоль попросит настроить MFA: понадобится приложение-аутентификатор на телефоне. Выключить MFA на этом компьютере: start.cmd -Mfa off' }
else { Write-Host 'Вход только по паролю: двухфакторная аутентификация выключена.' }
if ($Lan) {
    foreach ($address in $lanAddresses) { Write-Host "Для компьютеров сети: https://${address}:$LanPort" }
    Write-Host 'Папку с агентом для другого компьютера собирает deployment\agent-kit.ps1'
    if (-not $mfaRequired) { Write-Warning 'Консоль доступна из локальной сети по одному паролю: MFA выключена. Включить: start.cmd -Mfa on' }
}
Write-Host 'Для остановки нажмите Ctrl+C в этом окне или запустите stop.cmd.'
& $server
