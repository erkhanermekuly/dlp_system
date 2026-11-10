param([switch]$Demo, [int]$Port=8000, [ValidateSet('on','off')][string]$Mfa)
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
if (!(Test-Path '.venv/Scripts/python.exe')) { python -m venv .venv }
$python=Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
$env:PYTHONIOENCODING='utf-8'
$env:PYTHONPATH=Join-Path $PSScriptRoot 'backend'
& icacls.exe (Join-Path $PSScriptRoot 'data') /inheritance:r /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if($LASTEXITCODE -ne 0){throw 'Failed to restrict local data directory ACL'}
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
$env:DATABASE_URL=if($Demo){'sqlite:///./data/demo.db'}else{'sqlite:///./data/local.db'}
$env:DLP_MFA=if($mfaRequired){'required'}else{'off'}
$env:REQUIRE_MFA=if($mfaRequired){'true'}else{'false'}
& $python -m pip install -r backend/requirements.txt --quiet
if ($LASTEXITCODE -ne 0) { throw 'Не удалось установить Python-зависимости' }
& $python -m app.migrate
if($LASTEXITCODE -ne 0){throw 'Database migration failed; server was not started'}
$env:AUTO_CREATE_SCHEMA='false'
if (!(Test-Path 'frontend/dist/index.html')) {
    Push-Location frontend
    try { npm.cmd ci; if($LASTEXITCODE -ne 0){throw 'npm ci failed'}; npm.cmd run build; if($LASTEXITCODE -ne 0){throw 'Frontend build failed'} } finally { Pop-Location }
}
if($Demo){ & $python -m app.seed_demo; Write-Host 'DEMO: используются синтетические данные.' }
Write-Host "University DLP: http://127.0.0.1:$Port"
Write-Host "Логин: admin. Первоначальный пароль находится в $credentialPath (если вы его не меняли)."
if ($mfaRequired) { Write-Host 'После первого входа консоль попросит настроить MFA: понадобится приложение-аутентификатор на телефоне. Выключить MFA на этом компьютере: start.cmd -Mfa off' }
else { Write-Host 'Вход только по паролю: двухфакторная аутентификация выключена.' }
Write-Host 'Для остановки нажмите Ctrl+C в этом окне или запустите stop.cmd.'
& $python -m uvicorn app.main:app --host 127.0.0.1 --port $Port
