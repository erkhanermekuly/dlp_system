param([switch]$Demo, [int]$Port=8000)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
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
New-Item -ItemType Directory -Force data | Out-Null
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
$env:REQUIRE_MFA='true'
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
Write-Host 'После первого входа консоль попросит настроить MFA: понадобится приложение-аутентификатор на телефоне.'
Write-Host 'Для остановки нажмите Ctrl+C в этом окне или запустите stop.cmd.'
& $python -m uvicorn app.main:app --host 127.0.0.1 --port $Port
