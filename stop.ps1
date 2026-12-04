param(
    [ValidateRange(1,65535)][int]$Port=8000,
    [ValidateSet('Any','Local','Demo')][string]$Profile='Any',
    [switch]$CheckOnly,
    [int]$ExpectedProcessId
)
# Останавливает локальный сервер КазУТБ DLP, запущенный из ЭТОЙ папки на указанном порту.
# Нужен, когда сервер работает без окна (его запустила другая программа) и нажать Ctrl+C негде.
# Чужие программы на этом порту скрипт не трогает.
# Коды завершения: 0 — остановлен или не был запущен, 2 — порт занят другой программой, 1 — остановить не удалось.
$ErrorActionPreference='Stop'

function Test-DlpServer($process) {
    if (!$process) { return $false }
    $demoBinary=Join-Path $PSScriptRoot 'data\demo-bin\dlp-server.exe'
    if ($Profile -ne 'Local' -and $process.ExecutablePath -eq $demoBinary) { return $true }
    if ($Profile -eq 'Demo') { return $false }
    $localBinary=Join-Path $PSScriptRoot 'data\bin\dlp-server.exe'
    if ($process.ExecutablePath -eq $localBinary) { return $true }
    # Сервер выпуска 0.5.0 и старше: uvicorn интерпретатора из .venv этой установки.
    $venv=(Join-Path $PSScriptRoot '.venv').ToLowerInvariant()
    return [bool]($process.CommandLine -and $process.CommandLine.ToLowerInvariant().Contains($venv) -and $process.CommandLine -like '*-m uvicorn app.main:app*')
}

$listener=Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if (!$listener) { Write-Host "На порту $Port сервер не запущен."; exit 0 }
if ($ExpectedProcessId -and $listener.OwningProcess -ne $ExpectedProcessId) {
    Write-Host "Процесс на порту $Port сменился во время подготовки запуска."
    exit 2
}
$server=Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
if (!(Test-DlpServer $server)) {
    Write-Host "Порт $Port занят другой программой или другим профилем DLP ($($server.Name), PID $($listener.OwningProcess))."
    exit 2
}
if ($CheckOnly) { exit 0 }
$targets=@($server)
# Интерпретатор из .venv запускал основной процесс Python с той же командной строкой; останавливаются оба.
$launcher=Get-CimInstance Win32_Process -Filter "ProcessId=$($server.ParentProcessId)" -ErrorAction SilentlyContinue
if (Test-DlpServer $launcher) { $targets+=$launcher }
foreach ($target in $targets) { Stop-Process -Id $target.ProcessId -Force -ErrorAction SilentlyContinue }
foreach ($attempt in 1..40) {
    if (!(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) {
        Write-Host "Сервер DLP на порту $Port остановлен (PID $(($targets | ForEach-Object { $_.ProcessId }) -join ', '))."
        exit 0
    }
    Start-Sleep -Milliseconds 250
}
Write-Host "Не удалось освободить порт $Port."
exit 1
