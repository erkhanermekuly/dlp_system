param([int]$Port=8000)
# Останавливает локальный сервер КазУТБ DLP, запущенный из ЭТОЙ папки на указанном порту.
# Нужен, когда сервер работает без окна (его запустила другая программа) и нажать Ctrl+C негде.
# Чужие программы на этом порту скрипт не трогает.
# Коды завершения: 0 — остановлен или не был запущен, 2 — порт занят другой программой, 1 — остановить не удалось.
$ErrorActionPreference='Stop'

function Test-DlpServer($process) {
    if (!$process) { return $false }
    # Сервер этой установки: программа data\bin\dlp-server.exe из этой папки...
    $binary=(Join-Path $PSScriptRoot 'data\bin\dlp-server.exe').ToLowerInvariant()
    if ($process.ExecutablePath -and $process.ExecutablePath.ToLowerInvariant() -eq $binary) { return $true }
    # ...либо сервер выпуска 0.5.0 и старше: uvicorn приложения app.main, запущенный интерпретатором из её .venv.
    $venv=(Join-Path $PSScriptRoot '.venv').ToLowerInvariant()
    return [bool]($process.CommandLine -and $process.CommandLine.ToLowerInvariant().Contains($venv) -and $process.CommandLine -like '*-m uvicorn app.main:app*')
}

$listener=Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if (!$listener) { Write-Host "На порту $Port сервер не запущен."; exit 0 }
$server=Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
if (!(Test-DlpServer $server)) {
    Write-Host "Порт $Port занят другой программой: $($server.Name), PID $($listener.OwningProcess). Она не остановлена."
    exit 2
}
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
