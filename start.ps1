param([switch]$Demo, [ValidateRange(1,65535)][int]$Port=8000, [ValidateSet('on','off')][string]$Mfa, [switch]$Lan, [ValidateRange(1,65535)][int]$LanPort=8443, [switch]$AgentLan, [switch]$NoAssistant)
$ErrorActionPreference='Stop'
if ($AgentLan) { $Lan=$true }
if ($Demo -and !$PSBoundParameters.ContainsKey('Port')) { $Port=8001 }
if ($Lan -and $LanPort -eq $Port) { throw 'Для локального HTTP и сетевого HTTPS укажите разные порты.' }
$profile=if($Demo){'Demo'}else{'Local'}
Set-Location -LiteralPath $PSScriptRoot
New-Item -ItemType Directory -Force data | Out-Null
# Повторный запуск может остановить сервер своего профиля из этой папки.
$listeners=@(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
$portOwners=@($listeners | Select-Object -ExpandProperty OwningProcess -Unique)
if ($portOwners.Count -gt 1) { throw "На порту $Port работают несколько процессов. Выберите свободный порт с помощью -Port." }
$previousPid=if($portOwners.Count){$portOwners[0]}else{0}
if ($previousPid) {
    & (Join-Path $PSScriptRoot 'stop.ps1') -Port $Port -Profile $profile -CheckOnly -ExpectedProcessId $previousPid
    if ($LASTEXITCODE -ne 0) { throw "Порт $Port занят. Выберите свободный порт с помощью -Port." }
}
if ($Lan -and (Get-NetTCPConnection -LocalPort $LanPort -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $listeners.OwningProcess -notcontains $_.OwningProcess })) {
    throw "Порт HTTPS $LanPort занят. Выберите свободный порт с помощью -LanPort."
}

# Rewriting the same inheritable ACL makes Windows walk every child of data, including build caches.
$dataPath = Join-Path $PSScriptRoot 'data'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $dataAccounts = @($identity.User.Value, 'S-1-5-18', 'S-1-5-32-544' | Sort-Object -Unique) }
finally { $identity.Dispose() }
$dataAcl = Get-Acl -LiteralPath $dataPath
$inherit = [Security.AccessControl.InheritanceFlags]::ObjectInherit -bor [Security.AccessControl.InheritanceFlags]::ContainerInherit
$rules = @($dataAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
$allowedAccounts = @($rules | Where-Object {
    !$_.IsInherited -and $_.AccessControlType -eq 'Allow' -and $_.FileSystemRights -eq 'FullControl' -and
    $_.InheritanceFlags -eq $inherit -and $_.PropagationFlags -eq 'None'
} | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
if (!$dataAcl.AreAccessRulesProtected -or $rules.Count -ne $dataAccounts.Count -or
    ($dataAccounts -join '|') -ne ($allowedAccounts -join '|')) {
    $dataGrants = $dataAccounts | ForEach-Object { "*$($_):(OI)(CI)F" }
    & icacls.exe $dataPath /inheritance:r /grant:r $dataGrants | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to restrict local data directory ACL' }
}

# Двухфакторная аутентификация для ЛОКАЛЬНОГО запуска (сервер слушает только 127.0.0.1).
# Выбор хранится отдельно для рабочего режима и демостенда. "start.cmd -Mfa off" выключает MFA полностью — она не требуется,
# не предлагается и в консоли не показывается; "start.cmd -Mfa on" возвращает обязательную MFA.
# Без файла MFA обязательна. Сетевое развёртывание (compose.yaml) этой настройкой не управляется: там MFA обязательна всегда.
$mfaPath=Join-Path $PSScriptRoot $(if($Demo){'data/demo-mfa.txt'}else{'data/local-mfa.txt'})
$selectedMfa=if($Mfa){$Mfa}elseif(Test-Path -LiteralPath $mfaPath){[IO.File]::ReadAllText($mfaPath).Trim()}else{'on'}
$mfaRequired=$selectedMfa -ne 'off'
if ($mfaRequired) { Write-Host 'MFA: обязательна для администраторов.' }
else { Write-Host "MFA: ВЫКЛЮЧЕНА ($mfaPath), вход только по паролю." }

# Сервер — одна программа на Go: data/bin/dlp-server.exe. Она собирается из папки server, когда на компьютере
# есть Go (в data/go или в PATH); готовая программа запускается и без него.
$packagedServer=Join-Path $PSScriptRoot 'data/bin/dlp-server.exe'
$server=if($Demo){Join-Path $PSScriptRoot 'data/demo-bin/dlp-server.exe'}else{$packagedServer}
$launchServer=$server
$go=Join-Path $PSScriptRoot 'data/go/bin/go.exe'
if (!(Test-Path $go)) { $found=Get-Command go.exe -ErrorAction SilentlyContinue; $go=if($found){$found.Source}else{$null} }
$startupStage=Join-Path $dataPath ('.startup-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $startupStage | Out-Null
$pendingBin=Join-Path $startupStage 'bin'
$keepStartupStage=$false

function Install-PreparedFile([string]$Source, [string]$Destination) {
    if (Test-Path -LiteralPath $Destination) {
        [IO.File]::Replace($Source, $Destination, "$Source.previous")
    } else {
        [IO.File]::Move($Source, $Destination)
    }
}

try {
    if ($go) {
        New-Item -ItemType Directory -Path $pendingBin | Out-Null
        if ($go -like (Join-Path $PSScriptRoot 'data\*')) { $env:GOROOT=Join-Path $PSScriptRoot 'data/go' }
        $env:GOPATH=Join-Path $PSScriptRoot 'data/gopath'; $env:GOCACHE=Join-Path $PSScriptRoot 'data/gocache'
        $env:GOFLAGS='-mod=mod'; $env:GOTOOLCHAIN='local'; $env:CGO_ENABLED='0'
        & (Join-Path $PSScriptRoot 'server\materialize.ps1')  # OneDrive cloud files break the Go build
        Push-Location server
        try { & $go build -trimpath -o $pendingBin ./cmd/...; if($LASTEXITCODE -ne 0){throw 'Не удалось собрать сервер (go build)'} } finally { Pop-Location }
        $launchServer=Join-Path $pendingBin 'dlp-server.exe'
    } else {
        if ($Demo -and (Test-Path -LiteralPath $packagedServer) -and
            (!(Test-Path -LiteralPath $server) -or (Get-Item -LiteralPath $packagedServer).LastWriteTimeUtc -gt (Get-Item -LiteralPath $server).LastWriteTimeUtc)) {
            New-Item -ItemType Directory -Path $pendingBin | Out-Null
            $launchServer=Join-Path $pendingBin 'dlp-server.exe'
            Copy-Item -LiteralPath $packagedServer -Destination $launchServer
        }
        if (!(Test-Path -LiteralPath $launchServer)) {
            throw 'Нет ни готового сервера (data/bin/dlp-server.exe), ни Go для его сборки. Установите Go с https://go.dev/dl/ или распакуйте его в data/go.'
        }
        # Без Go запускается готовая программа. Если исходники сервера новее её, новые возможности не заработают.
        $serverBuilt = (Get-Item -LiteralPath $launchServer).LastWriteTimeUtc
        $newer = @(Get-ChildItem (Join-Path $PSScriptRoot 'server') -Recurse -File -Include *.go, *.sql, go.mod, go.sum -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -gt $serverBuilt })
        if ($newer.Count -gt 0) { Write-Warning 'Сервер устарел: его исходники новее программы data/bin/dlp-server.exe, а Go не найден. Установите Go (https://go.dev/dl/) или распакуйте его в data/go.' }
    }
    if (!(Test-Path -LiteralPath $launchServer -PathType Leaf)) { throw 'Сборка не создала dlp-server.exe.' }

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
    $assistantConfigPath=Join-Path $dataPath 'local-assistant.json'
    if ($NoAssistant) {
        $env:DLP_ASSISTANT_BASE_URL=$env:DLP_ASSISTANT_MODEL=$env:DLP_ASSISTANT_API_KEY=$env:DLP_ASSISTANT_TIMEOUT=$env:DLP_ASSISTANT_ALLOW_REMOTE_HTTPS=$null
    } elseif (!$env:DLP_ASSISTANT_BASE_URL -and !$env:DLP_ASSISTANT_MODEL -and !$env:DLP_ASSISTANT_API_KEY) {
        $env:DLP_ASSISTANT_ALLOW_REMOTE_HTTPS=$null
        if (!$Demo -and !$Lan -and (Test-Path -LiteralPath $assistantConfigPath -PathType Leaf)) {
            try {
                $assistantConfig=[IO.File]::ReadAllText($assistantConfigPath) | ConvertFrom-Json
                if ($assistantConfig.api_key_dpapi) {
                    $assistantKey=ConvertTo-SecureString -String $assistantConfig.api_key_dpapi
                    try { $env:DLP_ASSISTANT_API_KEY=[Net.NetworkCredential]::new('', $assistantKey).Password }
                    finally { $assistantKey.Dispose() }
                }
                $env:DLP_ASSISTANT_BASE_URL=$assistantConfig.base_url
                $env:DLP_ASSISTANT_MODEL=$assistantConfig.model
                if ($assistantConfig.allow_remote_https -is [bool] -and $assistantConfig.allow_remote_https) {
                    $env:DLP_ASSISTANT_ALLOW_REMOTE_HTTPS='true'
                }
                if (!$env:DLP_ASSISTANT_TIMEOUT -and $assistantConfig.timeout) {
                    $env:DLP_ASSISTANT_TIMEOUT=$assistantConfig.timeout
                }
                Write-Host 'ИИ-ассистент: используется data/local-assistant.json.'
            } catch {
                $env:DLP_ASSISTANT_BASE_URL=$env:DLP_ASSISTANT_MODEL=$env:DLP_ASSISTANT_API_KEY=$env:DLP_ASSISTANT_ALLOW_REMOTE_HTTPS=$null
                Write-Warning 'Не удалось прочитать настройки ИИ из data/local-assistant.json. Доступна статистическая сводка.'
            }
        } else {
            # Use the already installed local model when this machine is running Ollama.
            try {
                $localModels=Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2
                if ($localModels.models.name -contains 'qwen3:8b') {
                    $env:DLP_ASSISTANT_BASE_URL='http://127.0.0.1:11434/v1'
                    $env:DLP_ASSISTANT_MODEL='qwen3:8b'
                    if (!$env:DLP_ASSISTANT_TIMEOUT) { $env:DLP_ASSISTANT_TIMEOUT='60s' }
                    Write-Host 'ИИ-ассистент: локальная модель qwen3:8b (Ollama).'
                }
            } catch {
                # The console can still calculate statistics when Ollama is unavailable.
            }
        }
    }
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
        & $launchServer tls-init $tls $env:COMPUTERNAME localhost 127.0.0.1 @lanAddresses
        if($LASTEXITCODE -ne 0){throw 'Не удалось подготовить сертификаты сервера'}
        $env:DLP_TLS_CERT_FILE=Join-Path $tls 'server.pem'
        $env:DLP_TLS_KEY_FILE=Join-Path $tls 'server.key'
        $env:DLP_TLS_LISTEN="0.0.0.0:$LanPort"
        if ($AgentLan) { $env:DLP_TLS_AGENT_ONLY='true' }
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
    # Консоль собирается из frontend/src. Её собирают заново, когда исходники новее сборки (например, после обновления
    # из Git): иначе браузер получал бы прежнюю консоль без новых разделов.
    $consoleParent = Join-Path $PSScriptRoot 'frontend'
    $consoleDist = Join-Path $consoleParent 'dist'
    $consoleBuild = Join-Path $consoleDist 'index.html'
    $served = Join-Path $PSScriptRoot $(if($Demo){'data/demo-console'}else{'data/console'})
    $servedIndex = Join-Path $served 'index.html'
    $preparedConsole = $null
    $builtAt = if (Test-Path $consoleBuild) { (Get-Item $consoleBuild).LastWriteTimeUtc } else { [DateTime]::MinValue }
    $sourceDirs = (Join-Path $consoleParent 'src'), (Join-Path $consoleParent 'public')
    $consoleSources = @(Get-ChildItem -LiteralPath $sourceDirs -Recurse -File -ErrorAction SilentlyContinue) +
        @('index.html', 'package.json', 'package-lock.json', 'vite.config.ts', 'tsconfig.json' | ForEach-Object { Get-Item (Join-Path $PSScriptRoot "frontend/$_") -ErrorAction SilentlyContinue })
    if (@($consoleSources | Where-Object { $_ -and $_.LastWriteTimeUtc -gt $builtAt }).Count -gt 0) {
        if (Get-Command npm.cmd -ErrorAction SilentlyContinue) {
            Write-Host 'Консоль: исходники новее сборки, собираю заново...'
            Push-Location frontend
            try {
                # Зависимости ставятся заново, только когда их ещё нет или изменился package-lock.json.
                $installed = 'node_modules/.package-lock.json'
                $ready = $true
                if (!(Test-Path $installed) -or (Get-Item 'package-lock.json').LastWriteTimeUtc -gt (Get-Item $installed).LastWriteTimeUtc) {
                    npm.cmd ci
                    $ready = $LASTEXITCODE -eq 0
                }
                $buildOutput = Join-Path $startupStage 'console'
                if ($ready) {
                    npm.cmd run build -- --outDir $buildOutput --emptyOutDir
                    $ready = $LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath (Join-Path $buildOutput 'index.html') -PathType Leaf)
                }
                if ($ready) {
                    $preparedConsole = $buildOutput
                } else {
                    # Without a network the dependencies cannot be fetched: the server still starts with the previous console.
                    if ((Test-Path -LiteralPath $consoleBuild) -or (Test-Path -LiteralPath $servedIndex)) { Write-Warning 'Консоль не собралась, использую прежнюю сборку.' }
                    else { throw 'Не удалось собрать консоль (npm ci / npm run build)' }
                }
            } finally { Pop-Location }
        } elseif ((Test-Path -LiteralPath $consoleBuild) -or (Test-Path -LiteralPath $servedIndex)) {
            Write-Warning 'Консоль устарела: её исходники новее сборки, а npm не найден. Установите Node.js (https://nodejs.org/), иначе в браузере будет прежняя консоль.'
        } else {
            throw 'Нет собранной консоли (frontend/dist) и нет npm для её сборки. Установите Node.js с https://nodejs.org/.'
        }
    }
    # Сервер раздаёт копию консоли, снятую при запуске (data/console): пересборка frontend/dist при работающем сервере
    # (разработка, тесты) не ломает открытые вкладки. Файлы прежних сборок остаются для вкладок, открытых до перезапуска
    # (они сами предложат обновить страницу), и удаляются через 30 дней.
    $consoleSnapshot = $preparedConsole
    if (!$consoleSnapshot -and (Test-Path -LiteralPath $consoleBuild -PathType Leaf)) {
        foreach ($attempt in 1..2) {
            $snapshot = Join-Path $startupStage "snapshot-$attempt"
            try {
                $before = (Get-FileHash -LiteralPath $consoleBuild).Hash
                $assetsBefore = @(Get-ChildItem (Join-Path $consoleDist 'assets') -File -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object Name)
                & robocopy.exe $consoleDist $snapshot /E /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
                if ($LASTEXITCODE -ge 8) { throw 'Не удалось скопировать сборку консоли.' }
                $copied = (Get-FileHash -LiteralPath (Join-Path $snapshot 'index.html')).Hash
                $assetsCopied = @(Get-ChildItem (Join-Path $snapshot 'assets') -File -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object Name)
                if ($before -ne $copied -or $before -ne (Get-FileHash -LiteralPath $consoleBuild).Hash -or
                    ($assetsBefore -join '|') -ne ($assetsCopied -join '|')) {
                    throw 'Сборка консоли изменилась во время копирования.'
                }
                $consoleSnapshot = $snapshot
                break
            } catch {
                if ($attempt -lt 2) { continue }
                if (!(Test-Path -LiteralPath $servedIndex -PathType Leaf)) { throw }
                Write-Warning 'Не удалось снять копию текущей сборки консоли, использую рабочую.'
            }
        }
    }
    $pendingIndex = Join-Path $startupStage 'index.html'
    $builtAssets = @()
    if ($consoleSnapshot) {
        $snapshotIndex = Join-Path $consoleSnapshot 'index.html'
        $html = [IO.File]::ReadAllText($snapshotIndex)
        foreach ($asset in [regex]::Matches($html, '["''](/assets/[^"''?#]+)')) {
            if (!(Test-Path -LiteralPath (Join-Path $consoleSnapshot $asset.Groups[1].Value.TrimStart('/')) -PathType Leaf)) {
                throw "В сборке консоли отсутствует $($asset.Groups[1].Value)."
            }
        }
        & robocopy.exe $consoleSnapshot $served /E /XF index.html /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw 'Не удалось подготовить файлы консоли в data/console.' }
        Copy-Item -LiteralPath $snapshotIndex -Destination $pendingIndex
        $builtAssets = @(Get-ChildItem (Join-Path $consoleSnapshot 'assets') -File -ErrorAction SilentlyContinue | ForEach-Object Name)
    } elseif (!(Test-Path -LiteralPath $servedIndex -PathType Leaf)) {
        throw 'Не найдена готовая сборка консоли.'
    }
    if ($preparedConsole) {
        $previousConsole = Join-Path $startupStage 'previous-console'
        if (Test-Path -LiteralPath $consoleDist) {
            $existingConsole = (Resolve-Path -LiteralPath $consoleDist).Path
            if ($existingConsole -ne $consoleDist) { throw 'Неожиданный путь к сборке консоли.' }
            [IO.Directory]::Move($existingConsole, $previousConsole)
        }
        try {
            [IO.Directory]::Move($preparedConsole, $consoleDist)
        } catch {
            if (Test-Path -LiteralPath $previousConsole) {
                try {
                    [IO.Directory]::Move($previousConsole, $consoleDist)
                } catch {
                    $keepStartupStage=$true
                    Write-Warning "Предыдущая сборка сохранена в $previousConsole."
                }
            }
            throw
        }
    }
    $env:DLP_STATIC_DIR = $served

    # До этого места предыдущий сервер остаётся доступным. Перепроверяем, кто занял порты за время сборки.
    $cutoverPorts = if($Lan){@($Port,$LanPort)}else{@($Port)}
    $newListeners = Get-NetTCPConnection -LocalPort $cutoverPorts -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.OwningProcess -ne $previousPid }
    if ($newListeners) { throw 'Не удалось запустить сервер: порты изменились во время подготовки.' }
    if ($previousPid) {
        & (Join-Path $PSScriptRoot 'stop.ps1') -Port $Port -Profile $profile -ExpectedProcessId $previousPid
        if ($LASTEXITCODE -ne 0) { throw "Не удалось освободить порт $Port." }
    }

    # База приводится к версии сервера после остановки старого процесса.
    & $launchServer migrate
    if ($LASTEXITCODE -ne 0) { throw 'Database migration failed; server was not started' }
    if ($Demo) {
        & $launchServer seed-demo
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось создать демонстрационные данные' }
        Write-Host 'DEMO: используются синтетические данные.'
    }
    if ($launchServer -ne $server) {
        $serverDir = Split-Path -Parent $server
        New-Item -ItemType Directory -Force -Path $serverDir | Out-Null
        foreach ($program in Get-ChildItem -LiteralPath $pendingBin -File -Filter '*.exe') {
            Install-PreparedFile $program.FullName (Join-Path $serverDir $program.Name)
        }
    }
    if ($Mfa) { [IO.File]::WriteAllText($mfaPath,$selectedMfa) }
    if (Test-Path -LiteralPath $pendingIndex -PathType Leaf) {
        Install-PreparedFile $pendingIndex $servedIndex
        $now = [DateTime]::UtcNow
        foreach ($name in $builtAssets) { (Get-Item -LiteralPath (Join-Path $served "assets/$name")).LastWriteTimeUtc = $now }
        Get-ChildItem (Join-Path $served 'assets') -File -ErrorAction SilentlyContinue |
            Where-Object { $builtAssets -notcontains $_.Name -and $_.LastWriteTimeUtc -lt $now.AddDays(-30) } |
            Remove-Item -Force -ErrorAction Continue
    }
} finally {
    $resolvedStage = (Resolve-Path -LiteralPath $startupStage -ErrorAction SilentlyContinue).Path
    if (!$keepStartupStage -and $resolvedStage -eq $startupStage -and [IO.Path]::GetDirectoryName($resolvedStage) -eq $dataPath) {
        Remove-Item -LiteralPath $resolvedStage -Recurse -Force -ErrorAction Continue
    }
}
Write-Host "University DLP: http://127.0.0.1:$Port"
Write-Host "Логин: admin. Первоначальный пароль находится в $credentialPath (если вы его не меняли)."
if ($mfaRequired) { Write-Host 'После первого входа консоль попросит настроить MFA: понадобится приложение-аутентификатор на телефоне. Выключить MFA на этом компьютере: start.cmd -Mfa off' }
else { Write-Host 'Вход только по паролю: двухфакторная аутентификация выключена.' }
if ($Lan) {
    foreach ($address in $lanAddresses) { Write-Host "Для компьютеров сети: https://${address}:$LanPort" }
    Write-Host 'Папку с агентом для другого компьютера собирает deployment\agent-kit.ps1'
    if ($env:DLP_TLS_AGENT_ONLY -eq 'true') { Write-Host 'Сетевой HTTPS принимает запросы агентов. Консоль доступна по локальному адресу.' }
    elseif (-not $mfaRequired) { Write-Warning 'Консоль доступна из локальной сети по одному паролю: MFA выключена. Включить: start.cmd -Mfa on' }
}
Write-Host "Для остановки нажмите Ctrl+C в этом окне или запустите stop.cmd -Port $Port."
& $server
exit $LASTEXITCODE
