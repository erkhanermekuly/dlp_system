# Installs a staged update of the University DLP agent and takes it back when the new version does not start
# (TZ 2.1, AG-07). The agent starts this script itself, as the system account, from the program folder the script
# sits in (crate dlp-identity: update::apply, update::roll_back). It is installed with the agent and never fetched
# from the server.
#
#   apply-update.ps1 -StagedPackage <file> -ExpectedSha256 <hex> -ExpectedVersion <x.y.z>
#       Checks the package once more (place, hash, Authenticode publisher pinned for the service, version), stops
#       the watchdog and the agent, keeps the program files in previous\, puts the new ones, leaves
#       update-pending.json in the data folder, starts the services and waits. The new version removes the marker
#       after its first successful exchange with the server. If the services do not come up, or the marker is
#       still there after 10 minutes, previous\ is put back, the old version is started and update-status.json
#       says rolled_back and why; the agent tells the server.
#
#   apply-update.ps1 -Rollback [-Reason <text>]
#       The way back alone, for the watchdog: when a marker is overdue and no instance of this script is at work
#       any more (the computer was restarted during the wait).
#
# A package is dlp-agent.exe itself, or a cabinet (.cab) with the files of the program folder under their names
# (dlp-agent.exe, dlp-inspect.exe, ocr\...). Either is one file with one Authenticode signature. Files the package
# does not hold stay as they are.
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)][string]$StagedPackage,
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)][string]$ExpectedSha256,
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)][string]$ExpectedVersion,
    [Parameter(ParameterSetName = 'Rollback', Mandatory = $true)][switch]$Rollback,
    [Parameter(ParameterSetName = 'Rollback')][string]$Reason = 'The new version did not confirm an exchange with the server',
    # Loads the functions and does nothing. The checks of the crate use it: they run an update and the way back
    # in a scratch folder, with the services played by stand-ins.
    [Parameter(ParameterSetName = 'Functions', Mandatory = $true)][switch]$FunctionsOnly
)
$ErrorActionPreference = 'Stop'
$AgentService = 'UniversityDlpAgent'
$GuardService = 'UniversityDlpGuard'
# How long the new version has to make its first exchange with the server, and how often the marker is looked at.
$ProbationMinutes = 10
$PollSeconds = 5

# A setting of the agent, found the way the agent finds it (dlp-agent, settings.rs): the environment - this script
# inherits the one of the agent that started it, where the agent has already put its settings - then the group
# policy, then what the installer wrote; last, the environment of the service as the script of the C# agent set it.
function Get-AgentSetting([string]$Name) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ($value -and $value.Trim()) { return $value.Trim() }
    foreach ($key in 'HKLM:\SOFTWARE\Policies\UniversityDlp\Agent', 'HKLM:\SOFTWARE\UniversityDlp\Agent') {
        $value = (Get-ItemProperty -Path $key -Name $Name -ErrorAction SilentlyContinue).$Name
        if ($value -and "$value".Trim()) { return "$value".Trim() }
    }
    $lines = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$AgentService" -Name Environment -ErrorAction SilentlyContinue).Environment
    foreach ($line in $lines) {
        if ($line -like "$Name=*") { return $line.Substring($Name.Length + 1).Trim() }
    }
    return ''
}

# The thumbprint of the certificate that signed a file, when Windows finds the signature valid and trusted.
function Get-Publisher([string]$File) {
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    if ($signature.Status -ne 'Valid') { throw 'A valid trusted Authenticode signature is required' }
    return $signature.SignerCertificate.Thumbprint
}

# The version of a program: its version resource, or - the agent is built without one - what it says of itself
# (dlp-agent.exe --version prints "dlp-agent 0.9.1"). Empty when neither tells. The program was checked before
# (hash of the signed manifest, publisher), so it may be asked.
function Get-ProgramVersion([string]$File) {
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($File).ProductVersion
    if ($version) { return $version.Split('+')[0] }
    try {
        $start = New-Object Diagnostics.ProcessStartInfo($File, '--version')
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.CreateNoWindow = $true
        $process = [Diagnostics.Process]::Start($start)
        try {
            $said = $process.StandardOutput.ReadToEndAsync()
            if (!$process.WaitForExit(15000)) {
                $process.Kill()
                return ''
            }
            if ($said.Result -match '(\d+\.\d+\.\d+)') { return $Matches[1] }
        }
        finally { $process.Dispose() }
    }
    catch { }
    return ''
}

# JSON the agent reads: no byte-order mark, and never half a file (written beside, then moved over).
function Write-JsonFile([string]$Path, [Collections.IDictionary]$Content) {
    $temporary = "$Path.tmp"
    [IO.File]::WriteAllText($temporary, ($Content | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temporary -Destination $Path -Force
}

# What the agent tells the server after its next heartbeat.
function Write-Status([string]$Data, [string]$Version, [string]$Status, [string]$Message) {
    if ($Message.Length -gt 900) { $Message = $Message.Substring(0, 900) }
    Write-JsonFile (Join-Path $Data 'update-status.json') ([ordered]@{ version = $Version; status = $Status; message = $Message; at = [DateTime]::UtcNow.ToString('o') })
}

# The marker of an update on probation. Until it says "ready" the agent confirms nothing: a computer that lost
# power while the files were exchanged comes back with the marker, and the watchdog puts previous\ back.
function Write-Marker([string]$Data, [string]$Version, [bool]$Ready) {
    Write-JsonFile (Join-Path $Data 'update-pending.json') ([ordered]@{ version = $Version; ready = $Ready; at = [DateTime]::UtcNow.ToString('o') })
}

# Whether a path is the folder $Folder or lies in it.
function Test-Within([string]$Path, [string]$Folder) {
    return $Folder -and ($Path -eq $Folder -or $Path.StartsWith($Folder.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase))
}

# Copies every file under $Source over $Destination: folders are merged, files replaced, whatever their size and
# time (robocopy leaves a file alone when those are equal, and what must be in place afterwards is what was meant).
# A file that is busy for a moment (a scanner, a helper that is just ending) is tried again.
function Copy-Tree([string]$Source, [string]$Destination, [string]$Except = '') {
    $from = [IO.Path]::GetFullPath($Source).TrimEnd('\')
    [void][IO.Directory]::CreateDirectory($Destination)
    foreach ($item in @(Get-ChildItem -LiteralPath $from -Recurse -Force | Where-Object { !(Test-Within $_.FullName $Except) })) {
        $target = Join-Path $Destination $item.FullName.Substring($from.Length + 1)
        if ($item.PSIsContainer) {
            [void][IO.Directory]::CreateDirectory($target)
            continue
        }
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $target))
        for ($attempt = 1; ; $attempt++) {
            try {
                Copy-Item -LiteralPath $item.FullName -Destination $target -Force
                break
            }
            catch {
                if ($attempt -ge 5) { throw "The file $($item.Name) could not be put in place ($($_.Exception.Message))" }
                Start-Sleep -Seconds 2
            }
        }
    }
}

# Removes from $Destination what $Source does not hold, the folder $Except aside.
function Remove-Extras([string]$Source, [string]$Destination, [string]$Except) {
    $to = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
    $extras = @(Get-ChildItem -LiteralPath $to -Recurse -Force | Where-Object {
            !(Test-Within $_.FullName $Except) -and !(Test-Path -LiteralPath (Join-Path $Source $_.FullName.Substring($to.Length + 1)))
        })
    # The deepest first: a folder is removed after what it holds.
    foreach ($item in ($extras | Sort-Object -Property { $_.FullName.Length } -Descending)) {
        if (Test-Path -LiteralPath $item.FullName) { Remove-Item -LiteralPath $item.FullName -Recurse -Force }
    }
}

# Keeps the program files as they are now: previous\ becomes an exact copy of the program folder.
function Save-Previous([string]$Install) {
    $previous = Join-Path $Install 'previous'
    if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Recurse -Force }
    Copy-Tree $Install $previous $previous
}

# Puts the new files over the program folder; files the package does not hold stay.
function Install-Files([string]$Fresh, [string]$Install) {
    Copy-Tree $Fresh $Install
}

function Test-Previous([string]$Install) {
    return (Test-Path -LiteralPath (Join-Path $Install 'previous\dlp-agent.exe'))
}

# Makes the program folder what it was before the update, removing what the update added; previous\ stays.
function Restore-Previous([string]$Install) {
    if (!(Test-Previous $Install)) { throw 'Nothing to roll back to' }
    $previous = Join-Path $Install 'previous'
    Copy-Tree $previous $Install
    Remove-Extras $previous $Install $previous
}

# Removes the unpacked files of a package.
function Remove-Fresh([string]$Fresh) {
    if ($Fresh -and (Test-Path -LiteralPath $Fresh)) { Remove-Item -LiteralPath $Fresh -Recurse -Force -ErrorAction SilentlyContinue }
}

# The new files of a package, in a folder beside it; nothing is left there when the package cannot be used. The
# package was checked before this is called (signed manifest, hash, publisher), so what it holds is trusted the
# way dlp-agent.exe in it is.
function Expand-Package([string]$Package) {
    $fresh = Join-Path (Split-Path -Parent $Package) 'files'
    Remove-Fresh $fresh
    New-Item -ItemType Directory -Path $fresh | Out-Null
    try {
        $head = New-Object byte[] 4
        $stream = [IO.File]::OpenRead($Package)
        try { [void]$stream.Read($head, 0, 4) } finally { $stream.Dispose() }
        $kind = [Text.Encoding]::ASCII.GetString($head)
        if ($kind.StartsWith('MZ')) {
            Copy-Item -LiteralPath $Package -Destination (Join-Path $fresh 'dlp-agent.exe')
        }
        elseif ($kind -ceq 'MSCF') {
            # tar.exe of Windows (since Windows 10 1803) reads cabinets and keeps every name; expand.exe gives the
            # only file of a one-file cabinet the name of the cabinet. tar refuses names that lead out of the folder.
            $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
            if (!(Test-Path -LiteralPath $tar)) { throw 'The package cannot be unpacked: this Windows has no tar.exe' }
            & $tar -xf $Package -C $fresh | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'The package cannot be unpacked' }
        }
        else { throw 'The package is neither a program nor a cabinet' }
        if (!(Test-Path -LiteralPath (Join-Path $fresh 'dlp-agent.exe'))) { throw 'The package holds no dlp-agent.exe' }
    }
    catch {
        Remove-Fresh $fresh
        throw
    }
    return $fresh
}

# Helpers of the agent (screen capture in the sessions of users, the content module) run from the program folder.
# The service ends them when it stops; a file can be replaced only when none is left, so one that lingers is ended.
function Stop-Programs([string]$Install) {
    $folder = [IO.Path]::GetFullPath($Install).TrimEnd('\') + '\'
    $running = {
        Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($folder, [StringComparison]::OrdinalIgnoreCase) }
    }
    $waited = [Diagnostics.Stopwatch]::StartNew()
    while ((& $running) -and $waited.Elapsed.TotalSeconds -lt 15) { Start-Sleep -Milliseconds 500 }
    & $running | Stop-Process -Force -ErrorAction SilentlyContinue
}

# The watchdog first: it would start the agent again. With -Force a service that does not answer the service
# manager (a new version that hangs) is ended as a process; an old version that works is never treated so.
function Stop-AgentServices([switch]$Force) {
    foreach ($name in $GuardService, $AgentService) {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (!$service -or $service.Status -eq 'Stopped') { continue }
        try {
            Stop-Service -Name $name -Force
            (Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
        catch {
            if (!$Force) { throw "The service $name could not be stopped" }
            $id = (Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue).ProcessId
            if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Start-AgentServices {
    foreach ($name in $AgentService, $GuardService) {
        if (!(Get-Service -Name $name -ErrorAction SilentlyContinue)) { continue }
        Start-Service -Name $name
        (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    }
}

# The state of the agent service, for the reason of a rollback.
function Get-AgentState {
    return [string](Get-Service -Name $AgentService -ErrorAction SilentlyContinue).Status
}

# The way back: the old files, the old version running, and the reason left for the server.
function Undo-Update([string]$Install, [string]$Data, [string]$Version, [string]$Why) {
    $marker = Join-Path $Data 'update-pending.json'
    if (!(Test-Previous $Install)) {
        # Trying again would change nothing: the marker goes, so that the watchdog does not come back for it.
        Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
        Write-Status $Data $Version 'failed' "Rollback is not possible, no previous version is kept: $Why"
        return
    }
    try {
        Stop-AgentServices -Force
        Stop-Programs $Install
        Restore-Previous $Install
        Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
        Write-Status $Data $Version 'rolled_back' $Why
    }
    catch {
        # The marker stays: the watchdog starts the way back again.
        Write-Status $Data $Version 'failed' "Rollback failed ($($_.Exception.Message)): $Why"
    }
    try { Start-AgentServices } catch { }
}

# The way back alone, for a marker nobody waits on any more. Nothing happens without a marker.
function Invoke-Rollback([string]$Install, [string]$Data, [string]$Why) {
    $marker = Join-Path $Data 'update-pending.json'
    if (!(Test-Path -LiteralPath $marker)) { return }
    $version = ''
    try { $version = [string](Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json).version } catch { }
    Undo-Update $Install $Data $version $Why
}

# An update from the checks to the end of the probation. Returns 0 when the new version runs and has confirmed
# itself, 1 when nothing was changed (or the old files were put back before anything new ran), 2 after a rollback.
function Install-Update([string]$Install, [string]$Data, [string]$Package, [string]$Sha256, [string]$Version) {
    # The checks. Nothing on the computer is touched before all of them pass.
    $fresh = ''
    try {
        $staging = [IO.Path]::GetFullPath((Join-Path $Data 'updates')).TrimEnd('\') + '\'
        $candidate = [IO.Path]::GetFullPath($Package)
        if (!$candidate.StartsWith($staging, [StringComparison]::OrdinalIgnoreCase)) { throw 'Package is outside the managed staging directory' }
        if ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ne $Sha256) { throw 'Package digest rejected' }
        $publisher = Get-Publisher $candidate
        $pinned = (Get-AgentSetting 'DLP_UPDATE_SIGNER_THUMBPRINT') -replace '[^0-9A-Fa-f]', ''
        if (!$pinned -or $publisher -ne $pinned) { throw 'Publisher is not pinned for this service' }
        $fresh = Expand-Package $candidate
        # A program built without a version resource is checked by the agent instead: it confirms the update only
        # when it runs the version the marker names, and an update that is not confirmed is taken back.
        $built = Get-ProgramVersion (Join-Path $fresh 'dlp-agent.exe')
        if ($built -and $built -ne $Version) { throw 'Executable version differs from the signed manifest' }
    }
    catch {
        Write-Status $Data $Version 'failed' $_.Exception.Message
        Remove-Fresh $fresh
        return 1
    }

    # The exchange of the files.
    $replaced = $false
    try {
        Stop-AgentServices
        Stop-Programs $Install
        Save-Previous $Install
        Write-Marker $Data $Version $false
        $replaced = $true
        Install-Files $fresh $Install
        Write-Marker $Data $Version $true
    }
    catch {
        $why = $_.Exception.Message
        $kept = 'the previous version was kept'
        if ($replaced) {
            try { Restore-Previous $Install } catch { $kept = "the previous files could not be put back ($($_.Exception.Message))" }
        }
        Remove-Item -LiteralPath (Join-Path $Data 'update-pending.json') -Force -ErrorAction SilentlyContinue
        Write-Status $Data $Version 'failed' "Installation failed ($why); $kept"
        try { Start-AgentServices } catch { }
        Remove-Fresh $fresh
        return 1
    }

    # The probation of the new version.
    $marker = Join-Path $Data 'update-pending.json'
    $why = ''
    try { Start-AgentServices } catch { $why = "The services of the new version did not start ($($_.Exception.Message))" }
    if (!$why) {
        $waited = [Diagnostics.Stopwatch]::StartNew()
        while ((Test-Path -LiteralPath $marker) -and $waited.Elapsed.TotalMinutes -lt $ProbationMinutes) { Start-Sleep -Seconds $PollSeconds }
        if (Test-Path -LiteralPath $marker) {
            $why = "The new version did not confirm an exchange with the server within $ProbationMinutes minutes (service: $(Get-AgentState))"
        }
    }
    if ($why) { Undo-Update $Install $Data $Version $why }
    # The unpacked copy is not needed any more. The package itself stays: the agent removes it when it confirms
    # the update, and after a rollback it keeps the agent from fetching the same release at every exchange.
    Remove-Fresh $fresh
    if ($why) { return 2 }
    return 0
}

if ($FunctionsOnly) { return }

$Install = $PSScriptRoot
$Data = Get-AgentSetting 'DLP_AGENT_DATA'
if (!$Data) { $Data = Join-Path $env:ProgramData 'UniversityDlp' }

# One update or one way back at a time on this computer; the turn is given up when this script ends.
$turn = New-Object Threading.Mutex($false, 'Global\UniversityDlpUpdate')
try { if (!$turn.WaitOne(0)) { exit 0 } } catch [Threading.AbandonedMutexException] { }

if ($Rollback) {
    Invoke-Rollback $Install $Data $Reason
    exit 0
}
$outcome = Install-Update $Install $Data $StagedPackage $ExpectedSha256 $ExpectedVersion | Select-Object -Last 1
exit [int]$outcome
