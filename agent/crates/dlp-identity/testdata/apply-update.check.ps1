# Exercises what can be exercised of agent\installer\apply-update.ps1 without services and without elevation, in a
# scratch folder: the script parses; its file handling keeps previous\, puts new files, puts previous\ back and
# unpacks a package; and whole updates - confirmed, taken back, refused - run from the checks to the end of the
# probation with the services, the environment of the service and the signature played by stand-ins.
# Run by the checks of dlp-identity, which also pass what the agent itself counts with.
param(
    [Parameter(Mandatory = $true)][string]$Script,
    [Parameter(Mandatory = $true)][string]$Work,
    [string]$ExpectAgentService = 'UniversityDlpAgent',
    [string]$ExpectGuardService = 'UniversityDlpGuard',
    [int]$ExpectProbationMinutes = 10,
    # A program built without a version resource that answers --version with "name 1.2.3" (cargo.exe, as the agent
    # itself is built); without it the reading of such a version is not exercised.
    [string]$ProgramWithoutVersionResource = ''
)
$ErrorActionPreference = 'Stop'

function Assert([bool]$Condition, [string]$What) {
    if (!$Condition) { throw "FAILED: $What" }
}

function Text([string]$Path) {
    return [IO.File]::ReadAllText($Path)
}

function Put([string]$Path, [string]$Content) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    [IO.File]::WriteAllText($Path, $Content)
}

# 1. The script is PowerShell without mistakes of syntax, and plain ASCII (Windows PowerShell reads a script
#    without a byte-order mark in the code page of the computer).
$tokens = $null
$mistakes = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$tokens, [ref]$mistakes)
Assert ($mistakes.Count -eq 0) "the script parses: $($mistakes | Select-Object -First 1)"
Assert (([IO.File]::ReadAllBytes($Script) | Where-Object { $_ -gt 127 }).Count -eq 0) 'the script is ASCII'

. $Script -FunctionsOnly
Assert ($AgentService -eq $ExpectAgentService -and $GuardService -eq $ExpectGuardService) 'the script names the services as the agent does'
Assert ($ProbationMinutes -eq $ExpectProbationMinutes) 'the script waits as long as the agent counts with'

# 2. An update and the way back, on files.
$install = Join-Path $Work 'program'
$previous = Join-Path $install 'previous'
Put (Join-Path $install 'dlp-agent.exe') 'MZ agent 0.9.0'
Put (Join-Path $install 'dlp-inspect.exe') 'MZ inspect 0.9.0'
Put (Join-Path $install 'ocr\model.dat') 'model of 0.9.0'
Put (Join-Path $install 'release-public.pem') 'pinned key'
Assert (!(Test-Previous $install)) 'nothing is kept before the first update'
$refused = $false
try { Restore-Previous $install } catch { $refused = $true }
Assert $refused 'there is no way back without previous\'

$fresh = Join-Path $Work 'files'
Put (Join-Path $fresh 'dlp-agent.exe') 'MZ agent 0.9.1'
Put (Join-Path $fresh 'dlp-inspect.exe') 'MZ inspect 0.9.1'
Put (Join-Path $fresh 'ocr\extra.dat') 'new in 0.9.1'
Put (Join-Path $fresh 'licences\NEW.txt') 'new in 0.9.1'

Save-Previous $install
Assert (Test-Previous $install) 'the program files are kept'
Assert ((Text (Join-Path $previous 'dlp-agent.exe')) -eq 'MZ agent 0.9.0') 'previous\ holds the old agent'
Assert ((Text (Join-Path $previous 'ocr\model.dat')) -eq 'model of 0.9.0') 'previous\ holds the folders too'
Assert (!(Test-Path (Join-Path $previous 'previous'))) 'previous\ does not hold itself'

Install-Files $fresh $install
Assert ((Text (Join-Path $install 'dlp-agent.exe')) -eq 'MZ agent 0.9.1') 'the new agent is in place'
Assert ((Text (Join-Path $install 'dlp-inspect.exe')) -eq 'MZ inspect 0.9.1') 'the new content module is in place'
Assert ((Text (Join-Path $install 'ocr\model.dat')) -eq 'model of 0.9.0') 'a file the package does not hold stays'
Assert (Test-Path (Join-Path $install 'ocr\extra.dat')) 'a new file in a folder is in place'
Assert (Test-Path (Join-Path $install 'licences\NEW.txt')) 'a new folder is in place'
Assert ((Text (Join-Path $previous 'dlp-agent.exe')) -eq 'MZ agent 0.9.0') 'previous\ is not touched by the new files'

Restore-Previous $install
Assert ((Text (Join-Path $install 'dlp-agent.exe')) -eq 'MZ agent 0.9.0') 'the old agent is back'
Assert ((Text (Join-Path $install 'dlp-inspect.exe')) -eq 'MZ inspect 0.9.0') 'the old content module is back'
Assert (!(Test-Path (Join-Path $install 'ocr\extra.dat'))) 'a file the update added is gone'
Assert (!(Test-Path (Join-Path $install 'licences'))) 'a folder the update added is gone'
Assert ((Text (Join-Path $install 'release-public.pem')) -eq 'pinned key') 'what the update did not touch is as before'
Assert (Test-Previous $install) 'previous\ survives the way back'

# A file of the same size and time but another content is still exchanged (robocopy would call it the same).
$stamp = (Get-Item (Join-Path $install 'dlp-agent.exe')).LastWriteTimeUtc
Put (Join-Path $fresh 'dlp-agent.exe') 'MZ agent 0.9.2'
(Get-Item (Join-Path $fresh 'dlp-agent.exe')).LastWriteTimeUtc = $stamp
Install-Files $fresh $install
Assert ((Text (Join-Path $install 'dlp-agent.exe')) -eq 'MZ agent 0.9.2') 'a file of the same size and time is exchanged'
# The next update keeps what is in place now, not what was kept before.
Save-Previous $install
Assert ((Text (Join-Path $previous 'dlp-agent.exe')) -eq 'MZ agent 0.9.2') 'previous\ follows the program folder'
Assert (Test-Path (Join-Path $previous 'licences\NEW.txt')) 'previous\ holds what the last update added'

# The settings of the agent are found in the environment the agent hands down to the script; what nobody set is
# empty (the registry of this computer is asked too, and has no such setting).
$env:DLP_CHECK_OF_THE_SCRIPT = '  as the agent has it '
Assert ((Get-AgentSetting 'DLP_CHECK_OF_THE_SCRIPT') -eq 'as the agent has it') 'a setting is read from the environment the agent hands down'
Remove-Item Env:DLP_CHECK_OF_THE_SCRIPT
Assert ((Get-AgentSetting 'DLP_CHECK_OF_THE_SCRIPT') -eq '') 'a setting nobody set is empty'

# The version of a program: from its version resource, or from what it says of itself; unknown otherwise.
$windows = Get-ProgramVersion (Join-Path $env:SystemRoot 'System32\whoami.exe')
Assert ($windows -match '^\d+\.\d+\.\d+') "a version resource is read ($windows)"
Put (Join-Path $Work 'no-program.exe') 'MZ but no program'
Assert ((Get-ProgramVersion (Join-Path $Work 'no-program.exe')) -eq '') 'what is no program has no version'
if ($ProgramWithoutVersionResource) {
    $said = (& $ProgramWithoutVersionResource --version | Select-Object -First 1) -replace '^\S+\s+(\d+\.\d+\.\d+).*$', '$1'
    Assert ($said -match '^\d+\.\d+\.\d+$') "the program of the check says its version ($said)"
    Assert ((Get-ProgramVersion $ProgramWithoutVersionResource) -eq $said) "a program without a version resource is asked for its version ($said)"
}
else { 'NOTE: no program without a version resource was given; reading the version a program says of itself is not exercised' }

# 3. The marker and the status: JSON without a byte-order mark, replaced as a whole.
$marker = Join-Path $Work 'update-pending.json'
Write-JsonFile $marker ([ordered]@{ version = '0.9.1'; ready = $false; at = [DateTime]::UtcNow.ToString('o') })
Write-JsonFile $marker ([ordered]@{ version = '0.9.1'; ready = $true; at = [DateTime]::UtcNow.ToString('o') })
$bytes = [IO.File]::ReadAllBytes($marker)
Assert ($bytes[0] -eq 0x7B) 'the marker starts with a brace, not with a byte-order mark'
$read = Text $marker | ConvertFrom-Json
Assert ($read.version -eq '0.9.1' -and $read.ready -eq $true) 'the marker is read back'
Assert (!(Test-Path "$marker.tmp")) 'no temporary file is left'
Write-Status $Work '0.9.1' 'rolled_back' ('The new version did not confirm an exchange with the server within 10 minutes ' + ('x' * 2000))
$status = Text (Join-Path $Work 'update-status.json') | ConvertFrom-Json
Assert ($status.status -eq 'rolled_back' -and $status.version -eq '0.9.1' -and $status.message.Length -le 900) 'the status is written and its message is bounded'

# 4. A package is the program itself or a cabinet with the program folder; anything else is refused.
$stage = Join-Path $Work 'updates\0.9.1'
Put (Join-Path $stage 'dlp-agent.exe') 'MZ agent 0.9.1'
$files = Expand-Package (Join-Path $stage 'dlp-agent.exe')
Assert ($files -eq (Join-Path $stage 'files')) 'the new files are put beside the package'
Assert ((Text (Join-Path $files 'dlp-agent.exe')) -eq 'MZ agent 0.9.1') 'a program is its own only file'

# A cabinet of the files named (path on disk, name in the cabinet), made with the tool of Windows.
function New-Cabinet([string]$Folder, [string[]]$Files) {
    $directives = Join-Path $Work 'kit.ddf'
    @(
        '.OPTION EXPLICIT', '.Set CabinetNameTemplate=update.cab', ".Set DiskDirectoryTemplate=$Folder", '.Set Cabinet=on', '.Set Compress=on',
        '.Set MaxDiskSize=0', '.Set RptFileName=nul', '.Set InfFileName=nul'
    ) + $Files | Set-Content -Encoding ASCII -LiteralPath $directives
    & (Join-Path $env:SystemRoot 'System32\makecab.exe') /F $directives | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'a cabinet is made for the check'
    return (Join-Path $Folder 'update.cab')
}

$source = Join-Path $Work 'kit'
Put (Join-Path $source 'dlp-agent.exe') 'MZ agent 0.9.3'
Put (Join-Path $source 'ocr\model.dat') 'model of 0.9.3'
$cabinet = New-Cabinet $stage @("`"$source\dlp-agent.exe`" `"dlp-agent.exe`"", "`"$source\ocr\model.dat`" `"ocr\model.dat`"")
$files = Expand-Package $cabinet
Assert ((Text (Join-Path $files 'dlp-agent.exe')) -eq 'MZ agent 0.9.3') 'a cabinet is unpacked, and what an earlier package left is gone'
Assert ((Text (Join-Path $files 'ocr\model.dat')) -eq 'model of 0.9.3') 'folders of a cabinet are unpacked'

# A cabinet with one file only: the file keeps its own name (expand.exe would give it the name of the cabinet).
Put (Join-Path $source 'dlp-agent.exe') 'MZ agent 0.9.4'
$cabinet = New-Cabinet $stage @("`"$source\dlp-agent.exe`" `"dlp-agent.exe`"")
$files = Expand-Package $cabinet
Assert ((Text (Join-Path $files 'dlp-agent.exe')) -eq 'MZ agent 0.9.4') 'a cabinet of one file is unpacked under the name of the file'
Assert (!(Test-Path (Join-Path $files 'ocr'))) 'what the cabinet before left is gone'

# A cabinet without the program is no update.
$cabinet = New-Cabinet $stage @("`"$source\ocr\model.dat`" `"ocr\model.dat`"")
$refused = $false
try { Expand-Package $cabinet | Out-Null } catch { $refused = $true }
Assert $refused 'a cabinet without dlp-agent.exe is refused'

Put (Join-Path $stage 'update.bin') 'neither of the two'
$refused = $false
try { Expand-Package (Join-Path $stage 'update.bin') | Out-Null } catch { $refused = $true }
Assert $refused 'a package that is neither a program nor a cabinet is refused'

# 5. Without previous\ the way back gives up for good and says so, without touching any service.
$lonely = Join-Path $Work 'lonely'
Put (Join-Path $lonely 'dlp-agent.exe') 'MZ agent'
$data = Join-Path $Work 'data'
New-Item -ItemType Directory -Force -Path $data | Out-Null
Write-JsonFile (Join-Path $data 'update-pending.json') ([ordered]@{ version = '0.9.1'; ready = $true; at = [DateTime]::UtcNow.ToString('o') })
Undo-Update $lonely $data '0.9.1' 'check'
Assert (!(Test-Path (Join-Path $data 'update-pending.json'))) 'the marker goes when there is nothing to go back to'
$status = Text (Join-Path $data 'update-status.json') | ConvertFrom-Json
Assert ($status.status -eq 'failed') 'the server is told that the way back was not possible'

# 6. Whole updates, from the checks to the end of the probation, with the services, the environment of the service
#    and the signature played by stand-ins. Everything else is the script itself.
$calls = New-Object Collections.ArrayList
$play = @{ pinned = 'ab 12 cd 34'; publisher = 'AB12CD34'; refuseStop = $false; failStart = 0; atStart = $null; marker = '' }
function Get-AgentSetting([string]$Name) {
    if ($Name -eq 'DLP_UPDATE_SIGNER_THUMBPRINT') { return $play.pinned }
    return ''
}
function Get-Publisher([string]$File) {
    if (!$play.publisher) { throw 'A valid trusted Authenticode signature is required' }
    return $play.publisher
}
function Stop-AgentServices([switch]$Force) {
    if ($Force) { [void]$calls.Add('stop by force') } else { [void]$calls.Add('stop') }
    if ($play.refuseStop -and !$Force) { throw 'The service UniversityDlpAgent could not be stopped' }
}
function Start-AgentServices {
    [void]$calls.Add('start')
    # What the new version finds when it starts.
    if ($play.marker -and (Test-Path -LiteralPath $play.marker)) { $play.atStart = Text $play.marker | ConvertFrom-Json }
    if ($play.failStart -gt 0) {
        $play.failStart--
        throw 'the service did not reach the state Running'
    }
}
function Get-AgentState { return 'Running' }
$PollSeconds = 1

# A computer with version 0.9.0 installed and a package of 0.9.1 staged; returns its folders and the package.
function New-Computer([string]$Name) {
    $computer = @{ install = (Join-Path $Work "$Name\program"); data = (Join-Path $Work "$Name\data") }
    Put (Join-Path $computer.install 'dlp-agent.exe') 'MZ agent 0.9.0'
    Put (Join-Path $computer.install 'dlp-inspect.exe') 'MZ inspect 0.9.0'
    Put (Join-Path $computer.install 'ocr\model.dat') 'model of 0.9.0'
    $kit = Join-Path $Work "$Name\kit"
    Put (Join-Path $kit 'dlp-agent.exe') 'MZ agent 0.9.1'
    Put (Join-Path $kit 'dlp-inspect.exe') 'MZ inspect 0.9.1'
    Put (Join-Path $kit 'ocr\extra.dat') 'new in 0.9.1'
    $staging = Join-Path $computer.data 'updates\0.9.1'
    New-Item -ItemType Directory -Force -Path $staging | Out-Null
    $computer.package = New-Cabinet $staging @(
        "`"$kit\dlp-agent.exe`" `"dlp-agent.exe`"", "`"$kit\dlp-inspect.exe`" `"dlp-inspect.exe`"", "`"$kit\ocr\extra.dat`" `"ocr\extra.dat`"")
    $computer.sha256 = (Get-FileHash -LiteralPath $computer.package -Algorithm SHA256).Hash.ToLowerInvariant()
    $computer.marker = Join-Path $computer.data 'update-pending.json'
    $computer.status = Join-Path $computer.data 'update-status.json'
    $calls.Clear()
    $play.pinned = 'ab 12 cd 34'; $play.publisher = 'AB12CD34'; $play.refuseStop = $false; $play.failStart = 0; $play.atStart = $null
    $play.marker = $computer.marker
    # A probation of three seconds unless a check says otherwise: a check that goes wrong must not wait ten minutes.
    $script:ProbationMinutes = 0.05
    return $computer
}

function Update([hashtable]$Computer, [string]$Package = $Computer.package, [string]$Sha256 = $Computer.sha256) {
    return [int](Install-Update $Computer.install $Computer.data $Package $Sha256 '0.9.1' | Select-Object -Last 1)
}

function Agent([hashtable]$Computer) {
    return Text (Join-Path $Computer.install 'dlp-agent.exe')
}

function Status([hashtable]$Computer) {
    if (!(Test-Path -LiteralPath $Computer.status)) { return $null }
    return Text $Computer.status | ConvertFrom-Json
}

function Untouched([hashtable]$Computer, [string]$What) {
    Assert ((Agent $Computer) -eq 'MZ agent 0.9.0') "$What`: the old agent is in place"
    Assert (!(Test-Path (Join-Path $Computer.install 'ocr\extra.dat'))) "$What`: nothing of the update is in place"
    Assert (!(Test-Path -LiteralPath $Computer.marker)) "$What`: no marker is left"
    Assert (!(Test-Path (Join-Path (Split-Path -Parent $Computer.package) 'files'))) "$What`: the unpacked files are removed"
}

# The new version starts and confirms itself two seconds later: the update stays.
$pc = New-Computer 'confirmed'
$ProbationMinutes = 2
$confirming = Start-Job -ArgumentList $pc.marker -ScriptBlock {
    param($marker)
    # As the agent does: only a marker that says the files are all in place is confirmed.
    $ready = { (Test-Path -LiteralPath $marker) -and ([IO.File]::ReadAllText($marker) -like '*"ready":true*') }
    $waited = [Diagnostics.Stopwatch]::StartNew()
    while (!(& $ready) -and $waited.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 200 }
    Start-Sleep -Seconds 2
    Remove-Item -LiteralPath $marker -Force
}
$code = Update $pc
Remove-Job -Job $confirming -Force
Assert ($code -eq 0) "a confirmed update ends with 0, not $code"
Assert ((Agent $pc) -eq 'MZ agent 0.9.1') 'confirmed: the new agent is in place'
Assert ((Text (Join-Path $pc.install 'dlp-inspect.exe')) -eq 'MZ inspect 0.9.1') 'confirmed: the new content module is in place'
Assert ((Text (Join-Path $pc.install 'ocr\extra.dat')) -eq 'new in 0.9.1') 'confirmed: the new folder content is in place'
Assert ((Text (Join-Path $pc.install 'previous\dlp-agent.exe')) -eq 'MZ agent 0.9.0') 'confirmed: the old version is kept in previous\'
Assert ($play.atStart.version -eq '0.9.1' -and $play.atStart.ready -eq $true) 'confirmed: the new version finds the marker of its probation, ready'
Assert (($calls -join ', ') -eq 'stop, start') "confirmed: the services are stopped and started once ($($calls -join ', '))"
Assert ($null -eq (Status $pc)) 'confirmed: the script leaves the report to the new version'
Assert (Test-Path -LiteralPath $pc.package) 'confirmed: the package is left for the agent to remove'
Assert (!(Test-Path (Join-Path (Split-Path -Parent $pc.package) 'files'))) 'confirmed: the unpacked files are removed'

# The new version starts but never confirms: after the probation the old version is back.
$pc = New-Computer 'silent'
$code = Update $pc
Assert ($code -eq 2) "a rollback ends with 2, not $code"
Untouched $pc 'silent'
Assert ((Text (Join-Path $pc.install 'dlp-inspect.exe')) -eq 'MZ inspect 0.9.0') 'silent: the old content module is back'
Assert (($calls -join ', ') -eq 'stop, start, stop by force, start') "silent: the new version is stopped and the old one started ($($calls -join ', '))"
$status = Status $pc
Assert ($status.status -eq 'rolled_back' -and $status.version -eq '0.9.1') 'silent: the server is told rolled_back for the version'
Assert ($status.message -like 'The new version did not confirm an exchange with the server within 0.05 minutes (service: Running)') "silent: with the reason ($($status.message))"
Assert (Test-Path -LiteralPath $pc.package) 'silent: the package stays, so that the agent does not fetch it again'

# The services of the new version do not come up: the way back starts at once.
$pc = New-Computer 'dead'
$ProbationMinutes = 1
$play.failStart = 1
$started = [Diagnostics.Stopwatch]::StartNew()
$code = Update $pc
Assert ($code -eq 2 -and $started.Elapsed.TotalSeconds -lt 30) 'a version that does not start is taken back without waiting'
Untouched $pc 'dead'
Assert (($calls -join ', ') -eq 'stop, start, stop by force, start') "dead: the old version is started ($($calls -join ', '))"
$status = Status $pc
Assert ($status.status -eq 'rolled_back' -and $status.message -like 'The services of the new version did not start*') "dead: the server is told why ($($status.message))"

# The stop of the old version is not allowed: nothing is changed.
$pc = New-Computer 'guarded'
$play.refuseStop = $true
$code = Update $pc
Assert ($code -eq 1) "an update that could not begin ends with 1, not $code"
Untouched $pc 'guarded'
Assert (!(Test-Path (Join-Path $pc.install 'previous'))) 'guarded: nothing was copied'
Assert (($calls -join ', ') -eq 'stop, start') "guarded: what was stopped is started again ($($calls -join ', '))"
$status = Status $pc
Assert ($status.status -eq 'failed' -and $status.message -like 'Installation failed (The service UniversityDlpAgent could not be stopped); the previous version was kept') "guarded: the server is told ($($status.message))"

# The checks before anything is touched.
function Refused([string]$What, [string]$Message, [scriptblock]$Arrange, [switch]$OtherPackage) {
    $pc = New-Computer 'refused'
    $package = $pc.package
    $sha256 = $pc.sha256
    & $Arrange $pc
    if ($OtherPackage) {
        $package = $pc.other
        $sha256 = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
    }
    $code = Update $pc $package $sha256
    Assert ($code -eq 1) "$What`: ends with 1, not $code"
    Untouched $pc $What
    Assert ($calls.Count -eq 0) "$What`: no service is touched ($($calls -join ', '))"
    $status = Status $pc
    Assert ($status.status -eq 'failed' -and $status.message -eq $Message) "$What`: the server is told '$Message' ($($status.message))"
    Remove-Item -LiteralPath (Join-Path $Work 'refused') -Recurse -Force
}
Refused 'no signature' 'A valid trusted Authenticode signature is required' { $play.publisher = '' }
Refused 'another publisher' 'Publisher is not pinned for this service' { $play.publisher = 'FFFF0000' }
Refused 'no publisher pinned' 'Publisher is not pinned for this service' { $play.pinned = '' }
Refused 'a changed package' 'Package digest rejected' { param($pc) [IO.File]::AppendAllText($pc.package, 'x') }
Refused 'a package from elsewhere' 'Package is outside the managed staging directory' -OtherPackage {
    param($pc)
    $pc.other = Join-Path $Work 'refused\elsewhere\update.cab'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $pc.other) | Out-Null
    Copy-Item -LiteralPath $pc.package -Destination $pc.other
}
Refused 'a program of another version' 'Executable version differs from the signed manifest' -OtherPackage {
    param($pc)
    # A real program with a version resource (of Windows, so certainly not 0.9.1), staged as the package.
    $pc.other = Join-Path (Split-Path -Parent $pc.package) 'dlp-agent.exe'
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\whoami.exe') -Destination $pc.other
}
if ($ProgramWithoutVersionResource) {
    Refused 'a program that says another version' 'Executable version differs from the signed manifest' -OtherPackage {
        param($pc)
        $pc.other = Join-Path (Split-Path -Parent $pc.package) 'dlp-agent.exe'
        Copy-Item -LiteralPath $ProgramWithoutVersionResource -Destination $pc.other
    }
}

# The way back alone, as the watchdog starts it after a restart of the computer in the middle of a probation.
$pc = New-Computer 'restarted'
Save-Previous $pc.install
Install-Files (Expand-Package $pc.package) $pc.install
Write-Marker $pc.data '0.9.1' $true
$calls.Clear()
Invoke-Rollback $pc.install $pc.data 'No exchange with the server; the installer was no longer waiting'
Assert ((Agent $pc) -eq 'MZ agent 0.9.0') 'restarted: the old agent is back'
Assert (!(Test-Path (Join-Path $pc.install 'ocr\extra.dat'))) 'restarted: what the update added is gone'
Assert (!(Test-Path -LiteralPath $pc.marker)) 'restarted: the marker is gone'
Assert (($calls -join ', ') -eq 'stop by force, start') "restarted: the services are stopped and started ($($calls -join ', '))"
$status = Status $pc
Assert ($status.status -eq 'rolled_back' -and $status.version -eq '0.9.1' -and $status.message -like 'No exchange*') 'restarted: the server is told rolled_back with the reason of the watchdog'
# Without a marker there is nothing to take back.
$calls.Clear()
Remove-Item -LiteralPath $pc.status -Force
Invoke-Rollback $pc.install $pc.data 'again'
Assert ($calls.Count -eq 0 -and $null -eq (Status $pc)) 'restarted: a second call does nothing'

# The files cannot all be put in place: the old ones go back before anything new runs.
$pc = New-Computer 'interrupted'
function Install-Files([string]$Fresh, [string]$Install) {
    Copy-Item -LiteralPath (Join-Path $Fresh 'dlp-agent.exe') -Destination (Join-Path $Install 'dlp-agent.exe') -Force
    throw 'The file dlp-inspect.exe could not be put in place'
}
$code = Update $pc
Assert ($code -eq 1) "an update whose files could not be put in place ends with 1, not $code"
Untouched $pc 'interrupted'
Assert (($calls -join ', ') -eq 'stop, start') "interrupted: the old version is started again ($($calls -join ', '))"
$status = Status $pc
Assert ($status.status -eq 'failed' -and $status.message -like 'Installation failed (The file dlp-inspect.exe could not be put in place); the previous version was kept') "interrupted: the server is told ($($status.message))"

'OK'
