<#
.SYNOPSIS
Shows the installed Windows DLP services and checks TCP access to one DLP server.
.DESCRIPTION
Reads the configured server URL when accessible. An explicit -ServerUrl tests that address.
The check sends no agent requests. The DLP console shows the last heartbeat received by the server.
#>
[CmdletBinding()]
param(
    [string]$ServerUrl,
    [ValidateRange(100, 30000)][int]$TimeoutMs = 3000,
    [switch]$Json
)

function Get-AgentVersion([string]$CommandLine) {
    if ($CommandLine -match '^\s*"([^"]+\.exe)"' -or $CommandLine -match '^\s*(.+?\.exe)(?:\s|$)') {
        $binary = $Matches[1]
    } else {
        return
    }
    if ($binary -notmatch '^[A-Z]:\\') { return }
    try {
        $file = Get-Item -LiteralPath $binary -ErrorAction Stop
        if ($file.PSIsContainer) { return }
        $version = $file.VersionInfo.ProductVersion
        if ($version -match '^\d+\.\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$') { return $version }
        if ($file.Name -ine 'dlp-agent.exe') { return }

        # Rust builds may lack version metadata. Ask only the executable registered for this service.
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $file.FullName
        $start.Arguments = '--version'
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [Diagnostics.Process]::Start($start)
        try {
            if (!$process.WaitForExit(3000)) {
                $process.Kill()
                return
            }
            if ($process.ExitCode -eq 0 -and $process.StandardOutput.ReadToEnd() -match '^dlp-agent\s+(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\s*$') {
                return $Matches[1]
            }
        } finally {
            $process.Dispose()
        }
    } catch {
        # Version discovery depends on access to the installed binary.
    }
}

function Get-ConfiguredServer {
    $sources = [ordered]@{
        machine_environment = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        group_policy = 'SOFTWARE\Policies\UniversityDlp\Agent'
        installer = 'SOFTWARE\UniversityDlp\Agent'
    }
    $source = 'service_environment'
    try {
        $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        try {
            $service = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Services\UniversityDlpAgent')
            if ($service) {
                try {
                    # Legacy service environments can contain credentials. Inspect value names only.
                    if ($service.GetValueNames() -contains 'Environment') {
                        return @{ status = 'unavailable'; source = $source }
                    }
                } finally {
                    $service.Dispose()
                }
            }
            foreach ($source in $sources.Keys) {
                $key = $machine.OpenSubKey($sources[$source])
                if (!$key) { continue }
                try {
                    $value = $key.GetValue('DLP_SERVER_URL', $null, 'DoNotExpandEnvironmentNames')
                    if ($value -is [string] -and ![string]::IsNullOrWhiteSpace($value)) {
                        return @{ status = 'configured'; source = $source; value = $value.Trim() }
                    }
                } finally {
                    $key.Dispose()
                }
            }
        } finally {
            $machine.Dispose()
        }
    } catch {
        $cause = $_.Exception.GetBaseException()
        $status = if ($cause -is [UnauthorizedAccessException] -or $cause -is [System.Security.SecurityException]) {
            'access_denied'
        } else {
            'unavailable'
        }
        return @{ status = $status; source = $source }
    }
    return @{ status = 'unconfigured' }
}

function Test-AgentServerTcp([uri]$Target, [int]$WaitMs) {
    $client = $null
    try {
        if ([Net.Sockets.Socket]::OSSupportsIPv6) {
            $client = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6)
            $client.Client.DualMode = $true
        } else {
            $client = [Net.Sockets.TcpClient]::new()
        }
        $connect = $client.ConnectAsync($Target.DnsSafeHost, $Target.Port)
        if (!$connect.Wait($WaitMs)) {
            return @{ status = 'unreachable'; reason = 'timed_out' }
        }
        return @{ status = 'reachable' }
    } catch {
        $cause = $_.Exception.GetBaseException()
        $reason = if ($cause -is [Net.Sockets.SocketException]) {
            switch ($cause.SocketErrorCode) {
                'HostNotFound' { 'dns_failed' }
                'NoData' { 'dns_failed' }
                'ConnectionRefused' { 'refused' }
                'TimedOut' { 'timed_out' }
                default { 'socket_error' }
            }
        } else {
            'connection_error'
        }
        return @{ status = 'unreachable'; reason = $reason }
    } finally {
        if ($client) { $client.Dispose() }
    }
}

$missingState = 'NotInstalled'
try {
    $installed = Get-CimInstance Win32_Service -Filter "Name='UniversityDlpAgent' OR Name='UniversityDlpGuard'" -ErrorAction Stop
} catch {
    $installed = @()
    $missingState = 'Unknown'
}
$services = foreach ($name in 'UniversityDlpAgent', 'UniversityDlpGuard') {
    $item = $installed | Where-Object Name -eq $name
    [pscustomobject]@{
        name = $name
        state = if ($item) { $item.State } else { $missingState }
        start_mode = $item.StartMode
        process_id = if ($item.ProcessId) { $item.ProcessId }
    }
}
$agent = $installed | Where-Object Name -eq 'UniversityDlpAgent'
$version = Get-AgentVersion $agent.PathName

$setting = if ($PSBoundParameters.ContainsKey('ServerUrl')) {
    @{ status = 'configured'; source = 'explicit'; value = $ServerUrl.Trim() }
} else {
    Get-ConfiguredServer
}
$destination = $null
$tcp = @{ status = 'skipped' }
if ($setting.status -eq 'configured') {
    $target = $null
    if ([uri]::TryCreate($setting.value, [UriKind]::Absolute, [ref]$target) -and
        $target.IsWellFormedOriginalString() -and $target.Scheme -in 'http', 'https' -and
        $target.HostNameType -in 'Dns', 'IPv4', 'IPv6' -and $target.Port -gt 0 -and
        !$target.UserInfo -and $setting.value -notmatch '[?#]') {
        $destination = $target.GetLeftPart([UriPartial]::Authority)
        $tcp = Test-AgentServerTcp $target $TimeoutMs
    } else {
        $setting.status = 'invalid'
    }
}
$report = [pscustomobject]@{
    services = @($services)
    agent_version = $version
    server_status = $setting.status
    server_source = $setting.source
    server_address = $destination
    tcp_status = $tcp.status
    tcp_reason = $tcp.reason
}

if ($Json) {
    $report | ConvertTo-Json -Depth 3
} else {
    $report.services | Format-Table | Out-Host
    $report | Select-Object -Property * -ExcludeProperty services | Format-List | Out-Host
    if ($report.server_status -in 'access_denied', 'unavailable') {
        Write-Host 'Use -ServerUrl to test the address supplied by your DLP administrator.'
    }
    Write-Host 'The DLP console shows the last heartbeat received by the server.'
}
