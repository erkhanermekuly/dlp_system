param([Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z]:\\$')][string]$Drive)
# Acceptance probe for the removable-storage policy on one explicitly chosen removable volume.
# Reports read and write access separately: deny_write must give read_allowed + write_denied,
# deny_all must give read_denied + write_denied, and after rollback both must be allowed again.
$ErrorActionPreference='Stop'
$volume=[IO.DriveInfo]::new($Drive)
if($volume.DriveType -ne [IO.DriveType]::Removable){throw 'This acceptance probe only targets an explicitly selected removable volume'}

function Probe([scriptblock]$Action,[string]$Name){
    try { & $Action; return @{status=$Name+'_allowed';win32_error=0} }
    catch [UnauthorizedAccessException] { return @{status=$Name+'_denied';win32_error=($_.Exception.HResult -band 0xffff)} }
    catch { return @{status='inconclusive';win32_error=($_.Exception.HResult -band 0xffff)} }
}

$read=Probe { [IO.Directory]::GetFileSystemEntries($Drive) | Out-Null } 'read'
$probe=Join-Path $Drive ('university-dlp-probe-'+[Guid]::NewGuid().ToString('N')+'.tmp')
$write=Probe {
    [IO.File]::WriteAllText($probe,'University DLP synthetic write probe. No personal data.')
    Remove-Item -LiteralPath $probe -Force
} 'write'

@{
    time_utc=[DateTime]::UtcNow.ToString('o');host=$env:COMPUTERNAME;drive=$Drive
    read=$read.status;read_win32_error=$read.win32_error
    write=$write.status;write_win32_error=$write.win32_error
    note='Repeat before/after policy, reinsert medium and verify rollback; denial alone does not establish which security product blocked it.'
} | ConvertTo-Json
