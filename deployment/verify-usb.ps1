param([Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z]:\\$')][string]$Drive)
$ErrorActionPreference='Stop'
$volume=[IO.DriveInfo]::new($Drive)
if($volume.DriveType -ne [IO.DriveType]::Removable){throw 'This acceptance probe only targets an explicitly selected removable volume'}
$probe=Join-Path $Drive ('university-dlp-probe-'+[Guid]::NewGuid().ToString('N')+'.tmp')
$status='write_allowed'
$errorCode=0
try {
 [IO.File]::WriteAllText($probe,'University DLP synthetic write probe. No personal data.')
 Remove-Item -LiteralPath $probe -Force
} catch [UnauthorizedAccessException] {
 $status='write_denied'
 $errorCode=$_.Exception.HResult -band 0xffff
} catch {
 $status='inconclusive'
 $errorCode=$_.Exception.HResult -band 0xffff
}
@{time_utc=[DateTime]::UtcNow.ToString('o');host=$env:COMPUTERNAME;drive=$Drive;status=$status;win32_error=$errorCode;note='Repeat before/after policy, reinsert medium, verify read access and rollback; denial alone does not establish which security product blocked it.'} | ConvertTo-Json
