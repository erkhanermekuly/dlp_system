param(
 [Parameter(Mandatory=$true)][string]$StagedExecutable,
 [Parameter(Mandatory=$true)][string]$ExpectedSha256,
 [Parameter(Mandatory=$true)][string]$ExpectedVersion
)
$ErrorActionPreference='Stop'
$taskRoot=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'UniversityDlp/updates'))
$candidate=[IO.Path]::GetFullPath($StagedExecutable)
if(!$candidate.StartsWith($taskRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Package is outside the managed staging directory'}
if((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ne $ExpectedSha256){throw 'Package digest rejected'}
$signature=Get-AuthenticodeSignature -LiteralPath $candidate
if($signature.Status -ne 'Valid'){throw 'A valid trusted Authenticode signature is required'}
$serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\UniversityDlpAgent'
$serviceEnvironment=(Get-ItemProperty -Path $serviceKey -Name Environment).Environment
$signer=($serviceEnvironment | Where-Object {$_ -like 'DLP_UPDATE_SIGNER_THUMBPRINT=*'}) -replace '^DLP_UPDATE_SIGNER_THUMBPRINT=',''
if(!$signer -or $signature.SignerCertificate.Thumbprint -ne $signer){throw 'Publisher is not pinned for this service'}
$version=[Diagnostics.FileVersionInfo]::GetVersionInfo($candidate).ProductVersion.Split('+')[0]
if($version -ne $ExpectedVersion){throw 'Executable version differs from the signed manifest'}
$destination=Join-Path $env:ProgramFiles 'UniversityDlp/UniversityDlp.Agent.exe'
$backup=$destination+'.previous'
$log=Join-Path $env:ProgramData 'UniversityDlp/update-status.json'
# Capture helpers of special control (agent 0.4.0+) run from the same executable inside user sessions. The service
# ends them when it stops; the file can be replaced only when none is left, so one that lingers is ended here.
function Wait-CaptureHelpers {
 $installed=[IO.Path]::GetFullPath($destination)
 $deadline=(Get-Date).AddSeconds(15)
 while((Get-Process -Name 'UniversityDlp.Agent' -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq $installed}) -and (Get-Date) -lt $deadline){Start-Sleep -Milliseconds 500}
 Get-Process -Name 'UniversityDlp.Agent' -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq $installed} | Stop-Process -Force -ErrorAction SilentlyContinue
}
try {
 Stop-Service UniversityDlpAgent
 (Get-Service UniversityDlpAgent).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
 Wait-CaptureHelpers
 Copy-Item -LiteralPath $destination -Destination $backup -Force
 Copy-Item -LiteralPath $candidate -Destination $destination -Force
 Start-Service UniversityDlpAgent
 (Get-Service UniversityDlpAgent).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
 Start-Sleep -Seconds 10
 if((Get-Service UniversityDlpAgent).Status -ne 'Running'){throw 'Updated service did not remain running'}
 @{version=$ExpectedVersion;status='installed';message='Service restarted; verify heartbeat';at=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath $log -Encoding UTF8
} catch {
 if(Test-Path -LiteralPath $backup){
   Stop-Service UniversityDlpAgent -ErrorAction SilentlyContinue
   Wait-CaptureHelpers
   Copy-Item -LiteralPath $backup -Destination $destination -Force
   Start-Service UniversityDlpAgent
 }
 @{version=$ExpectedVersion;status='failed';message='Installation failed; previous executable restored';at=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath $log -Encoding UTF8
 throw
}
