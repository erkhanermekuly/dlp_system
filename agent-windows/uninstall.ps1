param([switch]$RemoveLocalData,[string]$Password='')
$ErrorActionPreference='Stop'
if(!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as Administrator'}
# Self-protection (ТЗ 2.1, SP-01, AG-08): removing the agent needs the uninstall password of the DLP administrator,
# or a permission given for this computer from the console. The installed agent checks it (it holds the hash and the
# permission); --stop stops the service only when the attempt is authorised, and reports a refused one to the server.
$installed=[IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'UniversityDlp\UniversityDlp.Agent.exe'))
if((Get-Service UniversityDlpAgent -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $installed)){
    $authorized=& $installed --stop $Password
    if($LASTEXITCODE -ne 0){throw 'Removal refused: the uninstall password of the DLP administrator is required, or a permission from the console. The refused attempt was reported to the server.'}
    if($authorized -ne 'AUTHORIZED'){throw 'Removal was not authorised by the agent'}
}
$service=Get-Service UniversityDlpAgent -ErrorAction SilentlyContinue
if($service){
    if($service.Status -ne 'Stopped'){Stop-Service UniversityDlpAgent -ErrorAction SilentlyContinue}
    & sc.exe delete UniversityDlpAgent | Out-Null
}
# Capture helpers of special control (agent 0.4.0+) run from the installed executable inside user sessions.
# The service ends them when it stops; one that is still there after a short wait is ended here.
$deadline=(Get-Date).AddSeconds(15)
while((Get-Process -Name 'UniversityDlp.Agent' -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq $installed}) -and (Get-Date) -lt $deadline){Start-Sleep -Milliseconds 500}
Get-Process -Name 'UniversityDlp.Agent' -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq $installed} | Stop-Process -Force -ErrorAction SilentlyContinue
Write-Host 'Service removed. Revoke the endpoint in the DLP console.'
if($RemoveLocalData){
    $expected=Join-Path $env:ProgramData 'UniversityDlp'
    $resolved=[IO.Path]::GetFullPath($expected)
    if($resolved -ne ([IO.Path]::GetFullPath((Join-Path $env:ProgramData 'UniversityDlp')))){throw 'Unexpected local data path'}
    if(Test-Path -LiteralPath $resolved){Remove-Item -LiteralPath $resolved -Recurse -Force}
}
