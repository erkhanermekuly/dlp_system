param([switch]$RemoveLocalData)
$ErrorActionPreference='Stop'
$service=Get-Service UniversityDlpAgent -ErrorAction SilentlyContinue
if($service){Stop-Service UniversityDlpAgent; & sc.exe delete UniversityDlpAgent | Out-Null}
# Capture helpers of special control (agent 0.4.0+) run from the installed executable inside user sessions.
# The service ends them when it stops; one that is still there after a short wait is ended here.
$installed=[IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'UniversityDlp\UniversityDlp.Agent.exe'))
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
