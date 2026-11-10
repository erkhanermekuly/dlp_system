param([switch]$RemoveLocalData)
$ErrorActionPreference='Stop'
$service=Get-Service UniversityDlpAgent -ErrorAction SilentlyContinue
if($service){Stop-Service UniversityDlpAgent; & sc.exe delete UniversityDlpAgent | Out-Null}
Write-Host 'Service removed. Revoke the endpoint in the DLP console.'
if($RemoveLocalData){
    $expected=Join-Path $env:ProgramData 'UniversityDlp'
    $resolved=[IO.Path]::GetFullPath($expected)
    if($resolved -ne ([IO.Path]::GetFullPath((Join-Path $env:ProgramData 'UniversityDlp')))){throw 'Unexpected local data path'}
    if(Test-Path -LiteralPath $resolved){Remove-Item -LiteralPath $resolved -Recurse -Force}
}
