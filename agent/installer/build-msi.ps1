# Builds the installer of the agent (TZ 2.1, AG-08): agent\installer\build-msi.ps1 [-Out <file.msi>]
#
# Without parameters: the general package; the settings are given at installation
#   msiexec /i UniversityDlpAgent.msi /qn SERVERURL=https://dlp.example:8443 ENROLLMENTTOKEN=<token>
# With -ServerUrl, -EnrollmentToken, -ServerCaFile...: a package for ONE installation with the settings built in, to be
# assigned to computers by group policy as it is (Computer Configuration / Software Settings / Software installation),
# where no command line can be given. Use a deployment token (console: Devices, token for rollout): it is
# limited in uses and in time, and the package lies on a share every computer of the domain reads.
#
# Needs the folder made by agent\package.ps1 and WiX 5 in data\tools\wix (dotnet tool install wix --version 5.0.2
# --tool-path data\tools\wix; wix extension add -g WixToolset.Util.wixext/5.0.2).
param(
    [string]$Dist = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'),
    [string]$Out = '',
    [string]$ServerUrl = '',
    [string]$EnrollmentToken = '',
    [string]$ServerCaFile = '',
    [string]$WatchDirectories = '',
    [switch]$UserNotices,
    [switch]$UsbEnforcement,
    [switch]$AutoUpdate,
    [string]$UpdatePublicKeyFile = '',
    [string]$UpdateSignerThumbprint = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$wix = Join-Path $root 'data\tools\wix\wix.exe'
if (-not (Test-Path $wix)) { throw 'WiX is not installed in data\tools\wix (see the head of this script)' }
if (-not (Test-Path (Join-Path $Dist 'dlp-agent.exe'))) { throw "No agent in ${Dist}: run agent\package.ps1 first" }
if ($ServerUrl -and ([uri]$ServerUrl).Scheme -ne 'https') { throw 'ServerUrl must be https' }
if ($AutoUpdate -and (-not $UpdatePublicKeyFile -or -not $UpdateSignerThumbprint)) { throw 'Automatic updates need the public key of releases and the thumbprint of the signer' }

# The version of the package is the version of the program.
$version = (& (Join-Path $Dist 'dlp-agent.exe') --version) -replace '^dlp-agent\s+', ''
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Unexpected version of the agent: $version" }
if (-not $Out) { $Out = Join-Path $root "output\agent\UniversityDlpAgent-$version.msi" }
New-Item -ItemType Directory -Force (Split-Path -Parent $Out) | Out-Null

# Files of one installation ride in a copy of the package folder, so the general folder stays general.
$stage = $Dist
$embedCa = '0'; $embedKey = '0'
if ($ServerCaFile -or $UpdatePublicKeyFile) {
    $stage = Join-Path ([IO.Path]::GetTempPath()) ('dlp-msi-' + [guid]::NewGuid().ToString('N'))
    Copy-Item -Path $Dist -Destination $stage -Recurse
    if ($ServerCaFile) { Copy-Item -LiteralPath $ServerCaFile -Destination (Join-Path $stage 'server-ca.pem'); $embedCa = '1' }
    if ($UpdatePublicKeyFile) { Copy-Item -LiteralPath $UpdatePublicKeyFile -Destination (Join-Path $stage 'release-public.pem'); $embedKey = '1' }
}
try {
    $env:DOTNET_ROOT = Join-Path $root 'data\dotnet'
    $flag = { param($on) if ($on) { 'true' } else { '' } }
    $defines = [ordered]@{
        Version = $version; Dist = $stage
        ServerUrl = $ServerUrl; EnrollmentToken = $EnrollmentToken; ServerCaFile = ''
        WatchDirectories = $WatchDirectories; UserNotices = (& $flag $UserNotices); UsbEnforcement = (& $flag $UsbEnforcement)
        AutoUpdate = (& $flag $AutoUpdate); UpdatePublicKeyFile = ''; UpdateSignerThumbprint = $UpdateSignerThumbprint
        EmbedServerCa = $embedCa; EmbedUpdateKey = $embedKey
    }
    $arguments = @('build', '-arch', 'x64', '-ext', 'WixToolset.Util.wixext', '-o', $Out)
    foreach ($name in $defines.Keys) { $arguments += @('-d', ($name + '=' + $defines[$name])) }
    $arguments += (Join-Path $PSScriptRoot 'Package.wxs')
    & $wix @arguments
    if ($LASTEXITCODE -ne 0) { throw 'The installer was not built' }
}
finally {
    if ($stage -ne $Dist) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}
$built = Get-Item $Out
'{0}  {1:N1} MB  SHA-256 {2}' -f $built.FullName, ($built.Length / 1MB), (Get-FileHash $built.FullName -Algorithm SHA256).Hash.ToLower()
if ($EnrollmentToken) { 'The package carries an enrolment token: keep it where only the computers of the domain read it, and let the token run out.' }
