# Builds the installer of the agent (TZ 2.1, AG-08): agent\installer\build-msi.ps1 [-Out <file.msi>]
#
# Without parameters: the general package; the settings are given at installation
#   msiexec /i UniversityDlpAgent.msi /qn SERVERURL=https://dlp.example:8443 ENROLLMENTTOKEN=<token>
# With -ServerUrl, -EnrollmentToken, -ServerCaFile...: a package for ONE installation with the settings built in, to be
# assigned to computers by group policy as it is (Computer Configuration / Software Settings / Software installation),
# where no command line can be given. Use a deployment token (console: Devices, token for rollout): it is
# limited in uses and in time, and the package lies on a share every computer of the domain reads.
#
# Opened by hand, either package shows a window in Russian that asks for the enrolment token (and for the address of the
# server when none is built in), checks that the server answers and installs the service: no script is needed on the
# computer. The checks of that window are the library dlp_setup.dll (crate dlp-setup), carried inside the package.
#
# Needs the folder made by agent\package.ps1 (it builds the library too) and WiX 5 in data\tools\wix (dotnet tool
# install wix --version 5.0.2 --tool-path data\tools\wix; wix extension add -g WixToolset.Util.wixext/5.0.2; wix
# extension add -g WixToolset.UI.wixext/5.0.2).
param(
    [string]$Dist = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'),
    [string]$SetupLibrary = '',
    [string]$Out = '',
    [string]$ServerUrl = '',
    [string]$EnrollmentToken = '',
    [string]$ServerCaFile = '',
    [string]$WatchDirectories = '',
    [switch]$UserNotices,
    [switch]$UsbEnforcement,
    [switch]$AutoUpdate,
    [string]$UpdatePublicKeyFile = '',
    [string]$UpdateSignerThumbprint = '',
    # Skips the consistency checks of Windows Installer at the end (a quarter of a minute); for trials only.
    [switch]$Unchecked
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$wix = Join-Path $root 'data\tools\wix\wix.exe'
if (-not (Test-Path $wix)) { throw 'WiX is not installed in data\tools\wix (see the head of this script)' }
if (-not (Test-Path (Join-Path $Dist 'dlp-agent.exe'))) { throw "No agent in ${Dist}: run agent\package.ps1 first" }
if (-not $SetupLibrary) {
    # Where agent\cargo.ps1 builds (see agent\package.ps1).
    $rustHome = if ($env:DLP_RUST_HOME) { $env:DLP_RUST_HOME } else { Join-Path $env:LOCALAPPDATA 'UniversityDlp\rust' }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $rustHome 'target' }
    $SetupLibrary = Join-Path $target 'release\dlp_setup.dll'
}
if (-not (Test-Path $SetupLibrary)) { throw "No library of the installer window at ${SetupLibrary}: run agent\package.ps1 first" }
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
# The pictures of the window, in the colour of the console: the strip at the top of every page and the side of the
# last one. Drawn here, so that no picture lies in the repository.
$art = Join-Path ([IO.Path]::GetTempPath()) ('dlp-msi-art-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $art | Out-Null
Add-Type -AssemblyName System.Drawing
function New-Picture([string]$Path, [int]$Width, [int]$Height, [scriptblock]$Draw) {
    $picture = New-Object Drawing.Bitmap $Width, $Height, ([Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $canvas = [Drawing.Graphics]::FromImage($picture)
    try {
        $canvas.TextRenderingHint = [Drawing.Text.TextRenderingHint]::AntiAliasGridFit
        $canvas.Clear([Drawing.Color]::White)
        & $Draw $canvas
        $picture.Save($Path, [Drawing.Imaging.ImageFormat]::Bmp)
    }
    finally { $canvas.Dispose(); $picture.Dispose() }
}
$blue = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(0x25, 0x63, 0xEB))
$white = [Drawing.Brushes]::White
$plain = New-Object Drawing.Font 'Segoe UI', 13, ([Drawing.FontStyle]::Regular)
$heavy = New-Object Drawing.Font 'Segoe UI', 24, ([Drawing.FontStyle]::Bold)
$label = New-Object Drawing.Font 'Segoe UI', 13, ([Drawing.FontStyle]::Bold)
$banner = Join-Path $art 'banner.bmp'
$side = Join-Path $art 'side.bmp'
New-Picture $banner 493 58 {
    param($canvas)
    $canvas.FillRectangle($blue, 421, 0, 72, 58)
    $canvas.DrawString('DLP', $label, $white, 436, 17)
}
New-Picture $side 493 312 {
    param($canvas)
    $canvas.FillRectangle($blue, 0, 0, 164, 312)
    $canvas.DrawString('University', $plain, $white, 16, 28)
    $canvas.DrawString('DLP', $heavy, $white, 13, 48)
}

try {
    $env:DOTNET_ROOT = Join-Path $root 'data\dotnet'
    $flag = { param($on) if ($on) { 'true' } else { '' } }
    # An omitted USB setting preserves an existing local choice. An explicitly disabled build overrides it.
    $usbOptIn = if ($UsbEnforcement) { 'true' } elseif ($PSBoundParameters.ContainsKey('UsbEnforcement')) { 'false' } else { '' }
    $defines = [ordered]@{
        Version = $version; Dist = $stage
        ServerUrl = $ServerUrl; EnrollmentToken = $EnrollmentToken; ServerCaFile = ''
        WatchDirectories = $WatchDirectories; UserNotices = (& $flag $UserNotices); UsbEnforcement = $usbOptIn
        AutoUpdate = (& $flag $AutoUpdate); UpdatePublicKeyFile = ''; UpdateSignerThumbprint = $UpdateSignerThumbprint
        EmbedServerCa = $embedCa; EmbedUpdateKey = $embedKey
        SetupLibrary = $SetupLibrary; BannerPicture = $banner; DialogPicture = $side
    }
    # The window is in Russian: the ordinary pages of an installer come from WiX in that language.
    $arguments = @('build', '-arch', 'x64', '-ext', 'WixToolset.Util.wixext', '-ext', 'WixToolset.UI.wixext', '-culture', 'ru-RU', '-o', $Out)
    foreach ($name in $defines.Keys) { $arguments += @('-d', ($name + '=' + $defines[$name])) }
    $arguments += (Join-Path $PSScriptRoot 'Package.wxs')
    & $wix @arguments
    if ($LASTEXITCODE -ne 0) { throw 'The installer was not built' }
    # The consistency checks of Windows Installer: a package that fails them is not handed out. Two of their warnings
    # are meant and silenced: a package replaces an installed one of its own version too (ICE61), and the agent is
    # asked to let go before the old version is removed (ICE63).
    if (-not $Unchecked) {
        & $wix msi validate -sice ICE61 -sice ICE63 $Out
        if ($LASTEXITCODE -ne 0) {
            Remove-Item -LiteralPath $Out -Force
            throw 'The installer did not pass the checks of Windows Installer'
        }
    }
}
finally {
    if ($stage -ne $Dist) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $art -Recurse -Force -ErrorAction SilentlyContinue
}
$built = Get-Item $Out
'{0}  {1:N1} MB  SHA-256 {2}' -f $built.FullName, ($built.Length / 1MB), (Get-FileHash $built.FullName -Algorithm SHA256).Hash.ToLower()
if ($EnrollmentToken) { 'The package carries an enrolment token: keep it where only the computers of the domain read it, and let the token run out.' }
