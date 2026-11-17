param(
    [Parameter(Mandatory=$true)][string]$ServerUrl,
    [Parameter(Mandatory=$true)][string]$EnrollmentToken,
    [string]$WatchDirectories='',
    [string]$PackageDirectory="$PSScriptRoot/publish",
    [string]$UpdatePublicKeyFile='',
    [string]$UpdateSignerThumbprint='',
    [switch]$EnableAutoUpdate,
    [switch]$EnableUsbEnforcement,
    [switch]$EnableUserNotices
)
$ErrorActionPreference='Stop'
if(!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as Administrator'}
if(Get-Service UniversityDlpAgent -ErrorAction SilentlyContinue){throw 'Service already exists; use the verified update workflow instead of reinstalling'}
$uri=[uri]$ServerUrl
if($uri.Scheme -ne 'https'){throw 'HTTPS is required for service installation'}
$exe=Join-Path $PackageDirectory 'UniversityDlp.Agent.exe'
if(!(Test-Path $exe)){throw 'Publish the agent first; see docs/installation.md'}
# Require Authenticode on release installs. Test builds must be run interactively.
$signature=Get-AuthenticodeSignature -LiteralPath $exe
if($signature.Status -ne 'Valid'){throw 'Agent executable must have a valid trusted Authenticode signature'}
if($EnableAutoUpdate -and (!$UpdatePublicKeyFile -or !$UpdateSignerThumbprint)){throw 'Automatic updates require a pinned ECDSA public key and Authenticode signer thumbprint'}
$destination=Join-Path $env:ProgramFiles 'UniversityDlp'
New-Item -ItemType Directory -Force $destination | Out-Null
Copy-Item -Path "$PackageDirectory/*" -Destination $destination -Recurse -Force
$agentData=Join-Path $env:ProgramData 'UniversityDlp'
New-Item -ItemType Directory -Force $agentData | Out-Null
& icacls.exe $agentData /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if($LASTEXITCODE -ne 0){throw 'Failed to restrict agent data ACL'}
$binary=Join-Path $destination 'UniversityDlp.Agent.exe'
New-Service -Name UniversityDlpAgent -DisplayName 'University DLP Agent' -BinaryPathName "`"$binary`"" -StartupType Automatic -Description 'University DLP: documented USB and file observation; screen recording only under an approved special-control order'
$serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\UniversityDlpAgent'
$serviceEnvironment=@("DLP_SERVER_URL=$ServerUrl","DLP_ENROLLMENT_TOKEN=$EnrollmentToken","DLP_WATCH_DIRECTORIES=$WatchDirectories")
if($UpdatePublicKeyFile){
    $publicKeyDestination=Join-Path $destination 'release-public.pem'
    Copy-Item -LiteralPath $UpdatePublicKeyFile -Destination $publicKeyDestination -Force
    $serviceEnvironment+="DLP_UPDATE_PUBLIC_KEY_FILE=$publicKeyDestination"
}
if($UpdateSignerThumbprint){$serviceEnvironment+="DLP_UPDATE_SIGNER_THUMBPRINT=$UpdateSignerThumbprint"}
if($EnableAutoUpdate){$serviceEnvironment+='DLP_AUTO_UPDATE_ENABLED=true'}
if($EnableUsbEnforcement){$serviceEnvironment+='DLP_USB_ENFORCEMENT_ENABLED=true'}
# Visible notices to the workstation user for policies that request them; off unless chosen here.
if($EnableUserNotices){$serviceEnvironment+='DLP_USER_NOTICES_ENABLED=true'}
New-ItemProperty -Path $serviceKey -Name Environment -PropertyType MultiString -Value $serviceEnvironment -Force | Out-Null
# Ordinary Windows service recovery: restart after 1 min, 1 min, then every 5 min; the failure counter resets daily.
& sc.exe failure UniversityDlpAgent reset= 86400 actions= restart/60000/restart/60000/restart/300000 | Out-Null
if($LASTEXITCODE -ne 0){throw 'Failed to configure service recovery'}
# Self-protection (ТЗ 2.1, SP-02): a hardened service descriptor so a standard user cannot stop, start or delete the
# service. SYSTEM and the local Administrators keep full control, so the SCM recovery and the verified update workflow
# still manage it; the agent sets the same descriptor itself at runtime, this makes it so from the first start.
$hardenedSddl='D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;AU)'
& sc.exe sdset UniversityDlpAgent $hardenedSddl | Out-Null
if($LASTEXITCODE -ne 0){Write-Warning 'Could not harden the service descriptor; the agent will try again at runtime'}
Start-Service UniversityDlpAgent
Write-Host 'Service installed. Verify enrollment, then remove DLP_ENROLLMENT_TOKEN from the service Environment registry value.'
