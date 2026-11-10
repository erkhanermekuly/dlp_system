<#
.SYNOPSIS
    LAB ONLY. Signs the published agent with a self-signed code-signing certificate so that the service
    installer (agent-windows\install.ps1) and the update check accept it on an isolated test computer.

.DESCRIPTION
    A production agent must be signed with the university's code-signing certificate. This script exists for the
    test bench: the physical USB tests and the "install as a service" test need a signed executable long before
    that certificate is issued.

    Steps:
      1. creates a self-signed code-signing certificate in the current user's store (valid 30 days);
      2. signs UniversityDlp.Agent.exe in the package folder (SHA-256);
      3. with -TrustOnThisMachine (elevated PowerShell) adds the PUBLIC certificate to the machine's trusted roots
         and trusted publishers, after which Windows reports the signature as Valid;
      4. prints the thumbprint to pass to install.ps1 as -UpdateSignerThumbprint.

    -Remove deletes the lab certificate from every store it was added to. Run it when the tests are over:
    a self-signed root left in the machine store is a standing risk.

    Never run -TrustOnThisMachine on a working computer of the university. Use a disposable virtual machine.

.EXAMPLE
    # elevated PowerShell on the test VM
    .\deployment\lab\sign-agent-for-lab.ps1 -TrustOnThisMachine
    .\agent-windows\install.ps1 -ServerUrl 'https://dlp.lab.example/' -EnrollmentToken '<token>'
    # ... tests ...
    .\agent-windows\uninstall.ps1
    .\deployment\lab\sign-agent-for-lab.ps1 -Remove
#>
[CmdletBinding()]
param(
    [string]$PackageDirectory = (Join-Path $PSScriptRoot '..\..\agent-windows\publish'),
    [string]$Subject = 'CN=University DLP LAB code signing (not for production)',
    [switch]$TrustOnThisMachine,
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'

function Test-Elevated {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-LabCertificates([string]$Store) {
    Get-ChildItem -Path $Store -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq $Subject }
}

$stores = 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher'

if ($Remove) {
    $machineCopies = @(Get-LabCertificates 'Cert:\LocalMachine\Root') + @(Get-LabCertificates 'Cert:\LocalMachine\TrustedPublisher')
    if ($machineCopies.Count -and -not (Test-Elevated)) { throw 'The lab certificate is trusted on this machine. Run -Remove from an elevated PowerShell.' }
    $removed = 0
    foreach ($store in $stores) {
        foreach ($certificate in @(Get-LabCertificates $store)) {
            Remove-Item -LiteralPath (Join-Path $store $certificate.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath (Join-Path $store $certificate.Thumbprint)) { Remove-Item -LiteralPath (Join-Path $store $certificate.Thumbprint) }
            $removed++
        }
    }
    Write-Host "Lab certificates removed: $removed. An executable signed with them is no longer trusted."
    return
}

if ($TrustOnThisMachine -and -not (Test-Elevated)) { throw '-TrustOnThisMachine changes the machine certificate stores. Run from an elevated PowerShell on a test VM.' }

$exe = Join-Path $PackageDirectory 'UniversityDlp.Agent.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Agent executable not found: $exe. Publish the agent first; see docs/installation.md." }

$certificate = Get-LabCertificates 'Cert:\CurrentUser\My' | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(1) } | Select-Object -First 1
if (-not $certificate) {
    $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
    Write-Host "Created lab certificate $($certificate.Thumbprint), valid until $($certificate.NotAfter.ToString('yyyy-MM-dd'))."
}

if ($TrustOnThisMachine) {
    $public = Join-Path ([IO.Path]::GetTempPath()) ("dlp-lab-" + $certificate.Thumbprint + ".cer")
    try {
        Export-Certificate -Cert $certificate -FilePath $public | Out-Null
        Import-Certificate -FilePath $public -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        Import-Certificate -FilePath $public -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
    }
    finally { Remove-Item -LiteralPath $public -ErrorAction SilentlyContinue }
    Write-Host 'The public certificate is now trusted on THIS machine (Root and TrustedPublisher).'
}

$result = Set-AuthenticodeSignature -LiteralPath $exe -Certificate $certificate -HashAlgorithm SHA256
$signature = Get-AuthenticodeSignature -LiteralPath $exe
if (-not $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
    throw "Signing failed: $($result.StatusMessage)"
}

Write-Host "Signed:      $exe"
Write-Host "Signer:      $($signature.SignerCertificate.Subject)"
Write-Host "Thumbprint:  $($certificate.Thumbprint)"
Write-Host "Status:      $($signature.Status)"
if ($signature.Status -eq 'Valid') {
    Write-Host 'install.ps1 will accept this executable on this machine. For signed updates pass the thumbprint as -UpdateSignerThumbprint.'
}
else {
    Write-Host 'Windows does not trust this signature yet, so install.ps1 will refuse the executable.'
    Write-Host 'On the test VM run this script again from an elevated PowerShell with -TrustOnThisMachine.'
}
