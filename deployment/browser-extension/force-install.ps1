# Puts the browser extension of University DLP on the list of extensions Chrome and Edge install by force (ТЗ 2.1,
# WB-01): the policy «ExtensionInstallForcelist» under HKLM\SOFTWARE\Policies. A force-installed extension cannot be
# switched off or removed by the person at the computer; the agent tells the server when a browser runs without it.
#
#   force-install.ps1 -ExtensionId <32 letters a–p> -Server https://dlp.university.example [-Remove]
#
# The identifier and the line are in output\browser-extension\extension.json and force-install.txt (pack.mjs). In a
# domain set the same policy with the administrative templates of Chrome and Edge in a group policy object instead;
# this script is for a startup script of that object or for one computer. Chrome and Edge on Windows install an
# extension from outside their stores this way only on computers joined to a domain (or managed otherwise).
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-p]{32}$')][string]$ExtensionId,
    [string]$Server = '',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$entry = ''
if (-not $Remove) {
    $address = $null
    if (-not [Uri]::TryCreate($Server, [UriKind]::Absolute, [ref]$address) -or $address.Scheme -ne 'https' -or
        $address.UserInfo -or $address.Query -or $address.Fragment) {
        throw 'Укажите адрес сервера DLP по HTTPS: -Server https://dlp.university.example'
    }
    $entry = "$ExtensionId;$($address.AbsoluteUri.TrimEnd('/'))/api/v1/browser-extension/update.xml"
}
foreach ($browser in @('HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist')) {
    if (-not (Test-Path $browser)) {
        if ($Remove) { continue }
        New-Item -Path $browser -Force | Out-Null
    }
    $key = Get-Item -Path $browser
    $ours = @($key.GetValueNames() | Where-Object { ([string]$key.GetValue($_)).StartsWith("$ExtensionId;") })
    if (-not $Remove) {
        if ($ours.Count) {
            $slot = [string]$ours[0]
        } else {
            $used = @($key.GetValueNames())
            $next = 1
            while ($used -contains [string]$next) { $next++ }
            $slot = [string]$next
        }
        New-ItemProperty -Path $browser -Name $slot -PropertyType String -Value $entry -Force | Out-Null
        $ours = @($ours | Where-Object { $_ -ne $slot })
    }
    foreach ($name in $ours) { Remove-ItemProperty -Path $browser -Name $name }
    Write-Host ($(if ($Remove) { 'Убрано из ' } else { 'Записано в ' }) + $browser)
}
