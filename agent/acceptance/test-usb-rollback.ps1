# The acceptance script's emergency rollback, tested entirely in the current user's scratch key.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'registry-check.ps1')
$scratch = 'HKCU:\Software\UniversityDlpAcceptanceTest-' + [guid]::NewGuid().ToString('N')

function Put([string]$path, [string]$name, $value, [string]$kind = 'String') {
    if (!(Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -LiteralPath $path -Name $name -Value $value -PropertyType $kind -Force | Out-Null
}

function Assert([bool]$passed, [string]$what) {
    if (!$passed) { throw $what }
}

function Set-TestSwitches([string]$path) {
    foreach ($name in 'AllowDenyLayered', 'DenyDeviceIDs', 'AllowDeviceInstanceIDs') { Put $path $name 1 DWord }
    Put $path 'DenyDeviceIDsRetroactive' 0 DWord
}

try {
    $path = Join-Path $scratch 'Partial'
    $deny = Join-Path $path 'DenyDeviceIDs'
    $before = Get-AcceptanceUsbState $path
    Set-TestSwitches $path
    Put $deny '1' 'USBSTOR\Disk'
    Restore-AcceptanceUsbState $path $before
    Restore-AcceptanceUsbState $path $before
    $restored = Get-AcceptanceUsbState $path
    Assert ($restored.Denied.Count -eq 0 -and $restored.Switches.Count -eq 0) 'Partial USB application was not rolled back.'

    $path = Join-Path $scratch 'Existing'
    $deny = Join-Path $path 'DenyDeviceIDs'
    Put $path 'DenyDeviceIDs' 0 DWord
    Put $deny '8' 'USB\Class_FF'
    $before = Get-AcceptanceUsbState $path
    Set-TestSwitches $path
    Put $deny '1' 'USBSTOR\Disk'
    Put $deny '2' 'USBSTOR\RAW'
    Restore-AcceptanceUsbState $path $before
    $restored = Get-AcceptanceUsbState $path
    Assert ($restored.Switches.DenyDeviceIDs.Value -eq 0 -and $restored.Denied.Count -eq 1 -and
        $restored.Denied['8'].Value -eq 'USB\Class_FF') 'The previous Windows policy was not preserved.'

    Set-TestSwitches $path
    Put $deny '1' 'USBSTOR\Disk'
    Put $deny '2' 'USBSTOR\RAW'
    Put $deny '9' 'USB\Class_0E'
    $conflict = $false
    try { Restore-AcceptanceUsbState $path $before } catch { $conflict = $true }
    $restored = Get-AcceptanceUsbState $path
    Assert ($conflict -and $restored.Switches.DenyDeviceIDs.Value -eq 1 -and $restored.Denied.Count -eq 2 -and
        $restored.Denied['9'].Value -eq 'USB\Class_0E' -and !$restored.Denied.ContainsKey('1')) 'A concurrent administrator policy was not preserved.'

    $path = Join-Path $scratch 'Agent'
    Put $path 'DLP_USB_ENFORCEMENT_ENABLED' '%USB_SETTING%' ExpandString
    Put $path 'DLP_AGENT_DATA' 'previous'
    $before = Get-AcceptanceRegistryValues $path
    Put $path 'DLP_USB_ENFORCEMENT_ENABLED' 'true'
    Put $path 'DLP_AGENT_DATA' 'administrator-change'
    Put $path 'DLP_POLL_SECONDS' '5'
    Restore-AcceptanceRegistryValues $path $before @{ DLP_USB_ENFORCEMENT_ENABLED = 'true'; DLP_AGENT_DATA = 'test'; DLP_POLL_SECONDS = '5' }
    $restored = Get-AcceptanceRegistryValues $path
    Assert ($restored.DLP_USB_ENFORCEMENT_ENABLED.Kind -eq 'ExpandString' -and
        $restored.DLP_USB_ENFORCEMENT_ENABLED.Value -eq '%USB_SETTING%' -and
        $restored.DLP_AGENT_DATA.Value -eq 'administrator-change' -and !$restored.ContainsKey('DLP_POLL_SECONDS')) 'The previous agent settings were not restored safely.'

    'USB acceptance cleanup passed (4 cases, scratch registry only).'
} finally {
    if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
}
