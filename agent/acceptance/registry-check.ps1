function Get-AcceptanceRegistryValues([string]$path) {
    $values = @{}
    if (Test-Path -LiteralPath $path) {
        $key = Get-Item -LiteralPath $path
        foreach ($name in $key.GetValueNames()) {
            $values[$name] = @{
                Kind = $key.GetValueKind($name)
                Value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
        }
    }
    $values
}

# Restore values only while they still have the value and type the test wrote.
function Restore-AcceptanceRegistryValues([string]$path, [hashtable]$before, [hashtable]$written) {
    $current = Get-AcceptanceRegistryValues $path
    foreach ($name in $written.Keys) {
        $value = $current[$name]
        $kind = if ($written[$name] -is [int]) { 'DWord' } else { 'String' }
        if (!$value -or $value.Kind -ne $kind -or ![object]::Equals($value.Value, $written[$name])) { continue }
        if ($before.ContainsKey($name)) {
            $saved = $before[$name]
            if (![object]::Equals($value.Value, $saved.Value) -or $value.Kind -ne $saved.Kind) {
                New-ItemProperty -LiteralPath $path -Name $name -Value $saved.Value -PropertyType $saved.Kind -Force | Out-Null
            }
        } else {
            Remove-ItemProperty -LiteralPath $path -Name $name
        }
    }
}

function Get-AcceptanceUsbState([string]$path) {
    @{
        Switches = Get-AcceptanceRegistryValues $path
        Denied = Get-AcceptanceRegistryValues (Join-Path $path 'DenyDeviceIDs')
        Allowed = Get-AcceptanceRegistryValues (Join-Path $path 'AllowDeviceInstanceIDs')
    }
}

function Test-AcceptanceRegistryList([hashtable]$before, [hashtable]$after) {
    if ($before.Count -ne $after.Count) { return $false }
    foreach ($name in $before.Keys) {
        if (!$after.ContainsKey($name) -or $before[$name].Kind -ne $after[$name].Kind -or
            ![object]::Equals($before[$name].Value, $after[$name].Value)) { return $false }
    }
    $true
}

function Restore-AcceptanceUsbState([string]$path, [hashtable]$before) {
    $denyPath = Join-Path $path 'DenyDeviceIDs'
    $after = Get-AcceptanceUsbState $path
    foreach ($name in $after.Denied.Keys) {
        # US-02 never replaces an existing entry and never authorizes an instance in this test.
        if (!$before.Denied.ContainsKey($name) -and $after.Denied[$name].Value -in @('USBSTOR\Disk', 'USBSTOR\RAW')) {
            Remove-ItemProperty -LiteralPath $denyPath -Name $name
        }
    }
    $after.Denied = Get-AcceptanceRegistryValues $denyPath
    if (!(Test-AcceptanceRegistryList $before.Denied $after.Denied) -or !(Test-AcceptanceRegistryList $before.Allowed $after.Allowed)) {
        throw 'Списки установки устройств изменились во время проверки. Их общие переключатели сохранены.'
    }
    $switches = @{ AllowDenyLayered = 1; DenyDeviceIDs = 1; AllowDeviceInstanceIDs = 1; DenyDeviceIDsRetroactive = 0 }
    Restore-AcceptanceRegistryValues $path $before.Switches $switches
    $restored = Get-AcceptanceRegistryValues $path
    foreach ($name in $switches.Keys) {
        if ($restored[$name].Kind -ne $before.Switches[$name].Kind -or
            ![object]::Equals($restored[$name].Value, $before.Switches[$name].Value)) {
            throw "Переключатель $name изменился во время проверки. Его текущее значение сохранено."
        }
    }
}
