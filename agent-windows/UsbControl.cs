using System.Management;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;

/// <summary>
/// Windows Removable Storage Access policy for removable disks (the documented Group Policy registry values).
/// deny_write sets Deny_Write; deny_all sets Deny_Write and Deny_Read. Both apply to every removable disk:
/// there is no per-device exception in this mechanism. Writing a value is configuration, not proof of blocking.
/// </summary>
static class UsbControl
{
    const string Key = @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
    static readonly string[] Names = ["Deny_Write", "Deny_Read"];
    const string BackupName = "usb-policy-original.bin";

    /// <summary>What the agent changed and what was there before, kept DPAPI-protected next to the queue.</summary>
    sealed class State
    {
        public Dictionary<string, int?> Original { get; set; } = new();
        public List<string> Applied { get; set; } = [];
    }

    public static string Apply(JsonElement[] policies, string root)
    {
        if (Environment.GetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED") != "true")
            return File.Exists(Path.Combine(root, BackupName)) ? "restore_required" : "unsupported";
        return ApplyTo(Registry.LocalMachine, Key, policies, root);
    }

    /// <summary>Same logic against an explicit registry location; the self-test runs it in a sandbox key.</summary>
    public static string ApplyTo(RegistryKey hive, string path, JsonElement[] policies, string root)
    {
        var desired = new List<string>();
        foreach (var policy in policies)
        {
            if (
                policy.GetProperty("channel").GetString() != "usb"
                || policy.GetProperty("mode").GetString() != "block"
                || !policy.TryGetProperty("usb_action", out var action)
            )
                continue;
            string? requested = action.GetString();
            if (requested is "deny_write" or "deny_all")
                desired.Add("Deny_Write");
            if (requested == "deny_all")
                desired.Add("Deny_Read");
        }
        desired = desired.Distinct().ToList();
        string backup = Path.Combine(root, BackupName);
        using var key = hive.CreateSubKey(path, true) ?? throw new UnauthorizedAccessException("USB policy registry unavailable");
        foreach (string name in Names)
        {
            object? current = key.GetValue(name);
            if (current != null && (current is not int number || number is not (0 or 1)))
                return "conflict";
        }
        State? state = File.Exists(backup) ? Read(backup) : null;
        if (desired.Count > 0)
        {
            state ??= new State();
            // A value this agent set earlier but the policy no longer asks for returns to what was there before.
            foreach (string name in state.Applied.Where(n => !desired.Contains(n)).ToList())
            {
                if (Convert.ToInt32(key.GetValue(name, 0)) != 1)
                    return "conflict";
                Restore(key, name, state.Original.GetValueOrDefault(name));
                state.Applied.Remove(name);
                Write(backup, state);
            }
            foreach (string name in desired.Where(n => !state.Applied.Contains(n)))
            {
                state.Original[name] = key.GetValue(name) as int?;
                state.Applied.Add(name);
            }
            Write(backup, state); // the restore record exists before the registry is touched
            foreach (string name in desired)
                key.SetValue(name, 1, RegistryValueKind.DWord);
            key.Flush();
            return desired.All(name => Convert.ToInt32(key.GetValue(name, 0)) == 1) ? "configured_pending_test" : "failed";
        }
        if (state != null)
        {
            // Never overwrite an unexpected value written by a different administrator/management plane.
            if (state.Applied.Any(name => Convert.ToInt32(key.GetValue(name, 0)) != 1))
                return "conflict";
            foreach (string name in state.Applied)
                Restore(key, name, state.Original.GetValueOrDefault(name));
            key.Flush();
            File.Delete(backup);
        }
        return "audit";
    }

    static void Restore(RegistryKey key, string name, int? original)
    {
        if (original.HasValue)
            key.SetValue(name, original.Value, RegistryValueKind.DWord);
        else
            key.DeleteValue(name, false);
    }

    static State Read(string backup)
    {
        using var doc = JsonDocument.Parse(ProtectedData.Unprotect(File.ReadAllBytes(backup), null, DataProtectionScope.LocalMachine));
        // Agents up to 0.2.2 stored only the previous Deny_Write value.
        if (doc.RootElement.TryGetProperty("existed", out var existed))
            return new State
            {
                Original = new() { ["Deny_Write"] = existed.GetBoolean() ? doc.RootElement.GetProperty("value").GetInt32() : null },
                Applied = ["Deny_Write"],
            };
        return doc.RootElement.Deserialize<State>() ?? new State();
    }

    static void Write(string backup, State state)
    {
        File.WriteAllBytes(
            backup + ".tmp",
            ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(state), null, DataProtectionScope.LocalMachine)
        );
        File.Move(backup + ".tmp", backup, true);
    }

    public static Dictionary<string, object> Inventory(string driveName)
    {
        var result = new Dictionary<string, object>
        {
            { "path", driveName },
            { "device_type", "removable_storage" },
            { "transport", "unknown" },
            { "trust_status", "unknown" },
            { "enforcement_status", "audit" },
        };
        try
        {
            using var search = new ManagementObjectSearcher(
                "SELECT DeviceID,SerialNumber,Model,InterfaceType,PNPDeviceID FROM Win32_DiskDrive"
            );
            using var disks = search.Get();
            foreach (ManagementObject disk in disks)
                using (disk)
                using (var partitions = disk.GetRelated("Win32_DiskPartition"))
                    foreach (ManagementObject partition in partitions)
                        using (partition)
                        using (var logical = partition.GetRelated("Win32_LogicalDisk"))
                            foreach (ManagementObject volume in logical)
                                using (volume)
                                {
                                    if (
                                        !string.Equals(
                                            volume["DeviceID"]?.ToString()?.TrimEnd('\\'),
                                            driveName.TrimEnd('\\'),
                                            StringComparison.OrdinalIgnoreCase
                                        )
                                    )
                                        continue;
                                    result["model"] = disk["Model"]?.ToString()?.Trim() ?? "";
                                    result["serial"] = disk["SerialNumber"]?.ToString()?.Trim() ?? "";
                                    result["pnp_device_id"] = disk["PNPDeviceID"]?.ToString() ?? "";
                                    result["transport"] = string.Equals(
                                        disk["InterfaceType"]?.ToString(),
                                        "USB",
                                        StringComparison.OrdinalIgnoreCase
                                    )
                                        ? "usb"
                                        : "unverified";
                                    return result;
                                }
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException) { }
        return result;
    }
}
