using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

/// <summary>
/// Removable media are closed by default. A policy of the channel «usb» with the condition «untrusted» in the mode
/// Block makes the agent take away every removable medium that is not allowed on this computer: the device is
/// ejected, as «Безопасное извлечение» does, so the volume is gone until the medium is put in again. A medium is
/// allowed when the server lists it for this computer (the trusted list, or access the security officer opened
/// for a time); the list travels with the policy, with the time each medium stays allowed, so it also works and
/// also runs out without the server.
///
/// The person is asked whether to request access; the request goes to the security officer through the server.
/// This is a reaction after the medium was connected (about a second), not a refusal to mount it: closing media
/// in the system itself needs administrator rights (the Windows policy of the USB Block rule).
/// </summary>
static class MediaLock
{
    static string Text(JsonElement policy, string name) =>
        policy.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";

    /// <summary>A published rule that keeps media that are not allowed away from this computer.</summary>
    public static bool Denies(JsonElement policy) => Text(policy, "channel") == "usb" && Text(policy, "mode") == "block" && Text(policy, "condition") == "untrusted";

    /// <summary>Until when the rule allows the medium on this computer; null when it does not (or no longer).</summary>
    public static DateTimeOffset? AllowedUntil(JsonElement policy, string serial, DateTimeOffset now)
    {
        if (serial.Length == 0 || !policy.TryGetProperty("trusted_media", out var list) || list.ValueKind != JsonValueKind.Array)
            return null;
        DateTimeOffset? latest = null;
        foreach (var item in list.EnumerateArray())
        {
            if (Text(item, "serial") != serial || !DateTimeOffset.TryParse(Text(item, "expires_at"), out var until) || until <= now)
                continue;
            if (latest == null || until > latest)
                latest = until;
        }
        return latest;
    }

    /// <summary>
    /// Whether the medium must be taken away, by any of the rules: a rule denies it unless it lists the medium as
    /// allowed now. A medium without a serial number cannot be on any list.
    /// </summary>
    public static bool Refused(IEnumerable<JsonElement> policies, string serial, string path, DateTimeOffset now, out DateTimeOffset? allowedUntil)
    {
        allowedUntil = null;
        bool denied = false;
        foreach (var policy in policies.Where(Denies))
        {
            if (Excepted(policy, serial, path))
                continue;
            var until = AllowedUntil(policy, serial, now);
            if (until == null)
                denied = true;
            else if (allowedUntil == null || until < allowedUntil)
                allowedUntil = until;
        }
        return denied;
    }

    static bool Excepted(JsonElement policy, string serial, string path)
    {
        if (!policy.TryGetProperty("exceptions", out var exceptions) || exceptions.ValueKind != JsonValueKind.Array)
            return false;
        string haystack = (path + " " + serial + " removable_storage").ToLowerInvariant();
        foreach (var exception in exceptions.EnumerateArray())
        {
            string value = exception.ValueKind == JsonValueKind.String ? exception.GetString() ?? "" : "";
            if (value.Length > 0 && haystack.Contains(value.ToLowerInvariant()))
                return true;
        }
        return false;
    }

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    static extern int CM_Locate_DevNodeW(out uint deviceInstance, string deviceId, uint flags);

    [DllImport("cfgmgr32.dll")]
    static extern int CM_Get_Parent(out uint parent, uint deviceInstance, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    static extern int CM_Request_Device_EjectW(uint deviceInstance, out int vetoType, StringBuilder vetoName, uint nameLength, uint flags);

    /// <summary>
    /// Ejects the device the volume lives on, given the PnP id of its disk (USBSTOR\DISK…). Returns "" when the
    /// device is gone, otherwise why not: "unknown_device", "in_use" (something holds a file on it open), "refused".
    /// </summary>
    public static string Eject(string pnpDeviceId)
    {
        if (string.IsNullOrWhiteSpace(pnpDeviceId) || !OperatingSystem.IsWindows())
            return "unknown_device";
        if (CM_Locate_DevNodeW(out uint disk, pnpDeviceId, 0) != 0)
            return "unknown_device";
        // The disk is a child of the USB device; ejecting the parent takes the whole medium away.
        uint target = CM_Get_Parent(out uint parent, disk, 0) == 0 ? parent : disk;
        string reason = "refused";
        for (int attempt = 0; attempt < 6; attempt++)
        {
            var veto = new StringBuilder(260);
            int result = CM_Request_Device_EjectW(target, out int vetoType, veto, (uint)veto.Capacity, 0);
            if (result == 0 && vetoType == 0)
                return "";
            // 6 = PNP_VetoOutstandingOpen: a program (often the shell that has just opened the folder) holds it.
            reason = vetoType == 6 ? "in_use" : "refused";
            Thread.Sleep(700);
            if (CM_Locate_DevNodeW(out _, pnpDeviceId, 0) != 0)
                return ""; // gone meanwhile
        }
        return reason;
    }
}
