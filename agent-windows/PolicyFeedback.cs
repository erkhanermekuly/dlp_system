using System.Text.Json;

static class PolicyFeedback
{
    public static string Status(JsonElement policy, string usbState, bool browserExtension = false)
    {
        string channel = policy.GetProperty("channel").GetString() ?? "";
        string mode = policy.GetProperty("mode").GetString() ?? "";
        // A failed restoration remains a failure even if the new policy is Audit.
        if (channel == "usb" && usbState is "failed" or "conflict" or "restore_required")
            return "failed";
        // Media that are not allowed on this computer are ejected by the agent itself (MediaLock).
        if (MediaLock.Denies(policy))
            return "eject";
        if (channel == "usb" && mode == "block")
            return usbState;
        // A file rule that blocks on removable media is carried out by the agent itself (RemovableBlock).
        if (RemovableBlock.Blocks(policy))
            return "quarantine";
        // A rule that blocks files sent through a browser is carried out by the browser extension; without the
        // extension in a browser of this computer the rule cannot be kept, and the receipt says so.
        if (BrowserGate.Blocks(policy))
            return browserExtension ? "browser" : "no_browser_extension";
        if (mode is "block" or "approval")
            return "unsupported";
        return "audit";
    }
}
