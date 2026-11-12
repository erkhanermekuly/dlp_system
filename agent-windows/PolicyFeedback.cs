using System.Text.Json;

static class PolicyFeedback
{
    public static string Status(JsonElement policy, string usbState)
    {
        string channel = policy.GetProperty("channel").GetString() ?? "";
        string mode = policy.GetProperty("mode").GetString() ?? "";
        // A failed restoration remains a failure even if the new policy is Audit.
        if (channel == "usb" && usbState is "failed" or "conflict" or "restore_required")
            return "failed";
        if (channel == "usb" && mode == "block")
            return usbState;
        // A file rule that blocks on removable media is carried out by the agent itself (RemovableBlock).
        if (RemovableBlock.Blocks(policy))
            return "quarantine";
        if (mode is "block" or "approval")
            return "unsupported";
        return "audit";
    }
}
