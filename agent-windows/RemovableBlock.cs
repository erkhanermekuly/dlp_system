using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

/// <summary>
/// Block of a file on a removable medium. A file policy in the mode Block with the location «съёмный носитель» asks
/// the agent to take a matching file off the medium: the file is moved into the quarantine folder of the agent on
/// this computer, what is left on the medium is overwritten and deleted.
///
/// This is a reaction, not an interception: the agent sees the file once it has been written (there is no
/// file-system filter driver), so for the second or two until the scan the file is on the medium. What happened to
/// each file is reported as it was: «quarantined» only after the copy is verified and the file is gone from the
/// medium, «failed» with the reason otherwise. Nothing is destroyed: the quarantined copy stays on the computer
/// until the retention term passes.
/// </summary>
static class RemovableBlock
{
    public const long MaxFileBytes = 512L * 1024 * 1024;
    public const long MaxFolderBytes = 4L * 1024 * 1024 * 1024;

    public sealed record Result(string Status, string Reason, string Id, string Sha256);

    static string Text(JsonElement policy, string name) =>
        policy.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";

    /// <summary>A published file policy that asks to block on removable media.</summary>
    public static bool Blocks(JsonElement policy) =>
        Text(policy, "channel") == "file" && Text(policy, "mode") == "block" && Text(policy, "location") is "removable" or "untrusted_removable";

    /// <summary>The rule can be decided only after the content has been read.</summary>
    public static bool NeedsContent(JsonElement policy) =>
        Text(policy, "condition") is "classifier" or "keyword" or "regex" or "uninspected" or "fingerprint" or "edm";

    /// <summary>
    /// The conditions on a reference document (the percent of it found, «minimum_matches» is the percent needed) and
    /// on an export of exact data (the rows of it found).
    /// </summary>
    public static bool FoundInSet(JsonElement policy, IReadOnlyDictionary<string, int>? classifications)
    {
        string prefix = Text(policy, "condition") == "fingerprint" ? ContentSets.FingerprintPrefix : ContentSets.EdmPrefix;
        int minimum = policy.TryGetProperty("minimum_matches", out var m) && m.TryGetInt32(out int n) ? Math.Max(n, 1) : 1;
        return classifications != null && classifications.TryGetValue(prefix + Text(policy, "value"), out int found) && found >= minimum;
    }

    /// <summary>
    /// The condition «Содержимое не проверено» (CI-09): the file could not be read, for one of the reasons the rule
    /// names (encrypted, damaged, unsupported_format, size_limit…), or for any reason when it names none.
    /// </summary>
    public static bool Unread(string rule, string? reason) =>
        reason != null
        && (
            rule.Trim().Length == 0
            || rule.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Any(r => string.Equals(r, reason, StringComparison.OrdinalIgnoreCase))
        );

    /// <summary>Whether the medium is on the trusted list the server sent with this policy.</summary>
    public static bool Trusted(JsonElement policy, string serial) =>
        serial.Length > 0
        && policy.TryGetProperty("trusted_serials", out var list)
        && list.ValueKind == JsonValueKind.Array
        && list.EnumerateArray().Any(item => item.ValueKind == JsonValueKind.String && item.GetString() == serial);

    /// <summary>
    /// Decides the rule for a file on a removable medium the way the server decides it for the event (channel,
    /// location, exceptions, condition). <paramref name="content"/> is null when the content was not read: a rule
    /// that needs content then does not match.
    /// </summary>
    public static bool Matches(
        JsonElement policy,
        string path,
        string serial,
        IReadOnlyDictionary<string, int>? classifications,
        string? content,
        string? unread = null
    )
    {
        if (!Blocks(policy))
            return false;
        bool trusted = Trusted(policy, serial);
        if (Text(policy, "location") == "untrusted_removable" && trusted)
            return false;
        string haystack = (path + " " + Path.GetFileName(path) + " " + serial + " removable_storage").ToLowerInvariant();
        if (policy.TryGetProperty("exceptions", out var exceptions) && exceptions.ValueKind == JsonValueKind.Array)
            foreach (var exception in exceptions.EnumerateArray())
            {
                string value = exception.ValueKind == JsonValueKind.String ? exception.GetString() ?? "" : "";
                if (value.Length > 0 && haystack.Contains(value.ToLowerInvariant()))
                    return false;
            }
        string rule = Text(policy, "value");
        switch (Text(policy, "condition"))
        {
            case "any":
                return true;
            case "untrusted":
                return !trusted;
            case "extension":
                return rule.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(e => e.TrimStart('.').ToLowerInvariant())
                    .Any(e => e.Length > 0 && path.EndsWith("." + e, StringComparison.OrdinalIgnoreCase));
            case "classifier":
                int minimum = policy.TryGetProperty("minimum_matches", out var m) && m.TryGetInt32(out int n) ? Math.Max(n, 1) : 1;
                return classifications != null && classifications.TryGetValue(rule, out int count) && count >= minimum;
            case "uninspected":
                return content == null && Unread(rule, unread);
            case "fingerprint" or "edm":
                return FoundInSet(policy, classifications);
            case "keyword":
                return rule.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Any(term => haystack.Contains(term.ToLowerInvariant()) || (content?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
            case "regex":
                try
                {
                    var options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
                    var limit = TimeSpan.FromMilliseconds(30);
                    return Regex.IsMatch(haystack, rule, options, limit) || (content != null && Regex.IsMatch(content, rule, options, limit));
                }
                catch (Exception ex) when (ex is RegexMatchTimeoutException or ArgumentException)
                {
                    return false; // an expression that cannot be decided never takes a file away
                }
        }
        return false;
    }

    public static string Folder(string root) => Path.Combine(root, "quarantine");

    /// <summary>
    /// Moves the file from the medium into quarantine. The copy is finished and verified before the original is
    /// touched; if the original cannot be removed the copy is deleted again and the result is «failed».
    /// </summary>
    public static Result Move(string path, string root, object details)
    {
        string folder = Folder(root);
        string id = Guid.NewGuid().ToString("N");
        string kept = Path.Combine(folder, id + ".bin");
        string part = kept + ".part";
        try
        {
            Directory.CreateDirectory(folder);
            var source = new FileInfo(path);
            if (!source.Exists)
                return new Result("failed", "gone", "", "");
            if (source.Attributes.HasFlag(FileAttributes.ReparsePoint))
                return new Result("failed", "reparse_point", "", "");
            long size = source.Length;
            if (size > MaxFileBytes)
                return new Result("failed", "too_large", "", "");
            long used = new DirectoryInfo(folder).EnumerateFiles("*.bin").Sum(f => f.Length);
            if (used + size > MaxFolderBytes || new DriveInfo(Path.GetPathRoot(Path.GetFullPath(folder))!).AvailableFreeSpace < size + 64L * 1024 * 1024)
                return new Result("failed", "quarantine_full", "", "");
            string hash;
            using (var from = Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var to = new FileStream(part, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var sha = SHA256.Create())
            {
                var buffer = new byte[1024 * 1024];
                int read;
                while ((read = from.Read(buffer, 0, buffer.Length)) > 0)
                {
                    sha.TransformBlock(buffer, 0, read, null, 0);
                    to.Write(buffer, 0, read);
                }
                sha.TransformFinalBlock([], 0, 0);
                to.Flush(true);
                hash = Convert.ToHexString(sha.Hash!).ToLowerInvariant();
            }
            if (new FileInfo(part).Length != size)
            {
                File.Delete(part);
                return new Result("failed", "changed_while_copying", "", "");
            }
            File.Move(part, kept);
            File.WriteAllText(
                Path.Combine(folder, id + ".json"),
                JsonSerializer.Serialize(
                    new
                    {
                        id,
                        original_path = path,
                        size,
                        sha256 = hash,
                        quarantined_at = DateTimeOffset.UtcNow,
                        details,
                    },
                    new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }
                )
            );
            // What stays on the medium is overwritten before it is deleted, so an ordinary undelete tool finds
            // nothing. (On flash memory with wear levelling older blocks may physically survive.)
            try
            {
                File.SetAttributes(path, FileAttributes.Normal);
                using (var wipe = Open(path, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    var zeros = new byte[1024 * 1024];
                    for (long left = size; left > 0; left -= zeros.Length)
                        wipe.Write(zeros, 0, (int)Math.Min(zeros.Length, left));
                    wipe.Flush(true);
                }
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (File.Exists(path))
                {
                    // The file is still on the medium (write-protected, held open): nothing was blocked.
                    File.Delete(kept);
                    File.Delete(Path.Combine(folder, id + ".json"));
                    return new Result("failed", ex is UnauthorizedAccessException ? "medium_read_only" : "file_in_use", "", "");
                }
            }
            return File.Exists(path) ? new Result("failed", "still_on_medium", id, hash) : new Result("quarantined", "", id, hash);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            try
            {
                File.Delete(part);
            }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException) { }
            return new Result("failed", ex.GetType().Name, "", "");
        }
    }

    /// <summary>Opens a file that another program (the copy that has just ended, an antivirus scan) may still hold for a moment.</summary>
    static FileStream Open(string path, FileMode mode, FileAccess access, FileShare share)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(path, mode, access, share);
            }
            catch (IOException) when (attempt < 8 && File.Exists(path))
            {
                Thread.Sleep(250);
            }
        }
    }

    /// <summary>Deletes quarantined files older than the retention term; returns how many were deleted.</summary>
    public static int Purge(string root, TimeSpan retention, DateTimeOffset now)
    {
        string folder = Folder(root);
        if (!Directory.Exists(folder))
            return 0;
        int purged = 0;
        foreach (var file in new DirectoryInfo(folder).EnumerateFiles("*.bin"))
        {
            if (now - file.CreationTimeUtc < retention)
                continue;
            try
            {
                string record = Path.ChangeExtension(file.FullName, ".json");
                file.Delete();
                File.Delete(record);
                purged++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        foreach (var stale in new DirectoryInfo(folder).EnumerateFiles("*.part"))
            if (now - stale.LastWriteTimeUtc > TimeSpan.FromHours(1))
                try
                {
                    stale.Delete();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return purged;
    }
}
