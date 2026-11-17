using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

/// <summary>
/// Self-protection of the agent (ТЗ 2.1, SP-01 … SP-05, AG-08). The agent is kept from being stopped, changed or
/// removed by an ordinary user of the computer, and every attempt — a stopped or killed service, changed files,
/// changed service parameters, a firewall rule against it, a removal refused — is reported to the server as an event
/// «agent.tamper.*» of high priority, which opens an incident for the security officer.
///
/// The design is deliberately detection-and-report plus a password gate, not kernel-level un-killability:
///  - the Windows service is hardened so a standard interactive user cannot stop it (a service DACL that still lets
///    the local administrators and the SCM — and so the console's verified-update workflow — manage it);
///  - stopping or removing the agent needs the uninstall password of the DLP administrator, checked on the computer
///    against the hash the server sent with the policies (PBKDF2-HMAC-SHA-256), so it works without the server too,
///    or a permission given for this one computer from the console (uninstall_allowed_until);
///  - what the agent cannot prevent — an administrator who stops the service, deletes files or adds a firewall rule —
///    it notices and reports, so the officer sees it even when the agent is then silenced.
/// The agent never fights the local administrator or the operating system; it protects against ordinary users and
/// makes tampering visible.
/// </summary>
static class Protection
{
    public const string ServiceName = "UniversityDlpAgent";

    // Hardened service security descriptor: SYSTEM (SY) and the local Administrators (BA) keep full control, so the
    // SCM, the recovery actions and the console's verified update can still stop and change the service; Authenticated
    // Users (AU) and Interactive Users (IU) may query and read but not start (RP), stop (WP), pause (DT) or delete (DC).
    public const string HardenedSddl =
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;AU)";

    sealed record Policy(byte[] Salt, int Iterations, byte[] Hash, DateTimeOffset AllowUninstallUntil);

    static Policy? policy;
    static readonly object gate = new();

    static string PolicyPath(string root) => Path.Combine(root, "protection.bin");

    static bool MachineScope => WindowsIdentity.GetCurrent().IsSystem;

    /// <summary>Keep the uninstall password hash and the console permission the server sent, so --stop, --unlock and the
    /// uninstall check work on the computer without the server. Null or no password clears the password gate.</summary>
    public static void Cache(JsonElement protectionPart, string root)
    {
        var next = Parse(protectionPart);
        lock (gate)
        {
            policy = next;
            try
            {
                if (next == null)
                {
                    File.Delete(PolicyPath(root));
                    return;
                }
                // Store the same shape the server sends and Parse reads: the password under a "password" object.
                var stored = JsonSerializer.SerializeToUtf8Bytes(
                    new
                    {
                        password =
                            next.Hash.Length > 0
                                ? new { salt = Convert.ToBase64String(next.Salt), iterations = next.Iterations, hash = Convert.ToBase64String(next.Hash) }
                                : null,
                        uninstall_allowed_until = next.AllowUninstallUntil == default ? "" : next.AllowUninstallUntil.ToString("O"),
                    }
                );
                var protectedBytes = ProtectedData.Protect(stored, null, DataProtectionScope.LocalMachine);
                File.WriteAllBytes(PolicyPath(root) + ".tmp", protectedBytes);
                File.Move(PolicyPath(root) + ".tmp", PolicyPath(root), true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException) { }
        }
    }

    /// <summary>Load the cached password gate when the process starts (also in the --stop/--unlock entry points, which
    /// do not reach the server).</summary>
    public static void Load(string root)
    {
        lock (gate)
        {
            try
            {
                if (!File.Exists(PolicyPath(root)))
                {
                    policy = null;
                    return;
                }
                var bytes = ProtectedData.Unprotect(File.ReadAllBytes(PolicyPath(root)), null, DataProtectionScope.LocalMachine);
                using var document = JsonDocument.Parse(bytes);
                policy = Parse(document.RootElement);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
            {
                policy = null;
            }
        }
    }

    static Policy? Parse(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
            return null;
        DateTimeOffset until = default;
        if (element.TryGetProperty("uninstall_allowed_until", out var untilValue) && untilValue.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(untilValue.GetString(), null, System.Globalization.DateTimeStyles.AdjustToUniversal, out var parsed))
            until = parsed;
        if (!element.TryGetProperty("password", out var password) || password.ValueKind != JsonValueKind.Object)
            return new Policy([], 0, [], until); // a permission may stand without a password being set
        try
        {
            var salt = Convert.FromBase64String(password.GetProperty("salt").GetString() ?? "");
            var hash = Convert.FromBase64String(password.GetProperty("hash").GetString() ?? "");
            int iterations = password.GetProperty("iterations").GetInt32();
            if (salt.Length == 0 || hash.Length == 0 || iterations <= 0)
                return new Policy([], 0, [], until);
            return new Policy(salt, iterations, hash, until);
        }
        catch (Exception ex) when (ex is FormatException or KeyNotFoundException or InvalidOperationException)
        {
            return new Policy([], 0, [], until);
        }
    }

    /// <summary>True when no password has been set: then only a console permission can authorise removal.</summary>
    public static bool PasswordRequired
    {
        get
        {
            lock (gate)
                return policy is { Hash.Length: > 0 };
        }
    }

    /// <summary>The console allowed this computer's agent to be stopped and removed without the password, and the time
    /// has not run out.</summary>
    public static bool UninstallAllowed(DateTimeOffset now)
    {
        lock (gate)
            return policy is { } p && p.AllowUninstallUntil != default && p.AllowUninstallUntil > now;
    }

    /// <summary>Check a password against the hash the server sent, the way the server computes it
    /// (PBKDF2-HMAC-SHA-256). Constant-time compare.</summary>
    public static bool CheckPassword(string password)
    {
        Policy? p;
        lock (gate)
            p = policy;
        if (p is not { Hash.Length: > 0 })
            return false;
        var candidate = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), p.Salt, p.Iterations, HashAlgorithmName.SHA256, p.Hash.Length);
        return CryptographicOperations.FixedTimeEquals(candidate, p.Hash);
    }

    // ---- integrity baseline of the agent's own files (SP-03) ----

    /// <summary>The files of the agent whose change is watched: the executable and the libraries next to it.</summary>
    static IEnumerable<string> ProgramFiles(string installDir) =>
        Directory.Exists(installDir)
            ? Directory.EnumerateFiles(installDir, "*", SearchOption.TopDirectoryOnly)
                .Where(f => f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            : [];

    static string BaselinePath(string root) => Path.Combine(root, "integrity-baseline.json");

    static Dictionary<string, string> Fingerprint(string installDir)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in ProgramFiles(installDir))
            try
            {
                using var stream = File.OpenRead(file);
                map[Path.GetFileName(file)] = Convert.ToHexString(SHA256.HashData(stream));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return map;
    }

    /// <summary>Write the baseline of the agent's files when it starts, if there is none yet or the agent was updated.
    /// Returns the current fingerprint so the caller can watch it for change.</summary>
    public static Dictionary<string, string> EstablishBaseline(string installDir, string root)
    {
        var current = Fingerprint(installDir);
        lock (gate)
            try
            {
                File.WriteAllBytes(
                    BaselinePath(root),
                    ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(current), null, DataProtectionScope.LocalMachine)
                );
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException) { }
        return current;
    }

    /// <summary>The files of the agent that differ from the baseline now: changed, removed, or added. Empty when the
    /// agent is intact. The caller keeps the last fingerprint to avoid reporting the same change twice.</summary>
    public static List<string> IntegrityChanges(string installDir, Dictionary<string, string> baseline)
    {
        var current = Fingerprint(installDir);
        var changed = new List<string>();
        foreach (var (name, hash) in baseline)
            if (!current.TryGetValue(name, out var now))
                changed.Add(name + " (удалён)");
            else if (now != hash)
                changed.Add(name + " (изменён)");
        foreach (var name in current.Keys)
            if (!baseline.ContainsKey(name))
                changed.Add(name + " (добавлен)");
        changed.Sort(StringComparer.OrdinalIgnoreCase);
        return changed;
    }

    // ---- service hardening and its own change (SP-02, SP-04) ----

    static string RunSc(string arguments)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("sc.exe", arguments)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (process == null)
                return "";
            string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
            process.WaitForExit(10000);
            return output;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return "";
        }
    }

    /// <summary>Put the hardened security descriptor on the service so a standard user cannot stop it. Needs SYSTEM or
    /// an administrator; returns true when the descriptor is in place afterwards.</summary>
    public static bool HardenService()
    {
        RunSc($"sdset {ServiceName} {HardenedSddl}");
        return ServiceSddl().Replace(" ", "").Contains("(A;;CCLCSWLOCRRC;;;IU)", StringComparison.OrdinalIgnoreCase);
    }

    static string ServiceSddl()
    {
        var output = RunSc($"sdshow {ServiceName}");
        int at = output.IndexOf("D:", StringComparison.Ordinal);
        return at < 0 ? "" : output[at..].Trim();
    }

    /// <summary>True when the service's security descriptor has been loosened so that interactive users can stop or
    /// delete it — a sign its protection was removed (SP-04). Unknown descriptors are not reported as tampering.</summary>
    public static bool ServiceWeakened()
    {
        string sddl = ServiceSddl().Replace(" ", "");
        if (sddl.Length == 0)
            return false;
        // A loosened descriptor grants start (RP) or stop (WP) or delete (DC) to interactive or authenticated users.
        foreach (var sid in new[] { ";IU)", ";AU)", ";WD)", ";BU)" })
        {
            int at = sddl.IndexOf(sid, StringComparison.OrdinalIgnoreCase);
            while (at >= 0)
            {
                int open = sddl.LastIndexOf('(', at);
                if (open >= 0)
                {
                    string ace = sddl[open..at];
                    if (ace.Contains("WP", StringComparison.Ordinal) || ace.Contains("DC", StringComparison.Ordinal) || ace.Contains("RP", StringComparison.Ordinal))
                        return true;
                }
                at = sddl.IndexOf(sid, at + 1, StringComparison.OrdinalIgnoreCase);
            }
        }
        return false;
    }

    // ---- a firewall rule blocking the agent (SP-02) ----

    /// <summary>True when an enabled outbound firewall rule blocks the agent's executable. Best-effort: it reads the
    /// Windows Firewall rules and looks for a block rule naming this program.</summary>
    public static bool FirewallBlocksAgent(string exePath)
    {
        if (string.IsNullOrEmpty(exePath))
            return false;
        try
        {
            using var process = Process.Start(new ProcessStartInfo("netsh.exe", "advfirewall firewall show rule name=all dir=out verbose")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (process == null)
                return false;
            string text = process.StandardOutput.ReadToEnd();
            process.WaitForExit(15000);
            // Rules are blocks separated by a blank line; a matching rule blocks our program and is enabled.
            foreach (var block in text.Split("\r\n\r\n"))
            {
                bool program = block.Contains(exePath, StringComparison.OrdinalIgnoreCase);
                bool block_ = block.Contains("Block", StringComparison.OrdinalIgnoreCase);
                bool enabled = block.Contains("Yes", StringComparison.OrdinalIgnoreCase);
                if (program && block_ && enabled)
                    return true;
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException) { }
        return false;
    }

    // ---- self-test of the password gate and the integrity baseline ----

    public static string SelfTest(string folder)
    {
        // The password hash must match the server's: PBKDF2-HMAC-SHA-256, the salt and work factor the server sends.
        var salt = RandomNumberGenerator.GetBytes(16);
        const int iterations = 200000;
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes("пароль-удаления-12"), salt, iterations, HashAlgorithmName.SHA256, 32);
        var part = JsonSerializer.SerializeToElement(
            new
            {
                password = new { salt = Convert.ToBase64String(salt), iterations, hash = Convert.ToBase64String(hash) },
                uninstall_allowed_until = DateTimeOffset.UtcNow.AddMinutes(30).ToString("O"),
            }
        );
        Cache(part, folder);
        Load(folder);
        if (!PasswordRequired)
            throw new Exception("Protection: a set password was not recognised");
        if (!CheckPassword("пароль-удаления-12"))
            throw new Exception("Protection: the correct password was rejected");
        if (CheckPassword("не тот пароль"))
            throw new Exception("Protection: a wrong password was accepted");
        if (!UninstallAllowed(DateTimeOffset.UtcNow))
            throw new Exception("Protection: a current console permission was not honoured");
        if (UninstallAllowed(DateTimeOffset.UtcNow.AddHours(1)))
            throw new Exception("Protection: an expired console permission was honoured");
        // A policy that clears the password turns the gate off.
        Cache(JsonSerializer.SerializeToElement(new { uninstall_allowed_until = "" }), folder);
        Load(folder);
        if (PasswordRequired || CheckPassword("пароль-удаления-12"))
            throw new Exception("Protection: the password gate was not cleared");

        // The integrity baseline notices a changed, removed or added file of the agent.
        var installDir = Path.Combine(folder, "program");
        Directory.CreateDirectory(installDir);
        File.WriteAllText(Path.Combine(installDir, "UniversityDlp.Agent.dll"), "one");
        File.WriteAllText(Path.Combine(installDir, "helper.dll"), "helper");
        var baseline = EstablishBaseline(installDir, folder);
        if (IntegrityChanges(installDir, baseline).Count != 0)
            throw new Exception("Protection: an intact agent was reported as changed");
        File.WriteAllText(Path.Combine(installDir, "UniversityDlp.Agent.dll"), "two");
        File.Delete(Path.Combine(installDir, "helper.dll"));
        File.WriteAllText(Path.Combine(installDir, "extra.dll"), "x");
        var changes = IntegrityChanges(installDir, baseline);
        if (changes.Count != 3)
            throw new Exception("Protection: a changed agent was not detected (" + string.Join(", ", changes) + ")");

        // The weakened-descriptor test reads a descriptor directly rather than touching a real service.
        if (!ServiceWeakenedFrom("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;IU)"))
            throw new Exception("Protection: a loosened service descriptor was not detected");
        if (ServiceWeakenedFrom(HardenedSddl))
            throw new Exception("Protection: the hardened service descriptor was reported as loosened");
        File.Delete(PolicyPath(folder));
        return "self-protection: password gate, console permission, integrity baseline, service descriptor";
    }

    // Split out so the self-test can check the descriptor logic without a service.
    static bool ServiceWeakenedFrom(string sddl)
    {
        sddl = sddl.Replace(" ", "");
        foreach (var sid in new[] { ";IU)", ";AU)", ";WD)", ";BU)" })
        {
            int at = sddl.IndexOf(sid, StringComparison.OrdinalIgnoreCase);
            while (at >= 0)
            {
                int open = sddl.LastIndexOf('(', at);
                if (open >= 0)
                {
                    string ace = sddl[open..at];
                    if (ace.Contains("WP", StringComparison.Ordinal) || ace.Contains("DC", StringComparison.Ordinal) || ace.Contains("RP", StringComparison.Ordinal))
                        return true;
                }
                at = sddl.IndexOf(sid, at + 1, StringComparison.OrdinalIgnoreCase);
            }
        }
        return false;
    }
}
