using System.Diagnostics;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

static class UpdateClient
{
    public static async Task Check(HttpClient client, string root, CancellationToken token)
    {
        var publicKeyPath = Environment.GetEnvironmentVariable("DLP_UPDATE_PUBLIC_KEY_FILE");
        if (string.IsNullOrEmpty(publicKeyPath))
            return; // Updates require a key provisioned locally, never supplied by API.
        using var response = await client.GetAsync("api/v1/agents/update", token);
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(token));
        var update = doc.RootElement.GetProperty("update");
        if (update.ValueKind == JsonValueKind.Null)
            return;
        string manifest = update.GetProperty("manifest_json").GetString()!;
        using var key = ECDsa.Create();
        key.ImportFromPem(await File.ReadAllTextAsync(publicKeyPath, token));
        var signature = Convert.FromBase64String(update.GetProperty("signature").GetString()!);
        if (!key.VerifyData(Encoding.UTF8.GetBytes(manifest), signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            throw new CryptographicException("Update manifest signature rejected");
        using var manifestDoc = JsonDocument.Parse(manifest);
        var m = manifestDoc.RootElement;
        string version = m.GetProperty("version").GetString()!;
        if (!System.Text.RegularExpressions.Regex.IsMatch(version, @"^\d+\.\d+\.\d+$"))
            throw new CryptographicException("Invalid version");
        if (m.GetProperty("platform").GetString() != "win-x64")
            throw new CryptographicException("Wrong platform");
        long size = m.GetProperty("size").GetInt64();
        if (size <= 0 || size > 96 * 1024 * 1024)
            throw new CryptographicException("Update size rejected");
        string packageUrl = update.GetProperty("package_url").GetString()!;
        if (
            !packageUrl.StartsWith("api/v1/agents/update/", StringComparison.Ordinal)
            || packageUrl.Contains("..")
            || packageUrl.Contains(':')
        )
            throw new CryptographicException("Invalid package route");
        var staging = Path.Combine(root, "updates", version);
        Directory.CreateDirectory(staging);
        string exe = Path.Combine(staging, "UniversityDlp.Agent.exe");
        bool verified = false;
        if (File.Exists(exe))
            verified = Convert
                .ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(exe, token)))
                .Equals(m.GetProperty("sha256").GetString(), StringComparison.OrdinalIgnoreCase);
        if (!verified)
        {
            using var download = await client.GetAsync(packageUrl, HttpCompletionOption.ResponseHeadersRead, token);
            download.EnsureSuccessStatusCode();
            await using var source = await download.Content.ReadAsStreamAsync(token);
            await using (var destination = new FileStream(exe + ".tmp", FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] buffer = new byte[65536];
                long total = 0;
                int read;
                while ((read = await source.ReadAsync(buffer, token)) > 0)
                {
                    total += read;
                    if (total > size)
                        throw new CryptographicException("Update length exceeded");
                    await destination.WriteAsync(buffer.AsMemory(0, read), token);
                }
                if (total != size)
                    throw new CryptographicException("Incomplete update");
            }
            var actual = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(exe + ".tmp", token)));
            if (!actual.Equals(m.GetProperty("sha256").GetString(), StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(exe + ".tmp");
                throw new CryptographicException("Update hash rejected");
            }
            File.Move(exe + ".tmp", exe, true);
        }
        await File.WriteAllTextAsync(Path.Combine(staging, "manifest.json"), manifest, token);
        await File.WriteAllTextAsync(Path.Combine(staging, "signature.base64"), Convert.ToBase64String(signature), token);
        await client.PostAsJsonAsync(
            "api/v1/agents/update-status",
            new
            {
                version,
                status = "verified",
                message = "Pinned ECDSA signature and SHA256 verified; staged",
            },
            token
        );
        bool automatic = Environment.GetEnvironmentVariable("DLP_AUTO_UPDATE_ENABLED") == "true";
        string installer = Path.Combine(AppContext.BaseDirectory, "apply-update.ps1");
        if (!automatic || !File.Exists(installer) || !OperatingSystem.IsWindows())
            return;
        string marker = Path.Combine(staging, "install-attempted");
        if (File.Exists(marker))
            return;
        // Locally installed helper, never a script fetched from the server. It independently verifies Authenticode.
        File.WriteAllText(marker, DateTimeOffset.UtcNow.ToString("O"));
        var start = new ProcessStartInfo(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe")
        )
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (
            string argument in new[]
            {
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                installer,
                "-StagedExecutable",
                exe,
                "-ExpectedSha256",
                m.GetProperty("sha256").GetString()!,
                "-ExpectedVersion",
                version,
            }
        )
            start.ArgumentList.Add(argument);
        Process.Start(start)?.Dispose();
    }
}
