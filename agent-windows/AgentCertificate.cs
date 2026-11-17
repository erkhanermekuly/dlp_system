using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;

/// <summary>
/// The client certificate of the agent for mutual TLS with the server (ТЗ 2.1, AG-02, AG-03). After enrolment the agent
/// makes a key of its own — in the TPM of the computer when there is one (Microsoft Platform Crypto Provider: the key
/// cannot be taken off the computer), otherwise a software key kept under DPAPI of the machine — and asks the server
/// to sign it. Every TLS connection to the server presents the certificate; 30 days before its end the agent asks
/// for a new one. Over the plain loopback address (the server on this very computer) there is no TLS and nothing to
/// present.
///
///   client-cert.pem        the certificate issued by the server
///   client-key.tpm         the name of the key in the TPM, or
///   client-key.bin         the software key (PKCS#8), DPAPI-protected
/// </summary>
static class AgentCertificate
{
    const string TpmProvider = "Microsoft Platform Crypto Provider";
    static readonly TimeSpan RenewBefore = TimeSpan.FromDays(30);
    static X509Certificate2? current;

    /// <summary>The certificate presented to the server, or null before the first one was issued.</summary>
    public static X509Certificate2? Current => Volatile.Read(ref current);

    /// <summary>Where the key lives: «tpm», «software» or «none».</summary>
    public static string KeyStorage { get; private set; } = "none";

    static string CertPath(string root) => Path.Combine(root, "client-cert.pem");

    static string TpmPath(string root) => Path.Combine(root, "client-key.tpm");

    static string KeyPath(string root) => Path.Combine(root, "client-key.bin");

    static bool MachineScope => WindowsIdentity.GetCurrent().IsSystem;

    /// <summary>Loads the certificate kept on disk, if any.</summary>
    public static void Load(string root)
    {
        try
        {
            if (!File.Exists(CertPath(root)))
                return;
            using var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(CertPath(root)));
            ECDsa? key = null;
            if (File.Exists(TpmPath(root)))
            {
                var options = MachineScope ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
                key = new ECDsaCng(CngKey.Open(File.ReadAllText(TpmPath(root)).Trim(), new CngProvider(TpmProvider), options));
                KeyStorage = "tpm";
            }
            else if (File.Exists(KeyPath(root)))
            {
                key = ECDsa.Create();
                key.ImportPkcs8PrivateKey(ProtectedData.Unprotect(File.ReadAllBytes(KeyPath(root)), null, DataProtectionScope.LocalMachine), out _);
                KeyStorage = "software";
            }
            if (key != null)
                Volatile.Write(ref current, Usable(certificate.CopyWithPrivateKey(key)));
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            Volatile.Write(ref current, null);
        }
    }

    /// <summary>
    /// TLS of Windows (SChannel) signs with a key held by a key container, not by an object in memory: a software key is
    /// put through a PFX into a temporary container, removed again when the certificate is disposed.
    /// </summary>
    static X509Certificate2 Usable(X509Certificate2 withKey)
    {
        if (KeyStorage == "tpm")
            return withKey;
        using (withKey)
        {
            byte[] pfx = withKey.Export(X509ContentType.Pkcs12);
            return X509CertificateLoader.LoadPkcs12(pfx, null, MachineScope ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet);
        }
    }

    /// <summary>A key in the TPM when the computer has one; otherwise a software key.</summary>
    static (ECDsa Key, string Storage, string Name) MakeKey()
    {
        if (Environment.GetEnvironmentVariable("DLP_AGENT_KEY_STORAGE") != "software")
            try
            {
                string name = "UniversityDlp-Agent-" + Guid.NewGuid().ToString("N")[..12];
                var parameters = new CngKeyCreationParameters
                {
                    Provider = new CngProvider(TpmProvider),
                    KeyCreationOptions = MachineScope ? CngKeyCreationOptions.MachineKey : CngKeyCreationOptions.None,
                    ExportPolicy = CngExportPolicies.None,
                };
                return (new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, name, parameters)), "tpm", name);
            }
            catch (CryptographicException)
            {
                // no TPM, a TPM without ECC, or the provider refused: a software key
            }
        return (ECDsa.Create(ECCurve.NamedCurves.nistP256), "software", "");
    }

    /// <summary>Whether a certificate is to be asked for: none yet, or its end is near.</summary>
    public static bool Due(DateTimeOffset now) => Current is not { } certificate || certificate.NotAfter.ToUniversalTime() - now.UtcDateTime < RenewBefore;

    /// <summary>
    /// Asks the server for a certificate when one is due and keeps it. The first one is asked for with the token of the
    /// agent; a renewal goes over a connection that already presents the current certificate.
    /// </summary>
    public static async Task<bool> Ensure(HttpClient client, string root, string hostname, CancellationToken token)
    {
        if (!Due(DateTimeOffset.UtcNow))
            return false;
        var (key, storage, name) = MakeKey();
        var request = new CertificateRequest("CN=" + hostname.Replace(",", " "), key, HashAlgorithmName.SHA256);
        string csr = Convert.ToBase64String(request.CreateSigningRequest());
        // The connection that asks has no certificate to present: it is closed after the answer, so the next request
        // opens one with the new certificate.
        using var ask = new HttpRequestMessage(HttpMethod.Post, "api/v1/agents/certificate") { Content = JsonContent.Create(new { csr }) };
        ask.Headers.ConnectionClose = true;
        var response = await client.SendAsync(ask, token);
        if (!response.IsSuccessStatusCode)
        {
            if (storage == "tpm")
                DeleteTpmKey(name);
            throw new HttpRequestException($"Certificate request answered {(int)response.StatusCode}");
        }
        using var answer = JsonDocument.Parse(await response.Content.ReadAsStringAsync(token));
        string pem = answer.RootElement.GetProperty("certificate").GetString() ?? "";
        using var issued = X509Certificate2.CreateFromPem(pem);
        if (issued.GetECDsaPublicKey()?.ExportSubjectPublicKeyInfo() is not { } issuedKey || !issuedKey.AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
            throw new CryptographicException("The certificate issued is not for the key of this agent");
        string? previousTpm = File.Exists(TpmPath(root)) ? File.ReadAllText(TpmPath(root)).Trim() : null;
        if (storage == "tpm")
        {
            File.WriteAllText(TpmPath(root), name);
            File.Delete(KeyPath(root));
        }
        else
        {
            File.WriteAllBytes(KeyPath(root), ProtectedData.Protect(key.ExportPkcs8PrivateKey(), null, DataProtectionScope.LocalMachine));
            File.Delete(TpmPath(root));
        }
        File.WriteAllText(CertPath(root), pem);
        KeyStorage = storage;
        var previous = Interlocked.Exchange(ref current, Usable(issued.CopyWithPrivateKey(key)));
        previous?.Dispose();
        if (previousTpm != null && previousTpm != name)
            DeleteTpmKey(previousTpm);
        return true;
    }

    static void DeleteTpmKey(string name)
    {
        try
        {
            var options = MachineScope ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
            using var key = CngKey.Open(name, new CngProvider(TpmProvider), options);
            key.Delete();
        }
        catch (CryptographicException) { }
    }

    /// <summary>For the self-test: makes a key the way the agent does and tells where it went.</summary>
    public static string TryKey()
    {
        var (key, storage, name) = MakeKey();
        using (key)
        {
            var request = new CertificateRequest("CN=self-test", key, HashAlgorithmName.SHA256);
            if (request.CreateSigningRequest().Length < 64)
                throw new CryptographicException("certificate request");
        }
        if (storage == "tpm")
            DeleteTpmKey(name);
        return storage;
    }
}
