using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

static class UpdateSelfTest
{
    sealed class Handler(string manifest, string signature, byte[] bytes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            HttpContent content =
                request.RequestUri!.AbsolutePath.EndsWith("/package") ? new ByteArrayContent(bytes)
                : request.RequestUri.AbsolutePath.EndsWith("/agents/update")
                    ? new StringContent(
                        JsonSerializer.Serialize(
                            new
                            {
                                update = new
                                {
                                    id = "self-test",
                                    manifest_json = manifest,
                                    signature,
                                    package_url = "api/v1/agents/update/self-test/package",
                                },
                            }
                        )
                    )
                : new StringContent("{\"ok\":true}");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }

    public static async Task Run(string folder)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string keyFile = Path.Combine(folder, "test-release-public.pem");
        File.WriteAllText(keyFile, key.ExportSubjectPublicKeyInfoPem());
        string? previous = Environment.GetEnvironmentVariable("DLP_UPDATE_PUBLIC_KEY_FILE"),
            automatic = Environment.GetEnvironmentVariable("DLP_AUTO_UPDATE_ENABLED");
        Environment.SetEnvironmentVariable("DLP_UPDATE_PUBLIC_KEY_FILE", keyFile);
        Environment.SetEnvironmentVariable("DLP_AUTO_UPDATE_ENABLED", "false");
        byte[] bytes = "synthetic non-executable fixture"u8.ToArray();
        string manifest = JsonSerializer.Serialize(
            new SortedDictionary<string, object>
            {
                { "platform", "win-x64" },
                { "sha256", Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant() },
                { "size", bytes.Length },
                { "version", "9.9.9" },
            }
        );
        byte[] signature = key.SignData(
            System.Text.Encoding.UTF8.GetBytes(manifest),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence
        );
        string root = Path.Combine(folder, "release-test");
        Directory.CreateDirectory(root);
        try
        {
            using (
                var client = new HttpClient(new Handler(manifest, Convert.ToBase64String(signature), bytes))
                {
                    BaseAddress = new Uri("http://127.0.0.1/"),
                }
            )
                await UpdateClient.Check(client, root, CancellationToken.None);
            string staged = Path.Combine(root, "updates", "9.9.9", "UniversityDlp.Agent.exe");
            if (!File.Exists(staged) || !File.ReadAllBytes(staged).SequenceEqual(bytes))
                throw new Exception("Signed update staging failed");
            signature[^1] ^= 1;
            bool rejected = false;
            using (
                var client = new HttpClient(new Handler(manifest, Convert.ToBase64String(signature), bytes))
                {
                    BaseAddress = new Uri("http://127.0.0.1/"),
                }
            )
                try
                {
                    await UpdateClient.Check(client, root, CancellationToken.None);
                }
                catch (CryptographicException)
                {
                    rejected = true;
                }
            if (!rejected)
                throw new Exception("Tampered update signature accepted");
        }
        finally
        {
            Environment.SetEnvironmentVariable("DLP_UPDATE_PUBLIC_KEY_FILE", previous);
            Environment.SetEnvironmentVariable("DLP_AUTO_UPDATE_ENABLED", automatic);
        }
    }
}
