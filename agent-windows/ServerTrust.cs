using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Whom the agent believes to be its server. With DLP_SERVER_CA_FILE the agent trusts exactly the certificate
/// authority in that file (the authority of the installation, made by «dlp-server tls-init») and nobody else — not
/// even the authorities Windows trusts — so nothing has to be installed into the certificate store of the computer.
/// Without it the usual Windows trust applies. The name in the certificate must match the address in either case.
/// </summary>
static class ServerTrust
{
    public static HttpClient Client(Uri server, TimeSpan timeout)
    {
        string? file = Environment.GetEnvironmentVariable("DLP_SERVER_CA_FILE");
        if (string.IsNullOrWhiteSpace(file))
            return new HttpClient { BaseAddress = server, Timeout = timeout };
        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(file);
        if (roots.Count == 0)
            throw new InvalidOperationException("DLP_SERVER_CA_FILE holds no certificate");
        var handler = new SocketsHttpHandler();
        handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) => Valid(roots, certificate, chain, errors);
        return new HttpClient(handler) { BaseAddress = server, Timeout = timeout };
    }

    public static bool Valid(X509Certificate2Collection roots, X509Certificate? certificate, X509Chain? presented, SslPolicyErrors errors)
    {
        if (certificate == null)
            return false;
        // Only «the chain does not end in an authority Windows trusts» is replaced by the check against our own
        // authority; a wrong name or a missing certificate stays an error.
        if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
            return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (presented != null)
            foreach (var element in presented.ChainElements)
                chain.ChainPolicy.ExtraStore.Add(element.Certificate);
        using var leaf = new X509Certificate2(certificate);
        return chain.Build(leaf);
    }
}
