using System.Collections.Concurrent;
using System.Management;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

if (args.Length == 2 && args[0] == "--inspect-file")
{
    Console.WriteLine(ContentInspection.Inspect(args[1]).ToJsonString());
    return;
}

// Screen recording under an order of special control: the agent starts this mode of itself inside a user session.
if (args.Length == 2 && args[0] == "--capture-session" && int.TryParse(args[1], out int agentProcess))
{
    Environment.ExitCode = CaptureSession.Run(agentProcess);
    return;
}

// Self-protection (ТЗ 2.1, SP-01, AG-08): stopping or removing the agent needs the uninstall password of the DLP
// administrator, or a permission given for this computer from the console. uninstall.ps1 calls --stop before it
// removes the service; a refused attempt is reported to the server as a tamper event.
if (args.Length >= 1 && (args[0] == "--stop" || args[0] == "--unlock"))
{
    var protectionRoot =
        Environment.GetEnvironmentVariable("DLP_AGENT_DATA")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UniversityDlp");
    Protection.Load(protectionRoot);
    string? password = args.Length >= 2 ? args[1] : null;
    bool allowed =
        Protection.UninstallAllowed(DateTimeOffset.UtcNow)
        || !Protection.PasswordRequired // no password set and no permission: fall back to the normal admin right
        || (password != null && Protection.CheckPassword(password));
    if (allowed)
    {
        if (args[0] == "--stop")
        {
            using var stop = System.Diagnostics.Process.Start(
                new System.Diagnostics.ProcessStartInfo("sc.exe", "stop " + Protection.ServiceName) { UseShellExecute = false }
            );
            stop?.WaitForExit(15000);
        }
        Console.WriteLine("AUTHORIZED");
        return;
    }
    // A wrong or missing password, with no console permission: report it, urgently, before refusing.
    try
    {
        var denyQueue = new DurableQueue(Path.Combine(protectionRoot, "queue.db"));
        denyQueue.Add(
            args[0] == "--stop" ? "agent.tamper.uninstall_denied" : "agent.tamper.unlock_denied",
            new { reason = password == null ? "no_password" : "wrong_password", by = Environment.UserName },
            3
        );
    }
    catch (Exception ex) when (ex is IOException or Microsoft.Data.Sqlite.SqliteException or System.Security.Cryptography.CryptographicException) { }
    Console.Error.WriteLine("DENIED: " + Texts.Say("Остановить или удалить агент можно только с паролем администратора DLP или по разрешению из консоли."));
    Environment.ExitCode = 1;
    return;
}

// Only the reading of files (formats, archives, detectors): quicker than the whole self-test.
if (args.Contains("--self-test-content"))
{
    var folder = Path.Combine(Path.GetTempPath(), "dlp-agent-content-" + Guid.NewGuid());
    Directory.CreateDirectory(folder);
    try
    {
        Console.WriteLine(
            "PASS: " + await ArchiveSelfTest.Run(folder) + "; " + await DiscoverySelfTest.Run(folder) + "; " + await OcrSelfTest.Run(folder) + "; " + Protection.SelfTest(folder)
        );
    }
    finally
    {
        Directory.Delete(folder, true);
    }
    return;
}

// Visible, ordinarily administered Windows service. Observation only; never claims blocking.
if (args.Contains("--self-test"))
{
    var folder = Path.Combine(Path.GetTempPath(), "dlp-agent-test-" + Guid.NewGuid());
    Directory.CreateDirectory(folder);
    try
    {
        var q = new DurableQueue(Path.Combine(folder, "queue.db"), 3);
        for (int n = 0; n < 5; n++)
            q.Add("file.created", new { path = "test.txt" });
        if (q.Read(100).Count != 3 || q.Dropped != 2)
            throw new Exception("Queue bound failed");
        var batch = q.Read(100);
        var reloaded = new DurableQueue(Path.Combine(folder, "queue.db"), 3);
        if (reloaded.Read(100).Count != 3)
            throw new Exception("Queue persistence failed");
        reloaded.Ack(batch.Select(e => e.event_id));
        if (reloaded.Read(100).Count != 0)
            throw new Exception("Queue ACK failed");
        var secret = Encoding.UTF8.GetBytes("test-secret");
        var encrypted = ProtectedData.Protect(secret, null, DataProtectionScope.CurrentUser);
        if (!ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser).SequenceEqual(secret))
            throw new Exception("DPAPI failed");
        var sample = Path.Combine(folder, "sample.txt");
        File.WriteAllText(sample, "конфиденциально; password=synthetic123");
        var inspected = await ContentInspection.InspectIsolated(sample, CancellationToken.None);
        if (
            inspected.GetProperty("status").GetString() != "inspected"
            || ContentInspection.Classify(inspected.GetProperty("text").GetString()!).Count < 2
        )
            throw new Exception("Content inspection failed");
        await UpdateSelfTest.Run(folder);
        var auditUsb = JsonSerializer.SerializeToElement(new { channel = "usb", mode = "audit" });
        var blockUsb = JsonSerializer.SerializeToElement(new { channel = "usb", mode = "block" });
        if (PolicyFeedback.Status(auditUsb, "conflict") != "failed" || PolicyFeedback.Status(auditUsb, "restore_required") != "failed")
            throw new Exception("USB rollback failure was hidden by Audit feedback");
        if (
            PolicyFeedback.Status(blockUsb, "configured_pending_test") != "configured_pending_test"
            || PolicyFeedback.Status(blockUsb, "unsupported") != "unsupported"
        )
            throw new Exception("USB configuration was misreported");
        // Block on a removable medium: the rule is decided as the server decides it, the file goes into quarantine.
        {
            var iinRule = JsonSerializer.SerializeToElement(
                new
                {
                    id = "p1",
                    name = "ИИН",
                    version = 1,
                    channel = "file",
                    mode = "block",
                    location = "untrusted_removable",
                    condition = "classifier",
                    value = "kz_iin",
                    minimum_matches = 2,
                    exceptions = new[] { "allowed-folder" },
                    trusted_serials = new[] { "TRUSTED-1" },
                }
            );
            var two = new Dictionary<string, int> { ["kz_iin"] = 2 };
            if (
                !RemovableBlock.Matches(iinRule, @"E:\a.pdf", "STICK-1", two, "x")
                || !RemovableBlock.Matches(iinRule, @"E:\a.pdf", "", two, "x") // a medium without a serial number is not trusted
                || RemovableBlock.Matches(iinRule, @"E:\a.pdf", "TRUSTED-1", two, "x")
                || RemovableBlock.Matches(iinRule, @"E:\Allowed-Folder\a.pdf", "STICK-1", two, "x")
                || RemovableBlock.Matches(iinRule, @"E:\a.pdf", "STICK-1", new Dictionary<string, int> { ["kz_iin"] = 1 }, "x")
                || RemovableBlock.Matches(iinRule, @"E:\a.pdf", "STICK-1", null, null)
                || !RemovableBlock.NeedsContent(iinRule)
                || PolicyFeedback.Status(iinRule, "audit") != "quarantine"
            )
                throw new Exception("Removable block: the classifier rule was decided wrongly");
            var auditRule = JsonSerializer.SerializeToElement(
                new { channel = "file", mode = "audit", location = "removable", condition = "any", value = "" }
            );
            var anywhere = JsonSerializer.SerializeToElement(new { channel = "file", mode = "block", location = "any", condition = "any", value = "" });
            var byExtension = JsonSerializer.SerializeToElement(
                new { channel = "file", mode = "block", location = "removable", condition = "extension", value = "pdf, .DOCX" }
            );
            var byKeyword = JsonSerializer.SerializeToElement(
                new { channel = "file", mode = "block", location = "removable", condition = "keyword", value = "секретно, приказ" }
            );
            if (
                RemovableBlock.Matches(auditRule, @"E:\a.pdf", "S", null, null)
                || RemovableBlock.Matches(anywhere, @"E:\a.pdf", "S", null, null)
                || !RemovableBlock.Matches(byExtension, @"E:\Report.PDF", "S", null, null)
                || !RemovableBlock.Matches(byExtension, @"E:\x\y.docx", "S", null, null)
                || RemovableBlock.Matches(byExtension, @"E:\pdf.txt", "S", null, null)
                || RemovableBlock.NeedsContent(byExtension)
                || !RemovableBlock.Matches(byKeyword, @"E:\a.txt", "S", null, "Совершенно СЕКРЕТНО")
                || !RemovableBlock.Matches(byKeyword, @"E:\Приказ 12.txt", "S", null, null)
                || RemovableBlock.Matches(byKeyword, @"E:\a.txt", "S", null, "обычный текст")
            )
                throw new Exception("Removable block: a rule without a classifier was decided wrongly");
            string blockStick = Path.Combine(folder, "blockStick");
            Directory.CreateDirectory(blockStick);
            string taken = Path.Combine(blockStick, "ведомость.txt");
            File.WriteAllText(taken, "synthetic document that must leave the medium");
            string expected = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(taken))).ToLowerInvariant();
            var moved = RemovableBlock.Move(taken, folder, new { test = true });
            string blockKept = Path.Combine(RemovableBlock.Folder(folder), moved.Id + ".bin");
            if (
                moved.Status != "quarantined"
                || File.Exists(taken)
                || moved.Sha256 != expected
                || !File.Exists(blockKept)
                || Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(blockKept))).ToLowerInvariant() != expected
                || !File.ReadAllText(Path.ChangeExtension(blockKept, ".json")).Contains("ведомость.txt")
            )
                throw new Exception("Removable block: the file was not moved into quarantine intact");
            // A file another program holds open stays where it is, nothing is left in quarantine, and the result says so.
            string held = Path.Combine(blockStick, "held.txt");
            File.WriteAllText(held, "still being used");
            using (new FileStream(held, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                var refused = RemovableBlock.Move(held, folder, new { test = true });
                if (refused.Status != "failed" || refused.Reason != "file_in_use" || !File.Exists(held))
                    throw new Exception("Removable block: a file in use was reported as blocked");
            }
            if (Directory.GetFiles(RemovableBlock.Folder(folder), "*.bin").Length != 1)
                throw new Exception("Removable block: a failed move left a copy in quarantine");
            if (RemovableBlock.Move(Path.Combine(blockStick, "missing.txt"), folder, new { }).Status != "failed")
                throw new Exception("Removable block: a missing file was reported as blocked");
            if (RemovableBlock.Purge(folder, TimeSpan.FromDays(30), DateTimeOffset.UtcNow) != 0)
                throw new Exception("Quarantine: a fresh file was purged");
            if (
                RemovableBlock.Purge(folder, TimeSpan.FromDays(30), DateTimeOffset.UtcNow.AddDays(31)) != 1
                || Directory.GetFiles(RemovableBlock.Folder(folder)).Length != 0
            )
                throw new Exception("Quarantine: an expired file was blockKept");
        }
        // Keys of an electronic signature are recognised by their bytes: a real PFX made here, the header BouncyCastle
        // writes for the keys of НУЦ РК, a Java key store, a PEM key; a certificate and a PDF are not keys.
        {
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                "CN=DLP self-test",
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            byte[] pfx = certificate.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12, "self-test");
            byte[] publicOnly = certificate.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Cert);
            byte[] bouncyCastle = [0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x80, 0x24, 0x80, 0x04, 0x82, 0x03, 0xE8];
            if (
                !ContentInspection.KeyContainers(pfx).SequenceEqual(["pkcs12"])
                || !ContentInspection.KeyContainers(bouncyCastle).SequenceEqual(["pkcs12"])
                || !ContentInspection.KeyContainers(new byte[] { 0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2 }).SequenceEqual(["jks"])
                || !ContentInspection.KeyContainers(Encoding.ASCII.GetBytes("-----BEGIN ENCRYPTED PRIVATE KEY----- MIIF")).SequenceEqual(["pem_private_key"])
                || ContentInspection.KeyContainers(publicOnly).Count != 0
                || ContentInspection.KeyContainers(Encoding.ASCII.GetBytes("%PDF-1.7 ordinary document")).Count != 0
                || ContentInspection.KeyContainers(ReadOnlySpan<byte>.Empty).Count != 0
            )
                throw new Exception("Key containers were recognised wrongly");
            // Renamed to a picture, the key is still a key, and the parser process says so.
            string disguised = Path.Combine(folder, "отпуск.jpg");
            File.WriteAllBytes(disguised, pfx);
            var seen = await ContentInspection.InspectIsolated(disguised, CancellationToken.None);
            if (seen.GetProperty("status").GetString() != "inspected" || seen.GetProperty("key_containers")[0].GetString() != "pkcs12")
                throw new Exception("A renamed key container was not recognised");
            string ordinary = Path.Combine(folder, "фото.jpg");
            File.WriteAllBytes(ordinary, [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 0x4A, 0x46, 0x49, 0x46]);
            var plainPicture = await ContentInspection.InspectIsolated(ordinary, CancellationToken.None);
            if (plainPicture.GetProperty("status").GetString() == "inspected" || plainPicture.GetProperty("key_containers").GetArrayLength() != 0)
                throw new Exception("An ordinary picture was reported as inspected");
            var keyRule = JsonSerializer.SerializeToElement(
                new { channel = "file", mode = "block", location = "removable", condition = "classifier", value = ContentInspection.KeyClassifier, minimum_matches = 1 }
            );
            if (!RemovableBlock.Matches(keyRule, @"E:\отпуск.jpg", "S", new Dictionary<string, int> { [ContentInspection.KeyClassifier] = 1 }, ""))
                throw new Exception("The rule on key containers did not match");
        }
        // The server is trusted by the certificate authority of the installation, and by that one only.
        {
            var since = DateTimeOffset.UtcNow.AddDays(-1);
            X509Certificate2 Authority(string name, ECDsa key)
            {
                var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
                return request.CreateSelfSigned(since, since.AddDays(30));
            }
            using var ownKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var own = Authority("DLP self-test authority", ownKey);
            using var other = Authority("Somebody else", otherKey);
            using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var serverRequest = new CertificateRequest("CN=dlp.test", serverKey, HashAlgorithmName.SHA256);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("dlp.test");
            serverRequest.CertificateExtensions.Add(names.Build());
            using var serverCertificate = serverRequest.Create(own, since, since.AddDays(20), [1, 2, 3, 4, 5, 6, 7, 8]);
            var trusted = new X509Certificate2Collection(own);
            var foreign = new X509Certificate2Collection(other);
            const System.Net.Security.SslPolicyErrors chainOnly = System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors;
            if (
                !ServerTrust.Valid(trusted, serverCertificate, null, chainOnly)
                || ServerTrust.Valid(foreign, serverCertificate, null, chainOnly)
                || ServerTrust.Valid(trusted, serverCertificate, null, chainOnly | System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch)
                || ServerTrust.Valid(trusted, null, null, chainOnly)
                || ServerTrust.Valid(trusted, other, null, chainOnly)
            )
                throw new Exception("Server trust: the certificate authority of the installation was not the only one believed");
        }
        // Files sent through a browser: card numbers are recognised, a rule of the channel «web» is decided like on the
        // server, and the gate answers an extension only — never a web page.
        {
            if (
                ContentInspection.Counts("Карта 4111 1111 1111 1111 и 5555-5555-5555-4444; не карта: 1234 5678 9012 3456, 41111111111111112").GetValueOrDefault("payment_card") != 2
                || !ContentInspection.ValidCard("4111111111111111")
                || ContentInspection.ValidCard("4111111111111112")
                || ContentInspection.ValidCard("9999999999999995")
            )
                throw new Exception("Payment card numbers were recognised wrongly");
            var webRule = JsonSerializer.SerializeToElement(
                new
                {
                    id = "w1",
                    name = "ИИН в браузере",
                    version = 1,
                    channel = "web",
                    mode = "block",
                    condition = "classifier",
                    value = "kz_iin",
                    minimum_matches = 1,
                    exceptions = new[] { "portal.kaztbu" },
                }
            );
            var fileRule = JsonSerializer.SerializeToElement(new { channel = "file", mode = "block", location = "removable", condition = "any", value = "" });
            var oneIin = new Dictionary<string, int> { ["kz_iin"] = 1 };
            if (
                !BrowserGate.Matches(webRule, "a.pdf", "web.whatsapp.com", oneIin, "")
                || BrowserGate.Matches(webRule, "a.pdf", "portal.kaztbu.edu.kz", oneIin, "")
                || BrowserGate.Matches(webRule, "a.pdf", "web.whatsapp.com", new Dictionary<string, int>(), "")
                || BrowserGate.Matches(fileRule, "a.pdf", "web.whatsapp.com", oneIin, "")
                || PolicyFeedback.Status(webRule, "audit", true) != "browser"
                || PolicyFeedback.Status(webRule, "audit", false) != "no_browser_extension"
            )
                throw new Exception("Browser gate: a rule of the channel web was decided wrongly");
            var seenUploads = new List<string>();
            var gate = new BrowserGate(0, folder, () => [webRule], (type, _, _) => { lock (seenUploads) seenUploads.Add(type); });
            using var gateStop = new CancellationTokenSource();
            _ = gate.Run(gateStop.Token);
            using var browserClient = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{gate.Port}") };
            async Task<(int Status, JsonElement Body)> Post(string path, string? origin, string text, string name)
            {
                var message = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes(text)) };
                if (origin != null)
                    message.Headers.TryAddWithoutValidation("Origin", origin);
                message.Headers.TryAddWithoutValidation("X-DLP-Name", Uri.EscapeDataString(name));
                message.Headers.TryAddWithoutValidation("X-DLP-Site", "web.whatsapp.com");
                message.Headers.TryAddWithoutValidation("X-DLP-How", "picker");
                var reply = await browserClient.SendAsync(message);
                return ((int)reply.StatusCode, JsonSerializer.Deserialize<JsonElement>(await reply.Content.ReadAsStringAsync()));
            }
            const string extensionOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
            if (
                (await Post("/v1/inspect", "https://evil.example", "ИИН 900515300018", "a.txt")).Status != 403
                || (await Post("/v1/inspect", null, "ИИН 900515300018", "a.txt")).Status != 403
                || gate.ExtensionPresent
            )
                throw new Exception("Browser gate answered somebody who is not an extension");
            var greeting = await Post("/v1/hello", extensionOrigin, "", "");
            if (greeting.Status != 200 || !greeting.Body.GetProperty("inspect").GetBoolean() || !gate.ExtensionPresent)
                throw new Exception("Browser gate did not greet the extension");
            var refusedUpload = await Post("/v1/inspect", extensionOrigin, "Ведомость. Студент, ИИН 900515300018", "ведомость.txt");
            var cleanUpload = await Post("/v1/inspect", extensionOrigin, "Обычная заметка без данных", "заметка.txt");
            if (
                refusedUpload.Status != 200
                || refusedUpload.Body.GetProperty("allowed").GetBoolean()
                || !refusedUpload.Body.GetProperty("message").GetString()!.Contains("ведомость.txt")
                || !refusedUpload.Body.GetProperty("message").GetString()!.Contains("ИИН")
                || !cleanUpload.Body.GetProperty("allowed").GetBoolean()
                || seenUploads.Count != 1
                || seenUploads[0] != "web.upload"
            )
                throw new Exception("Browser gate: the file with an IIN was not refused, or the clean one was");
            // Letters from web mail: decided by their content only; an exception spares a letter only when it spares
            // every recipient.
            var anyRule = JsonSerializer.SerializeToElement(new { id = "w2", name = "Учёт", version = 1, channel = "web", mode = "audit", condition = "any", value = "" });
            var insideRule = JsonSerializer.SerializeToElement(
                new { id = "w3", name = "ИИН наружу", version = 1, channel = "web", mode = "block", condition = "classifier", value = "kz_iin", minimum_matches = 1, exceptions = new[] { "@kaztbu.edu.kz" } }
            );
            string[] outside = ["dean@kaztbu.edu.kz", "someone@gmail.com"];
            string[] inside = ["dean@kaztbu.edu.kz", "hr@kaztbu.edu.kz"];
            if (
                !BrowserGate.Matches(webRule, "", "mail.kaztbu.edu.kz", oneIin, "", outside, letter: true)
                || BrowserGate.Matches(webRule, "", "mail.kaztbu.edu.kz", new Dictionary<string, int>(), "", outside, letter: true)
                || BrowserGate.Matches(anyRule, "", "mail.kaztbu.edu.kz", oneIin, "", outside, letter: true)
                || !BrowserGate.Matches(anyRule, "a.pdf", "mail.kaztbu.edu.kz", oneIin, "")
                || !BrowserGate.Matches(insideRule, "", "mail.kaztbu.edu.kz", oneIin, "", outside, letter: true)
                || BrowserGate.Matches(insideRule, "", "mail.kaztbu.edu.kz", oneIin, "", inside, letter: true)
            )
                throw new Exception("Browser gate: a rule was decided wrongly for a letter");
            async Task<(int Status, JsonElement Body)> PostLetter(object letter)
            {
                var message = new HttpRequestMessage(HttpMethod.Post, "/v1/message") { Content = new StringContent(JsonSerializer.Serialize(letter), Encoding.UTF8, "application/json") };
                message.Headers.TryAddWithoutValidation("Origin", extensionOrigin);
                var reply = await browserClient.SendAsync(message);
                return ((int)reply.StatusCode, JsonSerializer.Deserialize<JsonElement>(await reply.Content.ReadAsStringAsync()));
            }
            if (!greeting.Body.TryGetProperty("letters", out var letters) || !letters.GetBoolean())
                throw new Exception("Browser gate did not say it decides letters");
            var refusedLetter = await PostLetter(
                new { subject = "Список", text = "Добрый день.\nСтудент Сейткали Алия\nИИН\n900515300018", html_text = "", quoted_text = "", recipients = new[] { "Someone@Gmail.com" }, site = "mail.kaztbu.edu.kz" }
            );
            var forwardedLetter = await PostLetter(
                new { subject = "Fwd: заявление", text = "Пересылаю.", html_text = "", quoted_text = "ИИН 900515300018", recipients = new[] { "someone@gmail.com" }, site = "mail.kaztbu.edu.kz" }
            );
            var cleanLetter = await PostLetter(
                new { subject = "Встреча", text = "Встречаемся в 15:00 в аудитории 305.", html_text = "<p>Встречаемся в 15:00</p>", quoted_text = "", recipients = new[] { "someone@gmail.com" }, site = "mail.kaztbu.edu.kz" }
            );
            var notALetter = await PostLetter(new[] { 1, 2 });
            if (
                refusedLetter.Status != 200
                || refusedLetter.Body.GetProperty("allowed").GetBoolean()
                || !refusedLetter.Body.GetProperty("message").GetString()!.Contains("Письмо «Список»")
                || !refusedLetter.Body.GetProperty("message").GetString()!.Contains("ИИН")
                || forwardedLetter.Body.GetProperty("allowed").GetBoolean()
                || !cleanLetter.Body.GetProperty("allowed").GetBoolean()
                || notALetter.Status != 400
                || seenUploads.Count != 3
                || seenUploads[1] != "web.message"
            )
                throw new Exception("Browser gate: the letter with an IIN was not refused, or the clean one was");
            if (Directory.Exists(Path.Combine(folder, "browser")) && Directory.GetFiles(Path.Combine(folder, "browser")).Length != 0)
                throw new Exception("Browser gate kept a file after the inspection");
            gateStop.Cancel();
        }
        // Removable media closed by default: who is refused, and until when an allowed medium stays allowed.
        {
            var mediaNow = DateTimeOffset.UtcNow;
            var openUntil = mediaNow.AddHours(2);
            var closedRule = JsonSerializer.SerializeToElement(
                new
                {
                    channel = "usb",
                    mode = "block",
                    condition = "untrusted",
                    exceptions = new[] { "LAB-EXEMPT" },
                    trusted_media = new object[]
                    {
                        new { serial = "ALLOWED-1", expires_at = openUntil.ToString("o") },
                        new { serial = "EXPIRED-1", expires_at = mediaNow.AddMinutes(-1).ToString("o") },
                    },
                }
            );
            var alertRule = JsonSerializer.SerializeToElement(new { channel = "usb", mode = "alert", condition = "untrusted" });
            if (
                !MediaLock.Denies(closedRule)
                || MediaLock.Denies(alertRule)
                || MediaLock.Denies(blockUsb)
                || !MediaLock.Refused([closedRule], "STRANGER", @"E:\", mediaNow, out _)
                || !MediaLock.Refused([closedRule], "", @"E:\", mediaNow, out _)
                || !MediaLock.Refused([closedRule], "EXPIRED-1", @"E:\", mediaNow, out _)
                || MediaLock.Refused([closedRule], "ALLOWED-1", @"E:\", mediaNow, out var allowedTill)
                || allowedTill == null
                || Math.Abs((allowedTill.Value - openUntil).TotalSeconds) > 1
                || MediaLock.Refused([closedRule], "LAB-EXEMPT-7", @"E:\", mediaNow, out _)
                || MediaLock.Refused([alertRule], "STRANGER", @"E:\", mediaNow, out _)
                || !MediaLock.Refused([closedRule], "ALLOWED-1", @"E:\", openUntil.AddMinutes(1), out _)
                || PolicyFeedback.Status(closedRule, "unsupported") != "eject"
                || MediaLock.Eject(@"USBSTOR\DISK&VEN_NONE&PROD_NONE&REV_0\000000000000&0") != "unknown_device"
            )
                throw new Exception("Media lock: a medium was refused or allowed wrongly");
        }
        string? priorEnforcement = Environment.GetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED");
        try
        {
            Environment.SetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED", "false");
            File.WriteAllText(Path.Combine(folder, "usb-policy-original.bin"), "synthetic pending restore marker");
            if (UsbControl.Apply([], folder) != "restore_required")
                throw new Exception("Pending restore was hidden when enforcement was disabled");
        }
        finally
        {
            Environment.SetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED", priorEnforcement);
        }
        // Overflow policy: routine file noise is dropped before USB observations and agent errors.
        var ranked = new DurableQueue(Path.Combine(folder, "ranked.db"), 3);
        ranked.Add("usb.volume_connected", new { serial = "S1" });
        ranked.Add("file.created", new { path = "a" });
        ranked.Add("file.created", new { path = "b" });
        ranked.Add("agent.queue_overflow", new { dropped_total = 1 });
        ranked.Add("agent.watcher_error", new { reason = "x" });
        ranked.Add("file.modified", new { path = "c" });
        var kept = ranked.Read(100).Select(e => e.event_type).ToArray();
        if (!kept.SequenceEqual(new[] { "usb.volume_connected", "agent.queue_overflow", "agent.watcher_error" }) || ranked.Dropped != 3)
            throw new Exception("Queue priority policy failed: " + string.Join(",", kept));
        // A queue file written by agent 0.2.1 (no priority column) is upgraded in place.
        string legacy = Path.Combine(folder, "legacy.db");
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = legacy }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText =
                "CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,payload BLOB NOT NULL); CREATE TABLE counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL); INSERT INTO counters VALUES('dropped',0);";
            cmd.ExecuteNonQuery();
        }
        var upgraded = new DurableQueue(legacy, 3) { UserProvider = () => "DOMAIN\\tester" };
        upgraded.Add("file.created", new { path = "legacy" });
        if (upgraded.Read(10).Single().username != "DOMAIN\\tester")
            throw new Exception("Legacy queue upgrade or session user attribution failed");
        // One report and one inspection per burst of change notifications.
        var debounce = new ChangeDebouncer(2000);
        if (
            !debounce.ShouldReport("file.created", "f", 1000)
            || debounce.ShouldReport("file.modified", "f", 1100)
            || debounce.ShouldReport("file.modified", "f", 2900)
            || !debounce.ShouldReport("file.modified", "f", 5000)
        )
            throw new Exception("Change debounce failed");
        if (!debounce.TryBeginInspection("f") || debounce.TryBeginInspection("F") || debounce.QuietFor("f", 5400) != 400)
            throw new Exception("Inspection coalescing failed");
        debounce.EndInspection("f");
        debounce.Forget(60000, 100000);
        if (debounce.QuietFor("f", 100000) != long.MaxValue)
            throw new Exception("Debounce state was not pruned");
        string? priorNotices = Environment.GetEnvironmentVariable("DLP_USER_NOTICES_ENABLED");
        try
        {
            Environment.SetEnvironmentVariable("DLP_USER_NOTICES_ENABLED", null);
            if (UserNotice.Show("t", "must stay hidden"))
                throw new Exception("User notice shown without local opt-in");
        }
        finally
        {
            Environment.SetEnvironmentVariable("DLP_USER_NOTICES_ENABLED", priorNotices);
        }
        if (UserNotice.Clip(new string('x', 900), 500).Length != 500)
            throw new Exception("Notice text is not bounded");
        // Files written to a removable volume: baseline is silent, a copy is reported once after it settles.
        string stick = Path.Combine(folder, "stick");
        Directory.CreateDirectory(Path.Combine(stick, "docs"));
        File.WriteAllText(Path.Combine(stick, "already-there.txt"), "old");
        var scanner = new RemovableVolumeScanner(stick + "\\");
        if (scanner.Scan().Count != 0)
            throw new Exception("Baseline scan reported existing files");
        string copied = Path.Combine(stick, "docs", "copied.txt");
        File.WriteAllText(copied, "part");
        if (scanner.Scan().Count != 0)
            throw new Exception("Unsettled file was reported");
        File.WriteAllText(copied, "part and the rest");
        if (scanner.Scan().Count != 0)
            throw new Exception("File still being written was reported");
        var settled = scanner.Scan();
        if (settled.Count != 1 || settled[0].Operation != "created" || settled[0].Path != copied || settled[0].Size != 17)
            throw new Exception("Settled copy was not reported exactly once");
        if (scanner.Scan().Count != 0)
            throw new Exception("Unchanged file was reported again");
        File.AppendAllText(Path.Combine(stick, "already-there.txt"), " plus");
        scanner.Scan();
        var edited = scanner.Scan();
        if (edited.Count != 1 || edited[0].Operation != "modified")
            throw new Exception("Modification of an existing file was not reported");
        var limited = new RemovableVolumeScanner(stick + "\\", maxEntries: 1);
        limited.Scan();
        File.WriteAllText(Path.Combine(stick, "beyond-limit.txt"), "x");
        limited.Scan();
        if (!limited.Truncated || limited.Scan().Any(c => c.Operation == "created"))
            throw new Exception("Partial listing invented a created file or hid the limit");
        Directory.Delete(stick, true);
        if (scanner.Scan().Count != 0)
            throw new Exception("Unplugged volume produced events");
        // Removable-storage policy values, exercised in a per-user sandbox key (never the real policy location).
        string sandbox = @"Software\UniversityDlpSelfTest\" + Guid.NewGuid();
        string usbState = Path.Combine(folder, "usb");
        Directory.CreateDirectory(usbState);
        JsonElement[] Rule(string mode, string action) =>
            [
                JsonSerializer.SerializeToElement(
                    new
                    {
                        channel = "usb",
                        mode,
                        usb_action = action,
                    }
                ),
            ];
        int? Value(string name)
        {
            using var k = Registry.CurrentUser.OpenSubKey(sandbox);
            return k?.GetValue(name) as int?;
        }
        try
        {
            using (var seed = Registry.CurrentUser.CreateSubKey(sandbox))
                seed.SetValue("Deny_Write", 0, RegistryValueKind.DWord); // a value set earlier by an administrator
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_write"), usbState) != "configured_pending_test"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != null
            )
                throw new Exception("deny_write was not configured");
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_all"), usbState) != "configured_pending_test"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != 1
            )
                throw new Exception("deny_all was not configured");
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_write"), usbState) != "configured_pending_test"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != null
            )
                throw new Exception("Narrowing deny_all to deny_write did not restore Deny_Read");
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("audit", "observe"), usbState) != "audit"
                || Value("Deny_Write") != 0
                || File.Exists(Path.Combine(usbState, "usb-policy-original.bin"))
            )
                throw new Exception("Rollback did not restore the administrator's original value");
            UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_all"), usbState);
            using (var other = Registry.CurrentUser.OpenSubKey(sandbox, true))
                other!.SetValue("Deny_Read", 0, RegistryValueKind.DWord); // another management plane intervenes
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("audit", "observe"), usbState) != "conflict"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != 0
            )
                throw new Exception("Conflicting value was overwritten on rollback");
            using (var other = Registry.CurrentUser.OpenSubKey(sandbox, true))
                other!.SetValue("Deny_Write", "text");
            if (UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_write"), usbState) != "conflict")
                throw new Exception("Foreign value type was not treated as a conflict");
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\UniversityDlpSelfTest", false);
        }
        string screenCapture = await WatchSelfTest.Run(folder);
        string pictures = await OcrSelfTest.Run(folder);
        string archives = await ArchiveSelfTest.Run(folder) + "; " + await DiscoverySelfTest.Run(folder);
        string protection = Protection.SelfTest(folder);
        Console.WriteLine(
            "PASS: durable queue, ACK, DPAPI, bounded parser/classification, signed update staging/tamper rejection, truthful USB rollback feedback, priority overflow, legacy queue upgrade, change debounce, opt-in user notices, removable-volume write detection and removable-storage policy apply/narrow/rollback/conflict in a sandbox key; block on removable media: rule decision (classifier, extension, keyword, trusted medium, exceptions), quarantine move with hash check, file in use left in place, retention purge; keys of an electronic signature recognised by their bytes (real PFX, BouncyCastle header, JKS, PEM) even when renamed; server trusted only by the certificate authority of the installation (foreign authority, wrong name refused); files sent through a browser: card numbers, rule of the channel web, gate answering extensions only, file with an IIN refused over the loopback gate, a letter from web mail decided by its content and recipients (IIN to outside refused, the same letter to the university kept, a clean letter passed); removable media closed by default: unknown, expired and nameless media refused, an allowed one kept until its time; special control: order matching by user, offline expiry and 409 pause, exclusions, CPU throttle, encrypted spool with size/age limits, abandoned-recording journal entry, recordings/watch-activity requests against a loopback stub (200/409/422/500); live control: protected request and pictures, a file in use on one side never stops the other, nothing left after the viewing; server sessions: scope matching, session-id persistence across restart, refusal pause, kind-tagged spool survives restart, login-before-frame delivery gating, session-frames/session-activity/sessions request shapes with refused handling against a loopback stub, "
                + screenCapture
                + "; "
                + pictures
                + "; "
                + archives
                + "; "
                + protection
        );
    }
    finally
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(folder, true);
    }
    return;
}
if (args.Contains("--test-notice"))
{
    // Administrator check on a workstation: shows one short notice in the active console session.
    Environment.SetEnvironmentVariable("DLP_USER_NOTICES_ENABLED", "true");
    bool shown = UserNotice.Show("University DLP", Texts.Say("Проверка уведомлений агента. Это сообщение закроется автоматически."), 4);
    Console.WriteLine(
        shown ? "PASS: notice sent to the active console session" : "FAIL: no active console session or the message API refused the request"
    );
    Environment.ExitCode = shown ? 0 : 1;
    return;
}
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "University DLP Agent");
builder.Services.AddHostedService<AgentWorker>();
await builder.Build().RunAsync();

record AgentIdentity(string endpoint_id, string agent_token);

record Telemetry(string event_id, string event_type, string occurred_at, string username, JsonElement details);

sealed class DurableQueue
{
    readonly string connectionString;
    readonly int limit;
    readonly object gate = new();
    public long Dropped { get; private set; }

    /// <summary>User of the interactive session at the time of the event. The watcher APIs do not identify the
    /// initiating process, so this is the logged-on user, never the service account and never a proven actor.</summary>
    public Func<string>? UserProvider { get; set; }

    public DurableQueue(string path, int maxEvents = 10000)
    {
        connectionString = new SqliteConnectionStringBuilder { DataSource = path }.ToString();
        limit = maxEvents;
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText =
            "PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,payload BLOB NOT NULL,priority INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL); INSERT OR IGNORE INTO counters VALUES('dropped',0);";
        cmd.ExecuteNonQuery();
        // Queue files created by agent 0.2.1 have no priority column.
        cmd.CommandText = "SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='priority'";
        if (Convert.ToInt64(cmd.ExecuteScalar()) == 0)
        {
            cmd.CommandText = "ALTER TABLE events ADD COLUMN priority INTEGER NOT NULL DEFAULT 0";
            cmd.ExecuteNonQuery();
        }
        cmd.CommandText = "SELECT value FROM counters WHERE name='dropped'";
        Dropped = Convert.ToInt64(cmd.ExecuteScalar());
    }

    SqliteConnection Open()
    {
        var c = new SqliteConnection(connectionString);
        c.Open();
        return c;
    }

    /// <summary>2: agent errors and USB observations; 1: content inspection results; 0: routine file notifications.</summary>
    public static int DefaultPriority(string type) =>
        type.StartsWith("agent.") || type.StartsWith("usb.") ? 2
        : type.StartsWith("file.inspect") ? 1
        : 0;

    public void Add(string type, object details, int? priority = null)
    {
        lock (gate)
        {
            var e = new Telemetry(
                Guid.NewGuid().ToString(),
                type,
                DateTimeOffset.UtcNow.ToString("O"),
                UserProvider?.Invoke() ?? "",
                JsonSerializer.SerializeToElement(details)
            );
            int rank = priority ?? DefaultPriority(type);
            var bytes = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(e), null, DataProtectionScope.LocalMachine);
            using var c = Open();
            using var t = c.BeginTransaction();
            using var cmd = c.CreateCommand();
            cmd.Transaction = t;
            cmd.CommandText = "SELECT COUNT(*) FROM events";
            var count = Convert.ToInt64(cmd.ExecuteScalar());
            if (count >= limit)
            {
                // Documented overflow policy: the oldest event of the lowest priority goes first. A new event that
                // ranks below everything already queued is the one that is dropped. Every drop is counted.
                cmd.CommandText = "SELECT MIN(priority) FROM events";
                bool dropIncoming = Convert.ToInt32(cmd.ExecuteScalar()) > rank;
                cmd.CommandText =
                    (dropIncoming ? "" : "DELETE FROM events WHERE seq=(SELECT seq FROM events ORDER BY priority ASC, seq ASC LIMIT 1); ")
                    + "UPDATE counters SET value=value+1 WHERE name='dropped';";
                cmd.ExecuteNonQuery();
                Dropped++;
                if (dropIncoming)
                {
                    t.Commit();
                    return;
                }
            }
            cmd.CommandText = "INSERT INTO events(id,payload,priority) VALUES($id,$payload,$priority)";
            cmd.Parameters.AddWithValue("$id", e.event_id);
            cmd.Parameters.AddWithValue("$payload", bytes);
            cmd.Parameters.AddWithValue("$priority", rank);
            cmd.ExecuteNonQuery();
            t.Commit();
        }
    }

    public List<Telemetry> Read(int count)
    {
        lock (gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT payload FROM events ORDER BY seq LIMIT $count";
            cmd.Parameters.AddWithValue("$count", count);
            using var reader = cmd.ExecuteReader();
            var result = new List<Telemetry>();
            while (reader.Read())
                result.Add(
                    JsonSerializer.Deserialize<Telemetry>(
                        ProtectedData.Unprotect((byte[])reader[0], null, DataProtectionScope.LocalMachine)
                    )!
                );
            return result;
        }
    }

    public void Ack(IEnumerable<string> ids)
    {
        lock (gate)
        {
            using var c = Open();
            using var t = c.BeginTransaction();
            foreach (var id in ids)
            {
                using var cmd = c.CreateCommand();
                cmd.Transaction = t;
                cmd.CommandText = "DELETE FROM events WHERE id=$id";
                cmd.Parameters.AddWithValue("$id", id);
                cmd.ExecuteNonQuery();
            }
            t.Commit();
        }
    }
}

/// <summary>What a failed exchange with the server is logged as: enough to tell a refused connection, a TLS problem or an HTTP status apart.</summary>
static class Failure
{
    public static string Describe(Exception ex) =>
        ex switch
        {
            InvalidOperationException => ex.Message,
            HttpRequestException http when http.InnerException is { } inner => $"{http.Message} ({inner.GetType().Name}: {inner.Message})",
            HttpRequestException http => http.Message,
            _ => ex.GetType().Name,
        };
}

sealed class AgentWorker : BackgroundService
{
    readonly ILogger<AgentWorker> log;
    readonly List<FileSystemWatcher> watchers = [];
    ManagementEventWatcher? usb;

    public AgentWorker(ILogger<AgentWorker> logger)
    {
        log = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string agentVersion = typeof(AgentWorker).Assembly.GetName().Version?.ToString(3) ?? "unknown";
        var root =
            Environment.GetEnvironmentVariable("DLP_AGENT_DATA")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UniversityDlp");
        Directory.CreateDirectory(root);
        var server = Environment.GetEnvironmentVariable("DLP_SERVER_URL") ?? throw new InvalidOperationException("Set DLP_SERVER_URL");
        var uri = new Uri(server);
        if (uri.Scheme != "https" && !(uri.IsLoopback && uri.Scheme == "http"))
            throw new InvalidOperationException("HTTPS required for non-loopback server");
        using var client = ServerTrust.Client(uri, TimeSpan.FromSeconds(30));
        var queue = new DurableQueue(Path.Combine(root, "queue.db"));
        var pollSeconds = int.TryParse(Environment.GetEnvironmentVariable("DLP_POLL_SECONDS"), out var poll)
            ? Math.Clamp(poll, 5, 300)
            : 60;
        var identityPath = Path.Combine(root, "identity.bin");
        var pendingPath = Path.Combine(root, "pending-enrollment.bin");
        var policyPath = Path.Combine(root, "policy.bin");
        AgentCertificate.Load(root);
        // Reference documents and exports of exact data the policies name (hashes only), kept for a start without the server.
        var contentSetsPath = Path.Combine(root, "content-sets.bin");
        ContentSets.Load(contentSetsPath);
        // Search for protected data at rest: tasks come with the policies, scans run in the background (DS-01 … DS-03).
        var discovery = new DiscoveryRunner(new DiscoveryScanner(root), client, (type, details) => queue.Add(type, details));
        var discoveryTask = Task.Run(() => discovery.Loop(stoppingToken), stoppingToken);
        string sessionUser = InteractiveUser();
        queue.UserProvider = () => sessionUser;
        var debouncer = new ChangeDebouncer();
        // Removable volumes attached right now: a scanner for written files plus what is known about the medium.
        var removable = new ConcurrentDictionary<string, (RemovableVolumeScanner Scanner, Dictionary<string, object> Device)>(
            StringComparer.OrdinalIgnoreCase
        );
        void TrackVolume(string volume, Dictionary<string, object> device)
        {
            string key = volume.TrimEnd('\\') + "\\";
            removable[key] = (new RemovableVolumeScanner(key), device);
        }
        (RemovableVolumeScanner Scanner, Dictionary<string, object> Device)? VolumeOf(string path)
        {
            foreach (var item in removable)
                if (path.StartsWith(item.Key, StringComparison.OrdinalIgnoreCase))
                    return item.Value;
            return null;
        }
        static void AddMedium(Dictionary<string, object?> details, Dictionary<string, object> device)
        {
            details["removable"] = true;
            foreach (string name in new[] { "serial", "model", "pnp_device_id", "transport", "lab_volume" })
                if (device.TryGetValue(name, out var value))
                    details[name] = value;
        }
        AgentIdentity? identity = null;
        if (File.Exists(identityPath))
        {
            try
            {
                identity = JsonSerializer.Deserialize<AgentIdentity>(
                    ProtectedData.Unprotect(File.ReadAllBytes(identityPath), null, DataProtectionScope.LocalMachine)
                );
            }
            catch (Exception ex) when (ex is CryptographicException or JsonException)
            {
                log.LogError("Stored agent identity is unreadable; a new enrollment token is required");
            }
        }
        JsonElement[] policies = [];
        if (File.Exists(policyPath))
        {
            try
            {
                policies =
                    JsonSerializer.Deserialize<JsonElement[]>(
                        ProtectedData.Unprotect(File.ReadAllBytes(policyPath), null, DataProtectionScope.LocalMachine)
                    ) ?? [];
            }
            catch (CryptographicException)
            {
                log.LogError("Policy integrity check failed; refusing altered policy cache");
                queue.Add("agent.policy_error", new { reason = "cache_integrity" });
            }
        }
        // Special control (WT-08): the orders are cached like the policies, so they survive a restart and loss of
        // connection, and an order past its term is dropped here without any word from the server.
        var watchState = new WatchState(root, DateTimeOffset.UtcNow);
        // Server logon sessions (7.17): the session policy and the session ids are cached the same way, so
        // recording of an administrator's session continues across a restart and a loss of connection.
        var sessionState = new SessionState(root, DateTimeOffset.UtcNow);
        var watchSpool = new WatchSpool(root);
        bool canWatch = WatchSupervisor.Available;
        // WT-03 / PV: an extra frame at the moment the agent itself sees a policy match or a removable medium,
        // for whichever recording is in force (a special-control order or a server session).
        void WatchFrame(string trigger)
        {
            if (watchState.Orders.Length > 0 || sessionState.Policy != null)
                watchSpool.Signal(trigger);
        }
        // WT-04: while the person of this session is under special control, a copy of every file that leaves by a
        // controlled channel (a removable medium, a site) and the address of every page opened go to the order.
        WatchOrder[] Watching() => WatchOrders.Matching(watchState.Orders, sessionUser, DateTimeOffset.UtcNow);
        void ShadowCopy(string path, string channel, string filename, string destination, bool truncated)
        {
            var orders = Watching();
            if (orders.Length == 0)
                return;
            try
            {
                byte[] content;
                long size;
                using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    size = file.Length;
                    content = new byte[(int)Math.Min(size, WatchSpool.MaxShadowBytes)];
                    file.ReadExactly(content);
                }
                string sha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
                foreach (var order in orders)
                    watchSpool.AddShadow(
                        RecordingRef.OfOrder(order.order_id),
                        new ShadowInfo(
                            Guid.NewGuid().ToString(),
                            DateTimeOffset.UtcNow.ToString("O"),
                            channel,
                            Path.GetFileName(filename),
                            destination,
                            sessionUser,
                            sha,
                            size,
                            truncated || size > content.Length
                        ),
                        content
                    );
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
            {
                queue.Add("watch.shadow_failed", new { channel, reason = ex.GetType().Name });
            }
        }
        string lastVisit = "";
        long lastVisitAt = 0;
        void Visit(string url, string title)
        {
            var orders = Watching();
            if (orders.Length == 0)
                return;
            long tick = Environment.TickCount64;
            if (url == lastVisit && tick - lastVisitAt < 10_000)
                return;
            (lastVisit, lastVisitAt) = (url, tick);
            string host = Uri.TryCreate(url, UriKind.Absolute, out var address) ? address.Host : "";
            string shown = title.Length > 0 ? url + " — " + title : url;
            try
            {
                foreach (var order in orders)
                    watchSpool.AddActivity(
                        RecordingRef.OfOrder(order.order_id),
                        [new ActivityItem(Guid.NewGuid().ToString(), DateTimeOffset.UtcNow.ToString("O"), "url", host, shown.Length > 300 ? shown[..300] : shown)]
                    );
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException) { }
        }
        Action? enforceMedia = null; // set once the rules are known; the volume watcher calls it for a new medium
        bool Observe(string channel) => policies.Any(p => p.GetProperty("channel").GetString() == channel);
        // Files a browser is about to send to a site: the extension asks this gate on the loopback address.
        BrowserGate? browser = null;
        try
        {
            int browserPort = int.TryParse(Environment.GetEnvironmentVariable("DLP_BROWSER_PORT"), out var chosen) ? chosen : BrowserGate.DefaultPort;
            browser = new BrowserGate(browserPort, root, () => policies, (type, details, priority) => queue.Add(type, details, priority))
            {
                Shadow = (path, filename, site, truncated) => ShadowCopy(path, "web", filename, site, truncated),
                Visit = Visit,
            };
            _ = browser.Run(stoppingToken);
        }
        catch (System.Net.Sockets.SocketException)
        {
            log.LogWarning("The port of the browser gate is taken; files sent through browsers are not inspected");
            queue.Add("agent.capability_error", new { channel = "web", reason = "browser_gate_port_busy" });
        }
        static string Serial(Dictionary<string, object> device) => device.TryGetValue("serial", out var serial) ? serial?.ToString() ?? "" : "";
        // Block on a removable medium: the file goes into quarantine on this computer, and the event says what
        // really happened to it («quarantined» or «failed» with the reason).
        void Block(Dictionary<string, object?> details, string path, JsonElement[] matched)
        {
            var by = matched
                .Select(p => new { policy_id = p.GetProperty("id").GetString(), version = p.GetProperty("version").GetInt32() })
                .ToArray();
            var moved = RemovableBlock.Move(
                path,
                root,
                new
                {
                    policies = matched.Select(p => p.GetProperty("name").GetString()).ToArray(),
                    user = sessionUser,
                    serial = details.GetValueOrDefault("serial"),
                }
            );
            details["enforcement_status"] = moved.Status;
            details["enforcement_mechanism"] = "agent.removable.quarantine";
            details["blocked_by"] = by;
            if (moved.Status == "quarantined")
            {
                details["quarantine_id"] = moved.Id;
                details["sha256"] = moved.Sha256;
                // The person is told at once where the file went (shown only where notices were switched on at installation).
                UserNotice.Show(
                    "University DLP",
                    Texts.Say(
                        "Файл «{0}» убран со съёмного носителя по политике «{1}» и сохранён в карантине на этом компьютере. Обратитесь в службу информационной безопасности.",
                        Path.GetFileName(path),
                        matched[0].GetProperty("name").GetString()
                    )
                );
                WatchFrame("policy");
            }
            else
                details["enforcement_reason"] = moved.Reason;
        }
        var inspectionQueue = Channel.CreateBounded<(string type, string path)>(
            new BoundedChannelOptions(200)
            {
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = true,
                SingleWriter = false,
            }
        );
        var approvedRoots = (Environment.GetEnvironmentVariable("DLP_WATCH_DIRECTORIES") ?? "")
            .Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(Path.GetFullPath)
            .ToArray();
        var inspectionTask = Task.Run(
            async () =>
            {
                await foreach (var item in inspectionQueue.Reader.ReadAllAsync(stoppingToken))
                {
                    if (
                        !policies.Any(p =>
                            p.GetProperty("channel").GetString() == "file"
                            && p.TryGetProperty("inspect_content", out var consent)
                            && consent.GetBoolean()
                        )
                    )
                    {
                        debouncer.EndInspection(item.path);
                        continue;
                    }
                    try
                    {
                        // Inspect the settled content once: wait (bounded) until the writer has been quiet for a moment.
                        for (int waited = 0; waited < 20 && debouncer.QuietFor(item.path, Environment.TickCount64) < 700; waited++)
                            await Task.Delay(250, stoppingToken);
                        debouncer.EndInspection(item.path);
                        // Content may be read only inside the directories chosen at installation and on attached removable volumes.
                        if (!ApprovedPath(item.path, approvedRoots.Concat(removable.Keys).ToArray()))
                        {
                            queue.Add(
                                "file.inspection_failed",
                                new
                                {
                                    path = item.path,
                                    inspection_status = "not_inspected",
                                    reason = "outside_scope_or_reparse_point",
                                }
                            );
                            continue;
                        }
                        var result = await ContentInspection.InspectIsolated(item.path, stoppingToken);
                        var status = result.GetProperty("status").GetString();
                        // Counted in the parser over every document of the file (an archive holds many); a key of an
                        // electronic signature is known by the bytes of the file and is among the counts.
                        var counts = ContentInspection.CountsOf(result);
                        var keyContainers = ContentInspection.KeyContainersOf(result);
                        // Reference documents and exports of exact data: the share found and the rows found.
                        if (status == "inspected")
                            ContentSets.Current.AddMatches(result.GetProperty("text").GetString() ?? "", counts);
                        var classifications = counts.Select(c => (object)new { id = c.Key, count = c.Value }).ToList();
                        var ruleMatches = new List<object>();
                        var ruleErrors = new List<string>();
                        if (status == "inspected")
                        {
                            string content = result.GetProperty("text").GetString() ?? "";
                            foreach (
                                var policy in policies.Where(p =>
                                    p.GetProperty("channel").GetString() == "file"
                                    && p.TryGetProperty("inspect_content", out var consent)
                                    && consent.GetBoolean()
                                )
                            )
                            {
                                string condition = policy.GetProperty("condition").GetString() ?? "";
                                string value = policy.GetProperty("value").GetString() ?? "";
                                bool matched = false;
                                if (condition == "keyword")
                                    matched = value
                                        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                        .Any(term => content.Contains(term, StringComparison.OrdinalIgnoreCase));
                                if (condition == "regex")
                                    try
                                    {
                                        matched = System.Text.RegularExpressions.Regex.IsMatch(
                                            content,
                                            value,
                                            System.Text.RegularExpressions.RegexOptions.IgnoreCase,
                                            TimeSpan.FromMilliseconds(30)
                                        );
                                    }
                                    catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
                                    {
                                        ruleErrors.Add("timeout");
                                    }
                                    catch (ArgumentException)
                                    {
                                        ruleErrors.Add("invalid_regex");
                                    }
                                if (matched)
                                    ruleMatches.Add(
                                        new
                                        {
                                            policy_id = policy.GetProperty("id").GetString(),
                                            version = policy.GetProperty("version").GetInt32(),
                                        }
                                    );
                            }
                        }
                        var inspected = new Dictionary<string, object?>
                        {
                            ["path"] = item.path,
                            ["inspection_status"] = ruleErrors.Count > 0 ? "not_inspected" : status,
                            ["classifications"] = classifications,
                            ["key_containers"] = keyContainers,
                            ["local_rule_matches"] = ruleMatches,
                            ["rule_errors"] = ruleErrors,
                            ["enforcement_status"] = "audit",
                            ["reason"] = result.GetProperty("reason").GetString(),
                        };
                        ContentInspection.Describe(result, inspected);
                        if (VolumeOf(item.path) is { } medium)
                        {
                            AddMedium(inspected, medium.Device);
                            if (ruleErrors.Count == 0)
                            {
                                // A file that could not be read (an encrypted archive) is decided by the rules on
                                // «content not inspected»; the other rules need the content.
                                string? content = status == "inspected" ? result.GetProperty("text").GetString() ?? "" : null;
                                string? unread = status == "inspected" ? null : result.GetProperty("reason").GetString() ?? "";
                                var blocking = policies
                                    .Where(p => RemovableBlock.Matches(p, item.path, Serial(medium.Device), counts, content, unread))
                                    .ToArray();
                                if (blocking.Length > 0)
                                    Block(inspected, item.path, blocking);
                            }
                        }
                        queue.Add("file.inspected", inspected, classifications.Count > 0 || ruleMatches.Count > 0 ? 2 : 1);
                        if (ruleMatches.Count > 0)
                            WatchFrame("policy");
                    }
                    catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
                    {
                        debouncer.EndInspection(item.path);
                        queue.Add(
                            "file.inspection_failed",
                            new
                            {
                                path = item.path,
                                inspection_status = "not_inspected",
                                reason = ex.GetType().Name,
                            }
                        );
                    }
                }
            },
            stoppingToken
        );
        var directories = (Environment.GetEnvironmentVariable("DLP_WATCH_DIRECTORIES") ?? "").Split(
            ';',
            StringSplitOptions.RemoveEmptyEntries
        );
        foreach (var directory in directories)
        {
            if (!Directory.Exists(directory))
            {
                log.LogWarning("Configured directory does not exist");
                continue;
            }
            var watcher = new FileSystemWatcher(directory)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            };
            void Emit(string type, string path)
            {
                if (!Observe("file"))
                    return;
                // Writing a file also changes its parent directory; a directory is not a document to report or inspect.
                if (type != "file.deleted" && Directory.Exists(path))
                    return;
                // A save raises several Changed notifications: report the burst once and inspect the file once.
                if (debouncer.ShouldReport(type, path, Environment.TickCount64))
                    queue.Add(
                        type,
                        new
                        {
                            path,
                            inspection_status = "not_inspected",
                            enforcement_status = "audit",
                        }
                    );
                if (type != "file.deleted" && debouncer.TryBeginInspection(path) && !inspectionQueue.Writer.TryWrite((type, path)))
                {
                    debouncer.EndInspection(path);
                    queue.Add("agent.inspection_overflow", new { inspection_status = "not_inspected", reason = "inspection_queue_full" });
                }
            }
            watcher.Created += (_, e) => Emit("file.created", e.FullPath);
            watcher.Changed += (_, e) => Emit("file.modified", e.FullPath);
            watcher.Deleted += (_, e) => Emit("file.deleted", e.FullPath);
            watcher.Renamed += (_, e) =>
            {
                if (Observe("file"))
                    queue.Add(
                        "file.renamed",
                        new
                        {
                            path = e.FullPath,
                            old_path = e.OldFullPath,
                            enforcement_status = "audit",
                        }
                    );
            };
            watcher.Error += (_, _) => queue.Add("agent.watcher_error", new { reason = "filesystem_watcher_overflow" });
            watcher.EnableRaisingEvents = true;
            watchers.Add(watcher);
        }
        try
        {
            var removableVolumes = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable))
            {
                removableVolumes.TryAdd(d.Name.TrimEnd('\\'), 0);
                TrackVolume(d.Name, UsbControl.Inventory(d.Name));
            }
            usb = new ManagementEventWatcher(
                new WqlEventQuery("SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2 OR EventType = 3")
            );
            usb.EventArrived += (_, e) =>
            {
                string driveName = e.NewEvent["DriveName"]?.ToString() ?? "";
                bool connected = Convert.ToInt32(e.NewEvent["EventType"]) == 2;
                if (!connected)
                {
                    removable.TryRemove(driveName.TrimEnd('\\') + "\\", out var detached);
                    if (removableVolumes.TryRemove(driveName.TrimEnd('\\'), out var removed) && Observe("usb"))
                        queue.Add(
                            "usb.volume_removed",
                            new
                            {
                                path = driveName,
                                enforcement_status = "audit",
                                transport = "unknown",
                            }
                        );
                    return;
                }
                var drive = DriveInfo.GetDrives().FirstOrDefault(d => d.Name.TrimEnd('\\') == driveName.TrimEnd('\\'));
                if (drive?.DriveType != DriveType.Removable)
                    return;
                removableVolumes.TryAdd(driveName.TrimEnd('\\'), 0);
                var inventory = UsbControl.Inventory(driveName);
                // Files written to the volume are watched whether or not a USB rule is assigned; a file rule decides.
                TrackVolume(driveName, inventory);
                // Under special control the connection is a moment to record even when no USB rule reports it.
                WatchFrame("media");
                // Removable volume is an observation; transport/serial/trust are not inferred.
                if (Observe("usb"))
                    queue.Add("usb.volume_connected", inventory);
                // A medium that is not allowed on this computer is taken away at once.
                enforceMedia?.Invoke();
            };
            usb.Start();
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException)
        {
            log.LogWarning("Volume observation unavailable");
            usb?.Dispose();
            usb = null;
            queue.Add("agent.capability_error", new { channel = "usb" });
        }
        // Laboratory only: listed directories stand in for removable volumes so the pipeline can be exercised
        // without hardware ("C:\lab\stick=SERIAL;C:\lab\unknown"). Ignored when running as a Windows service;
        // every event from such a directory carries lab_volume=true.
        if (!Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
            foreach (
                var entry in (Environment.GetEnvironmentVariable("DLP_LAB_REMOVABLE_ROOTS") ?? "").Split(
                    ';',
                    StringSplitOptions.RemoveEmptyEntries
                )
            )
            {
                var parts = entry.Split('=', 2);
                string directory = Path.GetFullPath(parts[0]);
                if (!Directory.Exists(directory))
                    continue;
                var device = new Dictionary<string, object>
                {
                    { "path", directory },
                    { "device_type", "removable_storage" },
                    { "transport", "lab" },
                    { "lab_volume", true },
                };
                if (parts.Length == 2 && parts[1].Length > 0)
                    device["serial"] = parts[1];
                TrackVolume(directory, device);
            }
        // Removable media closed by default: a medium that is not allowed here is taken away, and the person is asked
        // whether to request access from the security officer.
        var mediaAsked = new ConcurrentDictionary<string, DateTimeOffset>(); // serial -> when the person was asked last
        var mediaRequested = new ConcurrentDictionary<string, byte>(); // serials a request was sent for
        var mediaBusy = new ConcurrentDictionary<string, byte>(); // volumes being taken away right now
        // A laboratory folder cannot be ejected: taken away, it is simply not watched until it is allowed again.
        var takenLab = new ConcurrentDictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
        bool askNobody = Environment.GetEnvironmentVariable("DLP_MEDIA_REQUEST") == "auto"; // tests: request without a dialog
        void TakeAway(string volume, Dictionary<string, object> device)
        {
            string serial = Serial(device);
            string model = device.TryGetValue("model", out var named) ? named?.ToString() ?? "" : "";
            bool lab = device.TryGetValue("transport", out var transport) && transport as string == "lab";
            string failure = lab ? "" : MediaLock.Eject(device.TryGetValue("pnp_device_id", out var id) ? id?.ToString() ?? "" : "");
            var details = new Dictionary<string, object?>
            {
                ["path"] = volume,
                ["device_type"] = "removable_storage",
                ["enforcement_status"] = failure.Length == 0 ? "ejected" : "failed",
                ["enforcement_mechanism"] = "agent.removable.eject",
            };
            AddMedium(details, device);
            if (failure.Length > 0)
                details["enforcement_reason"] = failure;
            else
            {
                removable.TryRemove(volume, out _);
                if (lab)
                    takenLab[volume] = device;
            }
            queue.Add("usb.media_blocked", details, 2);
            WatchFrame("media");
            var now = DateTimeOffset.UtcNow;
            if (mediaAsked.TryGetValue(serial, out var last) && now - last < TimeSpan.FromMinutes(5))
                return;
            mediaAsked[serial] = now;
            string what = model.Length > 0 ? $"«{model}»" : "";
            if (serial.Length == 0)
            {
                if (!askNobody)
                    UserNotice.Tell(
                        "University DLP",
                        Texts.Say(
                            "Съёмный носитель {0} заблокирован политикой защиты данных. У носителя нет серийного номера, поэтому доступ к нему открыть нельзя. Обратитесь в службу информационной безопасности.",
                            what
                        )
                    );
                return;
            }
            bool? wants = askNobody
                ? true
                : UserNotice.Ask(
                    Texts.Say("University DLP: носитель заблокирован"),
                    Texts.Say("Съёмный носитель {0} заблокирован политикой защиты данных", what)
                        + (failure.Length == 0 ? Texts.Say(" и извлечён.") : ".")
                        + Texts.Say("\n\nЗапросить у службы информационной безопасности доступ к этому носителю на этом компьютере?")
                );
            if (wants != true)
                return;
            var request = new Dictionary<string, object?> { ["path"] = volume, ["device_type"] = "removable_storage", ["enforcement_status"] = "audit" };
            AddMedium(request, device);
            queue.Add("usb.access_requested", request, 2);
            mediaRequested[serial] = 0;
            if (!askNobody)
                UserNotice.Tell(
                    "University DLP",
                    Texts.Say("Запрос отправлен в службу информационной безопасности. Когда доступ откроют, придёт сообщение — тогда вставьте носитель заново.")
                );
        }
        void EnforceMedia()
        {
            var now = DateTimeOffset.UtcNow;
            // A laboratory folder that is allowed again (or no rule closes media any more) is watched again.
            foreach (var taken in takenLab.ToArray())
                if (!MediaLock.Refused(policies, Serial(taken.Value), taken.Key, now, out _) && takenLab.TryRemove(taken.Key, out var back))
                    TrackVolume(taken.Key, back);
            // Access was opened for a medium the person asked about: tell them, with the time it stays open.
            foreach (string serial in mediaRequested.Keys.ToArray())
            {
                var until = policies.Where(MediaLock.Denies).Select(p => MediaLock.AllowedUntil(p, serial, now)).FirstOrDefault(u => u != null);
                if (until == null || !mediaRequested.TryRemove(serial, out _))
                    continue;
                mediaAsked.TryRemove(serial, out _);
                if (!askNobody)
                    UserNotice.Tell(
                        "University DLP",
                        Texts.Say(
                            "Доступ к съёмному носителю открыт до {0}. Вставьте носитель заново. Файлы, которые на него записывают, по-прежнему проверяются.",
                            until.Value.ToLocalTime().ToString("dd.MM HH:mm", System.Globalization.CultureInfo.InvariantCulture)
                        )
                    );
            }
            foreach (var item in removable.ToArray())
            {
                if (!MediaLock.Refused(policies, Serial(item.Value.Device), item.Key, now, out _) || !mediaBusy.TryAdd(item.Key, 0))
                    continue;
                string volume = item.Key;
                var device = item.Value.Device;
                _ = Task.Run(() =>
                {
                    try
                    {
                        TakeAway(volume, device);
                    }
                    finally
                    {
                        mediaBusy.TryRemove(volume, out _);
                    }
                });
            }
        }
        int quarantineDays = int.TryParse(Environment.GetEnvironmentVariable("DLP_QUARANTINE_DAYS"), out var keepDays)
            ? Math.Clamp(keepDays, 1, 365)
            : 30;
        var lastPurge = DateTimeOffset.MinValue;
        enforceMedia = EnforceMedia;
        EnforceMedia(); // the rules kept from the last exchange already apply, with or without the server
        // Self-protection (ТЗ 2.1, SP-01 … SP-04): the password gate kept from the last exchange, a baseline of the
        // agent's own files, and — when the agent runs as the service account — a hardened service descriptor so a
        // standard user cannot stop it. Tampering the agent cannot prevent, it watches for and reports.
        Protection.Load(root);
        string installDir = Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? AppContext.BaseDirectory;
        var integrityBaseline = Protection.EstablishBaseline(installDir, root);
        bool serviceHardened = false;
        if (System.Security.Principal.WindowsIdentity.GetCurrent().IsSystem)
            try
            {
                serviceHardened = Protection.HardenService();
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException) { }
        // The periodic watch for tampering: a changed set of agent files, a loosened service descriptor, a firewall
        // rule that blocks the agent. Each distinct finding is reported once (high priority) until it is put right.
        var tamperReported = new HashSet<string>(StringComparer.Ordinal);
        var tamperWatch = Task.Run(
            async () =>
            {
                string? exePath = Environment.ProcessPath;
                while (!stoppingToken.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken);
                        var changes = Protection.IntegrityChanges(installDir, integrityBaseline);
                        if (changes.Count > 0 && tamperReported.Add("integrity:" + string.Join(",", changes)))
                            queue.Add("agent.tamper.integrity", new { files = changes }, 3);
                        if (serviceHardened && Protection.ServiceWeakened())
                        {
                            if (tamperReported.Add("service_config"))
                                queue.Add("agent.tamper.service_config", new { descriptor = "loosened" }, 3);
                        }
                        else
                        {
                            tamperReported.Remove("service_config");
                        }
                        if (exePath != null && Protection.FirewallBlocksAgent(exePath))
                        {
                            if (tamperReported.Add("firewall"))
                                queue.Add("agent.tamper.firewall", new { program = Path.GetFileName(exePath) }, 3);
                        }
                        else
                        {
                            tamperReported.Remove("firewall");
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { }
                }
            },
            stoppingToken
        );
        // Access is given for minutes: the moment it runs out is watched here, not left to the next exchange.
        var mediaClock = Task.Run(
            async () =>
            {
                while (!stoppingToken.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
                        EnforceMedia();
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { }
                }
            },
            stoppingToken
        );
        int scanSeconds = int.TryParse(Environment.GetEnvironmentVariable("DLP_REMOVABLE_SCAN_SECONDS"), out var scan)
            ? Math.Clamp(scan, 2, 60)
            : 5;
        var removableTask = Task.Run(
            async () =>
            {
                var limitReported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                while (!stoppingToken.IsCancellationRequested)
                {
                    try
                    {
                        // While a rule blocks files on removable media the listing is compared every second: a file
                        // is acted upon once it has stayed unchanged for one interval.
                        await Task.Delay(TimeSpan.FromSeconds(policies.Any(RemovableBlock.Blocks) ? 1 : scanSeconds), stoppingToken);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    if (!Observe("file"))
                        continue;
                    bool inspect = policies.Any(p =>
                        p.GetProperty("channel").GetString() == "file"
                        && p.TryGetProperty("inspect_content", out var consent)
                        && consent.GetBoolean()
                    );
                    foreach (var volume in removable.Values)
                    {
                        try
                        {
                            foreach (var change in volume.Scanner.Scan().Take(500))
                            {
                                var written = new Dictionary<string, object?>
                                {
                                    ["path"] = change.Path,
                                    ["operation"] = change.Operation,
                                    ["size"] = change.Size,
                                    ["inspection_status"] = "not_inspected",
                                    ["enforcement_status"] = "audit",
                                };
                                AddMedium(written, volume.Device);
                                // WT-04: the copy is taken before a rule may move the file off the medium.
                                if (change.Operation != "deleted")
                                    ShadowCopy(change.Path, "usb", change.Path, (Serial(volume.Device) + " " + (volume.Device.TryGetValue("model", out var model) ? model?.ToString() : "")).Trim(), false);
                                // A blocking rule that does not need the content (any file, an extension) is applied at once.
                                var blocking = policies
                                    .Where(p =>
                                        !RemovableBlock.NeedsContent(p)
                                        && RemovableBlock.Matches(p, change.Path, Serial(volume.Device), null, null)
                                    )
                                    .ToArray();
                                if (blocking.Length > 0)
                                    Block(written, change.Path, blocking);
                                queue.Add("file.removable_write", written, 2);
                                if (written["enforcement_status"] as string == "quarantined")
                                    continue; // the file is no longer on the medium: nothing to inspect
                                if (
                                    inspect
                                    && debouncer.TryBeginInspection(change.Path)
                                    && !inspectionQueue.Writer.TryWrite(("file.removable_write", change.Path))
                                )
                                {
                                    debouncer.EndInspection(change.Path);
                                    queue.Add(
                                        "agent.inspection_overflow",
                                        new { inspection_status = "not_inspected", reason = "inspection_queue_full" }
                                    );
                                }
                            }
                            if (volume.Scanner.Truncated && limitReported.Add(volume.Scanner.Root))
                                queue.Add(
                                    "agent.capability_error",
                                    new
                                    {
                                        channel = "file",
                                        reason = "removable_scan_limit",
                                        path = volume.Scanner.Root,
                                    }
                                );
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                    }
                }
            },
            stoppingToken
        );
        // Recording runs beside the event delivery: uploads have their own connection, helpers their own supervision.
        using var watchClient = ServerTrust.Client(uri, TimeSpan.FromSeconds(30));
        using var sessionClient = ServerTrust.Client(uri, TimeSpan.FromSeconds(30));
        // Live control holds a request open for up to 50 seconds; it has a connection of its own.
        using var liveClient = ServerTrust.Client(uri, TimeSpan.FromSeconds(80));
        var liveChannel = new LiveChannel(liveClient, root, () => identity?.agent_token, log);
        var router = new SpoolRouter(watchState, sessionState);
        var sessionHeartbeat = TimeSpan.FromSeconds(pollSeconds);
        Task[] watchTasks = canWatch
            ?
            [
                Task.Run(() => new WatchUploader(watchClient, watchSpool, router, () => identity?.agent_token, queue, log).Run(stoppingToken)),
                Task.Run(() => new WatchSupervisor(root, watchState, sessionState, watchSpool, queue, log, () => liveChannel.WatchedSession).Run(stoppingToken)),
                Task.Run(() => liveChannel.Run(stoppingToken)),
                // The login of an administrator reaches the server on its own connection, before any frame of that session.
                Task.Run(() => new SessionReporter(sessionClient, sessionState, watchSpool, () => identity?.agent_token, log).Run(sessionHeartbeat, stoppingToken)),
            ]
            : [];
        int backoff = 5;
        long reportedDrops = queue.Dropped;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    sessionUser = InteractiveUser();
                    debouncer.Forget(60000, Environment.TickCount64);
                    if (identity is null)
                    {
                        var enrollmentToken =
                            Environment.GetEnvironmentVariable("DLP_ENROLLMENT_TOKEN")
                            ?? throw new InvalidOperationException("Set DLP_ENROLLMENT_TOKEN for enrollment");
                        string clientKey;
                        if (File.Exists(pendingPath))
                            clientKey = Encoding.UTF8.GetString(
                                ProtectedData.Unprotect(File.ReadAllBytes(pendingPath), null, DataProtectionScope.LocalMachine)
                            );
                        else
                        {
                            clientKey = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                            AtomicWrite(
                                pendingPath,
                                ProtectedData.Protect(Encoding.UTF8.GetBytes(clientKey), null, DataProtectionScope.LocalMachine)
                            );
                        }
                        var enrollment = await client.PostAsJsonAsync(
                            "api/v1/agents/enroll",
                            new
                            {
                                token = enrollmentToken,
                                agent_key = clientKey,
                                hostname = Environment.MachineName,
                                username = sessionUser,
                                os = Environment.OSVersion.VersionString,
                                agent_version = agentVersion,
                            },
                            stoppingToken
                        );
                        if (!enrollment.IsSuccessStatusCode)
                        {
                            // The server says why (token expired, already used, unknown); the log keeps that, never the token.
                            string detail = "";
                            try
                            {
                                using var refusal = JsonDocument.Parse(await enrollment.Content.ReadAsStringAsync(stoppingToken));
                                if (refusal.RootElement.TryGetProperty("detail", out var said) && said.ValueKind == JsonValueKind.String)
                                    detail = said.GetString() ?? "";
                            }
                            catch (JsonException) { }
                            throw new InvalidOperationException($"Enrollment refused ({(int)enrollment.StatusCode}): {detail}".TrimEnd(' ', ':'));
                        }
                        identity =
                            await enrollment.Content.ReadFromJsonAsync<AgentIdentity>(stoppingToken)
                            ?? throw new InvalidOperationException("Empty enrollment response");
                        AtomicWrite(
                            identityPath,
                            ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(identity), null, DataProtectionScope.LocalMachine)
                        );
                        if (File.Exists(pendingPath))
                            File.Delete(pendingPath);
                        Environment.SetEnvironmentVariable("DLP_ENROLLMENT_TOKEN", null);
                    }
                    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", identity.agent_token);
                    // AG-03: over HTTPS the agent proves itself with a certificate of its own, renewed before its end.
                    if (uri.Scheme == Uri.UriSchemeHttps)
                        try
                        {
                            if (await AgentCertificate.Ensure(client, root, Environment.MachineName, stoppingToken))
                                queue.Add("agent.certificate_received", new { key_storage = AgentCertificate.KeyStorage, expires_at = AgentCertificate.Current?.NotAfter.ToUniversalTime().ToString("O") });
                        }
                        catch (Exception ex) when (ex is HttpRequestException or CryptographicException or JsonException or IOException or KeyNotFoundException)
                        {
                            queue.Add("agent.certificate_failed", new { reason = ex.GetType().Name });
                        }
                    try
                    {
                        await UpdateClient.Check(client, root, stoppingToken);
                    }
                    catch (Exception ex) when (ex is CryptographicException or JsonException or IOException)
                    {
                        queue.Add("agent.update_failed", new { reason = ex.GetType().Name });
                    }
                    var policyResponse = await client.GetAsync("api/v1/agents/policy", stoppingToken);
                    if (!policyResponse.IsSuccessStatusCode)
                    {
                        // The reason the server gives (a revoked registration, a certificate it wants) goes into the log of the agent.
                        string said = await policyResponse.Content.ReadAsStringAsync(stoppingToken);
                        throw new HttpRequestException($"{(int)policyResponse.StatusCode} {(said.Length > 300 ? said[..300] : said)}", null, policyResponse.StatusCode);
                    }
                    using var policyDoc = JsonDocument.Parse(await policyResponse.Content.ReadAsStringAsync(stoppingToken));
                    policies = policyDoc.RootElement.GetProperty("policies").EnumerateArray().Select(p => p.Clone()).ToArray();
                    string setsVersion =
                        policyDoc.RootElement.TryGetProperty("content_sets", out var setsVersionValue) && setsVersionValue.ValueKind == JsonValueKind.String
                            ? setsVersionValue.GetString() ?? ""
                            : "";
                    discovery.Update(DiscoveryScanner.Parse(policyDoc.RootElement));
                    if (setsVersion.Length == 0)
                        ContentSets.Clear(contentSetsPath);
                    else if (setsVersion != ContentSets.Current.Version)
                        try
                        {
                            var setsResponse = await client.GetAsync("api/v1/agents/content-sets", stoppingToken);
                            setsResponse.EnsureSuccessStatusCode();
                            ContentSets.Replace(await setsResponse.Content.ReadAsByteArrayAsync(stoppingToken), contentSetsPath);
                        }
                        catch (Exception ex) when (ex is HttpRequestException or JsonException or FormatException or IOException or CryptographicException)
                        {
                            queue.Add("agent.content_sets_failed", new { reason = ex.GetType().Name });
                        }
                    string usbState = "unsupported",
                        usbErrorReason = "";
                    try
                    {
                        usbState = UsbControl.Apply(policies, root);
                    }
                    catch (Exception ex)
                        when (ex
                                is UnauthorizedAccessException
                                    or IOException
                                    or CryptographicException
                                    or System.Security.SecurityException
                        )
                    {
                        usbState = "failed";
                        usbErrorReason = ex.GetType().Name;
                    }
                    if (usbState is "failed" or "conflict" or "restore_required")
                        queue.Add(
                            "agent.enforcement_failed",
                            new
                            {
                                mechanism = "windows.removable_storage.deny_write",
                                state = usbState,
                                reason = string.IsNullOrEmpty(usbErrorReason) ? usbState : usbErrorReason,
                            }
                        );
                    AtomicWrite(
                        policyPath,
                        ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(policies), null, DataProtectionScope.LocalMachine)
                    );
                    // Access opened or run out, a rule published or withdrawn: the media connected now are looked at again.
                    EnforceMedia();
                    // An order that is no longer in the reply stops being recorded; a server without special control sends no list.
                    watchState.Replace(
                        policyDoc.RootElement.TryGetProperty("watch", out var watchOrders) ? WatchOrders.Parse(watchOrders) : [],
                        DateTimeOffset.UtcNow
                    );
                    // The server-session policy is cached too; null (not a protected server, or recording off) ends any session recording.
                    sessionState.SetPolicy(
                        policyDoc.RootElement.TryGetProperty("sessions", out var sessionsPolicy)
                            ? SessionPolicy.Parse(sessionsPolicy)
                            : null,
                        DateTimeOffset.UtcNow
                    );
                    // Self-protection: the hash of the uninstall password and the console permission, cached so that
                    // --stop and --unlock can check them on the computer without the server (SP-01, AG-08).
                    Protection.Cache(
                        policyDoc.RootElement.TryGetProperty("protection", out var protectionPart) ? protectionPart : default,
                        root
                    );
                    var state = policies.ToDictionary(
                        p => p.GetProperty("id").GetString()!,
                        p => new
                        {
                            version = p.GetProperty("version").GetInt32(),
                            status = PolicyFeedback.Status(p, usbState, browser?.ExtensionPresent ?? false),
                            note = "Configuration is not proof of a prevented operation",
                        }
                    );
                    var capabilities = new List<string> { "discovery.scan", "selfprotect" };
                    if (serviceHardened)
                        capabilities.Add("selfprotect.service");
                    if (AgentCertificate.Current != null)
                        capabilities.Add("mtls." + AgentCertificate.KeyStorage);
                    if (usb != null)
                        capabilities.Add("usb.audit");
                    if (watchers.Count > 0)
                    {
                        capabilities.Add("file.audit");
                        capabilities.Add("file.classification");
                    }
                    if (Environment.GetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED") == "true")
                        capabilities.Add("usb.policy");
                    if (UserNotice.Enabled)
                        capabilities.Add("user.notice");
                    if (usb != null || !removable.IsEmpty)
                    {
                        capabilities.Add("removable.write.audit");
                        capabilities.Add("file.quarantine");
                    }
                    if (usb != null || !removable.IsEmpty || !takenLab.IsEmpty)
                        capabilities.Add("media.eject");
                    if (browser?.ExtensionPresent ?? false)
                    {
                        capabilities.Add("web.upload");
                    }
                    if (DateTimeOffset.UtcNow - lastPurge > TimeSpan.FromHours(1))
                    {
                        lastPurge = DateTimeOffset.UtcNow;
                        int purged = RemovableBlock.Purge(root, TimeSpan.FromDays(quarantineDays), lastPurge);
                        if (purged > 0)
                            queue.Add("agent.quarantine_purged", new { files = purged, retention_days = quarantineDays });
                    }
                    if (canWatch)
                    {
                        capabilities.Add("watch.screen");
                        capabilities.Add("session.screen");
                        capabilities.Add("live.screen");
                    }
                    var heartbeat = await client.PostAsJsonAsync(
                        "api/v1/agents/heartbeat",
                        new
                        {
                            username = sessionUser,
                            agent_version = agentVersion,
                            policy_state = state,
                            capabilities,
                        },
                        stoppingToken
                    );
                    heartbeat.EnsureSuccessStatusCode();
                    string updateStatus = Path.Combine(root, "update-status.json");
                    if (File.Exists(updateStatus))
                    {
                        using var report = JsonDocument.Parse(await File.ReadAllTextAsync(updateStatus, stoppingToken));
                        var reported = await client.PostAsJsonAsync("api/v1/agents/update-status", report.RootElement, stoppingToken);
                        if (reported.IsSuccessStatusCode)
                            File.Delete(updateStatus);
                    }
                    if (queue.Dropped > reportedDrops)
                    {
                        log.LogWarning("Queue overflow: {Count} oldest events dropped", queue.Dropped - reportedDrops);
                        reportedDrops = queue.Dropped;
                        queue.Add("agent.queue_overflow", new { dropped_total = queue.Dropped });
                    }
                    for (int n = 0; n < 10; n++)
                    {
                        var batch = queue.Read(100);
                        if (batch.Count == 0)
                            break;
                        var response = await client.PostAsJsonAsync("api/v1/agents/events:batch", new { events = batch }, stoppingToken);
                        response.EnsureSuccessStatusCode();
                        using var ack = JsonDocument.Parse(await response.Content.ReadAsStringAsync(stoppingToken));
                        var ids = ack
                            .RootElement.GetProperty("accepted")
                            .EnumerateArray()
                            .Concat(ack.RootElement.GetProperty("duplicates").EnumerateArray())
                            .Select(x => x.GetString()!)
                            .ToHashSet();
                        queue.Ack(batch.Where(e => ids.Contains(e.event_id)).Select(e => e.event_id));
                        // Policies with «уведомлять пользователя» return a short notice; it is shown only after local opt-in.
                        if (ack.RootElement.TryGetProperty("notices", out var notices) && notices.ValueKind == JsonValueKind.Array)
                            foreach (var notice in notices.EnumerateArray())
                                UserNotice.Show(
                                    notice.TryGetProperty("title", out var title) ? title.GetString() ?? "" : "",
                                    notice.TryGetProperty("text", out var text) ? text.GetString() ?? "" : ""
                                );
                    }
                    backoff = 5;
                    log.LogInformation("Heartbeat and queue sync successful at {Time}", DateTimeOffset.UtcNow);
                    // While a person waits for the officer's answer about a medium, the server is asked more often.
                    await Task.Delay(TimeSpan.FromSeconds(mediaRequested.IsEmpty ? pollSeconds : Math.Min(pollSeconds, 5)), stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    // A failed cycle (network, malformed reply, local I/O, missing token) is retried with backoff.
                    // The service never exits because of one bad response; details that could hold secrets are not logged.
                    log.LogWarning("Server sync failed ({Type}); retry in {Seconds}s", Failure.Describe(ex), backoff);
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(backoff), stoppingToken);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    backoff = Math.Min(backoff * 2, 300);
                }
            }
        }
        finally
        {
            inspectionQueue.Writer.TryComplete();
            foreach (var w in watchers)
                w.Dispose();
            usb?.Stop();
            usb?.Dispose();
            try
            {
                await inspectionTask;
            }
            catch (OperationCanceledException) { }
            try
            {
                await removableTask;
            }
            catch (OperationCanceledException) { }
            // The supervisor ends the capture helpers before the agent process goes away.
            await Task.WhenAll(watchTasks);
        }
    }

    static void AtomicWrite(string path, byte[] bytes)
    {
        File.WriteAllBytes(path + ".tmp", bytes);
        File.Move(path + ".tmp", path, true);
    }

    static string InteractiveUser()
    {
        try
        {
            using var search = new ManagementObjectSearcher("SELECT UserName FROM Win32_ComputerSystem");
            using var results = search.Get();
            foreach (ManagementObject computer in results)
                using (computer)
                    return computer["UserName"]?.ToString() ?? "";
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException) { }
        return "";
    }

    static bool ApprovedPath(string path, string[] roots)
    {
        string full = Path.GetFullPath(path);
        var root = roots.FirstOrDefault(r =>
            full.StartsWith(r.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
        );
        if (root == null)
            return false;
        if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
            return false;
        for (var directory = new FileInfo(full).Directory; directory != null; directory = directory.Parent)
        {
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            if (
                string.Equals(
                    directory.FullName.TrimEnd(Path.DirectorySeparatorChar),
                    root.TrimEnd(Path.DirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase
                )
            )
                return true;
        }
        return false;
    }
}
