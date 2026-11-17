using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

/// <summary>
/// Reference documents and exports of exact data (ТЗ 2.1, CI-06 and CI-07), as the server keeps them: hashes only.
/// A reference document is the sample of the hashes of its shingles (six words in a row); a text holds a share of it
/// when that share of the sample is found in the text. An export of exact data is the keyed hashes of its values, row
/// by row; a text holds a row when enough values of that row are found in it. The reckoning is that of the server
/// (server/internal/core/contentsets.go); the self-test checks the same numbers.
///
/// The sets the policies of this computer name come from the server and are kept on disk under DPAPI of the machine.
/// What they find is counted among the classifications: «fingerprint:&lt;id&gt;» is the percent of a document found,
/// «edm:&lt;id&gt;» the rows of an export.
/// </summary>
sealed class ContentSets
{
    public const int ShingleWords = 6;
    public const int ShingleSample = 4;
    public const string FingerprintPrefix = "fingerprint:";
    public const string EdmPrefix = "edm:";

    sealed record Set(string Id, string Kind, string Name, ulong[] Hashes, int Columns, int MinimumFields);

    readonly Set[] sets;
    readonly byte[] key;

    public string Version { get; }

    ContentSets(string version, Set[] sets, byte[] key)
    {
        Version = version;
        this.sets = sets;
        this.key = key;
    }

    static readonly ContentSets Empty = new("", [], []);

    /// <summary>The sets in force on this computer.</summary>
    public static ContentSets Current { get; private set; } = Empty;

    public bool Any => sets.Length > 0;

    /// <summary>The name of a reference document or an export, for a notice to the person; null when it is not one.</summary>
    public string? Describe(string classification)
    {
        foreach (var set in sets)
        {
            if (classification == FingerprintPrefix + set.Id)
                return Texts.Say("фрагмент документа «{0}»", set.Name);
            if (classification == EdmPrefix + set.Id)
                return Texts.Say("данные из выгрузки «{0}»", set.Name);
        }
        return null;
    }

    // ---------------------------------------------------------------- the reckoning, as the server's

    /// <summary>Lower-case words of letters and digits; «ё» is written «е».</summary>
    public static List<string> Words(string text)
    {
        var words = new List<string>();
        var current = new StringBuilder();
        foreach (char c in text.ToLowerInvariant())
        {
            if (char.IsLetter(c) || char.IsDigit(c))
                current.Append(c == 'ё' ? 'е' : c);
            else if (current.Length > 0)
            {
                words.Add(current.ToString());
                current.Clear();
            }
        }
        if (current.Length > 0)
            words.Add(current.ToString());
        return words;
    }

    static ulong Hash64(string text) => BinaryPrimitives.ReadUInt64BigEndian(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    /// <summary>The sampled hashes of the shingles of a text, each once.</summary>
    public static HashSet<ulong> Shingles(string text)
    {
        var words = Words(text);
        var found = new HashSet<ulong>();
        for (int i = 0; i + ShingleWords <= words.Count; i++)
        {
            ulong h = Hash64(string.Join(' ', words.GetRange(i, ShingleWords)));
            if (h % ShingleSample == 0)
                found.Add(h);
        }
        return found;
    }

    public static string Normalize(string kind, string value)
    {
        string Digits() => new(value.Where(c => c is >= '0' and <= '9').ToArray());
        switch (kind)
        {
            case "iin":
                string iin = Digits();
                return iin.Length == 12 ? iin : "";
            case "phone":
                string phone = Digits();
                return phone.Length >= 10 ? phone[^10..] : "";
            case "number":
                string number = Digits();
                return number.Length is >= 4 and <= 20 ? number : "";
            case "email":
                string email = value.Trim().ToLowerInvariant();
                return email.Contains('@') ? email : "";
            case "text":
                var words = Words(value);
                return words.Count is >= 1 and <= 3 ? string.Join(' ', words) : "";
        }
        return "";
    }

    public static ulong KeyedHash(byte[] key, string kind, string normalized) =>
        BinaryPrimitives.ReadUInt64BigEndian(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(kind + ":" + normalized)));

    static readonly Regex Email = new(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", RegexOptions.CultureInvariant);
    static readonly Regex DigitRuns = new("[0-9]+", RegexOptions.CultureInvariant);
    static readonly Regex DigitGroups = new(@"[0-9][0-9 ()+-]{2,24}[0-9]", RegexOptions.CultureInvariant);

    /// <summary>The keyed hashes of everything in a text that could be a value of an export.</summary>
    public static HashSet<ulong> Candidates(byte[] key, string text)
    {
        var found = new HashSet<ulong>();
        void Add(string kind, string value)
        {
            string normalized = Normalize(kind, value);
            if (normalized.Length > 0)
                found.Add(KeyedHash(key, kind, normalized));
        }
        foreach (Match digits in DigitRuns.Matches(text))
        {
            string run = digits.Value;
            Add("number", run);
            if (run.Length == 12)
                Add("iin", run);
        }
        foreach (Match match in DigitGroups.Matches(text))
        {
            Add("phone", match.Value);
            Add("number", match.Value);
        }
        foreach (Match match in Email.Matches(text))
            Add("email", match.Value);
        var words = Words(text);
        for (int i = 0; i < words.Count; i++)
            for (int n = 1; n <= 3 && i + n <= words.Count; n++)
                found.Add(KeyedHash(key, "text", string.Join(' ', words.GetRange(i, n))));
        return found;
    }

    static int Rows(Set set, HashSet<ulong> candidates)
    {
        int need = Math.Max(1, Math.Min(set.MinimumFields, set.Columns));
        int rows = 0;
        for (int start = 0; start + set.Columns <= set.Hashes.Length; start += set.Columns)
        {
            int found = 0;
            for (int i = start; i < start + set.Columns; i++)
                if (set.Hashes[i] != 0 && candidates.Contains(set.Hashes[i]))
                    found++;
            if (found >= need)
                rows++;
        }
        return rows;
    }

    /// <summary>Adds to the counts what of the sets the text holds; sets not found are left out.</summary>
    public void AddMatches(string text, IDictionary<string, int> counts)
    {
        if (sets.Length == 0 || string.IsNullOrWhiteSpace(text))
            return;
        HashSet<ulong>? shingles = null,
            candidates = null;
        foreach (var set in sets)
        {
            if (set.Kind == "fingerprint" && set.Hashes.Length > 0)
            {
                shingles ??= Shingles(text);
                int hits = set.Hashes.Count(shingles.Contains);
                int share = hits * 100 / set.Hashes.Length;
                if (share > 0)
                    counts[FingerprintPrefix + set.Id] = share;
            }
            else if (set.Kind == "edm" && set.Columns > 0)
            {
                candidates ??= Candidates(key, text);
                int rows = Rows(set, candidates);
                if (rows > 0)
                    counts[EdmPrefix + set.Id] = rows;
            }
        }
    }

    // ---------------------------------------------------------------- from the server, to disk

    static ulong[] Unpack(string packed)
    {
        byte[] bytes = Convert.FromBase64String(packed);
        var hashes = new ulong[bytes.Length / 8];
        for (int i = 0; i < hashes.Length; i++)
            hashes[i] = BinaryPrimitives.ReadUInt64BigEndian(bytes.AsSpan(8 * i, 8));
        return hashes;
    }

    /// <summary>Reads the answer of GET /api/v1/agents/content-sets.</summary>
    public static ContentSets Parse(JsonElement answer)
    {
        string version = answer.TryGetProperty("version", out var v) ? v.GetString() ?? "" : "";
        byte[] key = answer.TryGetProperty("edm_key", out var k) && k.ValueKind == JsonValueKind.String ? Convert.FromBase64String(k.GetString()!) : [];
        var sets = new List<Set>();
        if (answer.TryGetProperty("sets", out var list) && list.ValueKind == JsonValueKind.Array)
            foreach (var item in list.EnumerateArray())
                sets.Add(
                    new Set(
                        item.GetProperty("id").GetString() ?? "",
                        item.GetProperty("kind").GetString() ?? "",
                        item.TryGetProperty("name", out var name) ? name.GetString() ?? "" : "",
                        Unpack(item.GetProperty("hashes").GetString() ?? ""),
                        item.TryGetProperty("columns", out var columns) ? columns.GetInt32() : 0,
                        item.TryGetProperty("minimum_fields", out var fields) ? fields.GetInt32() : 1
                    )
                );
        return new ContentSets(version, sets.Where(s => s.Kind is "fingerprint" or "edm" && s.Id.Length > 0).ToArray(), key);
    }

    /// <summary>Puts the sets in force and keeps the answer on disk under DPAPI of the machine.</summary>
    public static void Replace(byte[] answer, string path)
    {
        using var document = JsonDocument.Parse(answer);
        Current = Parse(document.RootElement);
        var protectedBytes = ProtectedData.Protect(answer, null, DataProtectionScope.LocalMachine);
        string part = path + ".part";
        File.WriteAllBytes(part, protectedBytes);
        File.Move(part, path, true);
    }

    /// <summary>No set is named by the policies any more.</summary>
    public static void Clear(string path)
    {
        Current = Empty;
        if (File.Exists(path))
            File.Delete(path);
    }

    /// <summary>The sets kept on disk, for a start without the server.</summary>
    public static void Load(string path)
    {
        try
        {
            if (!File.Exists(path))
                return;
            using var document = JsonDocument.Parse(ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.LocalMachine));
            Current = Parse(document.RootElement);
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or IOException or FormatException or KeyNotFoundException)
        {
            Current = Empty;
        }
    }

    /// <summary>For the self-test: sets made here.</summary>
    public static ContentSets ForTest(byte[] key, params (string Id, string Kind, string Name, ulong[] Hashes, int Columns, int MinimumFields)[] items) =>
        new("test", items.Select(i => new Set(i.Id, i.Kind, i.Name, i.Hashes, i.Columns, i.MinimumFields)).ToArray(), key);
}
