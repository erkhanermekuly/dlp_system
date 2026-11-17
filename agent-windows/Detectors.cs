using System.Text.RegularExpressions;

/// <summary>
/// The built-in detectors of the agent: the same classifiers, rules and counting as Classify of the server
/// (server/internal/core/rules.go), so a rule is decided alike on the computer and in the console. A tally is fed the
/// text of every document of a file (an archive holds many) and counts each distinct value once across all of them.
/// The values themselves stay in the parser process: only the counts leave it.
///
/// The expressions run on the non-backtracking engine of .NET: the time of a search grows with the length of the
/// text only, so a hostile document cannot stall the agent, and no search ever needs a time limit. Boundaries that
/// the server writes as look-arounds are checked by hand.
/// </summary>
sealed class Tally
{
    /// <summary>The longest text one document is searched in. A text file can be longer; the rest is not searched.</summary>
    public const int MaxTextPerDocument = 2_000_000;

    const RegexOptions Linear = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    static readonly Regex Card = new(@"[0-9](?:[ -]?[0-9]){12,18}", Linear);

    // +7 or 8, then a code beginning with 7 (Kazakhstan; Russia's codes begin with 3, 4, 8 or 9) and seven digits.
    static readonly Regex Phone = new(@"(?:\+7|8)[ \t(-]*7[0-9]{2}[ \t)-]*[0-9]{3}[ \t-]*[0-9]{2}[ \t-]*[0-9]{2}", Linear);

    // An identity card (9 digits) or a passport (N and 8 digits) shortly after a word that names it. On a photo read by
    // OCR the number may stand on the next line, so line breaks are allowed between the word and the number.
    static readonly Regex Document = new(
        @"(?:удостоверени[еяю]\s+личности|уд\.\s*личн\.?|жеке\s+куәлі[кг]\S*|төлқұжат\S*|паспорт\S*|identity\s+card|id\s+card|passport)[^0-9]{0,40}?(?:№\s*)?(N?[0-9]{8,9})",
        Linear | RegexOptions.IgnoreCase
    );

    static readonly Regex Iban = new(@"KZ[0-9]{2}[A-Z0-9]{16}", Linear | RegexOptions.IgnoreCase);
    static readonly Regex PrivateKey = new(@"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", Linear);
    static readonly Regex SecretAssignment = new(@"(?:password|пароль|api[_-]?key|secret)\s*[:=]\s*\S{6,}", Linear | RegexOptions.IgnoreCase);

    /// <summary>Dictionaries of markers in Russian, Kazakh and English (CI-03) over the lower-cased text, word forms included.</summary>
    static readonly (string Id, Regex Words)[] Dictionaries =
    [
        (
            "student_records",
            new(
                @"список\S* студент|экзаменационн\S* ведомост|ведомост\S* успеваемост|зач[её]тн\S* книжк|журнал\S* успеваемост|транскрипт|"
                    + @"студенттер тізім|емтихан ведомос|бағалау ведомос|сынақ кітапша|"
                    + @"student roster|grade ?book|grade report|transcript of records",
                Linear
            )
        ),
        (
            "confidential_marker",
            new(
                @"конфиденциальн|коммерческ\S* тайн|для служебного пользования|не для распространения|"
                    + @"құпия|қызметтік пайдалану үшін|таратуға жатпайды|"
                    + @"confidential|internal use only|not for distribution|do not distribute",
                Linear
            )
        ),
        ("personal_data_marker", new(@"персональн\S* данн|дербес деректер|жеке деректер|personal data|personally identifiable|personal information", Linear)),
        (
            "medical_data",
            new(@"медицинск\S* карт|врачебн\S* тайн|диагноз|медициналық карта|дәрігерлік құпия|диагнозы|medical record|diagnosis|health record", Linear)
        ),
    ];

    /// <summary>The order the server lists its classifiers in.</summary>
    public static readonly string[] Catalog =
    [
        "kz_iin",
        "kz_bin",
        "iban_kz",
        "payment_card",
        "kz_phone",
        "kz_id_document",
        "credentials",
        ContentInspection.KeyClassifier,
        "student_records",
        "confidential_marker",
        "personal_data_marker",
        "medical_data",
    ];

    readonly Dictionary<string, HashSet<string>> distinct = new();
    readonly Dictionary<string, int> occurrences = new();

    void Distinct(string id, string value)
    {
        if (!distinct.TryGetValue(id, out var set))
            distinct[id] = set = new HashSet<string>(StringComparer.Ordinal);
        if (set.Count < 100_000)
            set.Add(value);
    }

    void Occurrences(string id, int count)
    {
        if (count > 0)
            occurrences[id] = occurrences.GetValueOrDefault(id) + count;
    }

    static bool WordChar(char c) => c == '_' || char.IsLetterOrDigit(c);

    static bool Apart(string text, int start, int end) => (start == 0 || !char.IsDigit(text[start - 1])) && (end >= text.Length || !char.IsDigit(text[end]));

    /// <summary>Counts what the detectors find in the text of one document.</summary>
    public Tally Add(string text)
    {
        if (string.IsNullOrEmpty(text))
            return this;
        if (text.Length > MaxTextPerDocument)
            text = text[..MaxTextPerDocument];

        // Runs of exactly 12 digits: an IIN, or else a BIN.
        for (int i = 0; i < text.Length; )
        {
            if (text[i] < '0' || text[i] > '9')
            {
                i++;
                continue;
            }
            int start = i;
            while (i < text.Length && text[i] >= '0' && text[i] <= '9')
                i++;
            if (i - start != 12)
                continue;
            string candidate = text[start..i];
            if (ContentInspection.ValidIin(candidate))
                Distinct("kz_iin", candidate);
            else if (ContentInspection.ValidBin(candidate))
                Distinct("kz_bin", candidate);
        }
        foreach (Match match in Card.Matches(text))
            if (Apart(text, match.Index, match.Index + match.Length))
            {
                string number = match.Value.Replace(" ", "").Replace("-", "");
                if (ContentInspection.ValidCard(number))
                    Distinct("payment_card", number);
            }
        foreach (Match match in Phone.Matches(text))
            if (Apart(text, match.Index, match.Index + match.Length))
            {
                string digits = new(match.Value.Where(char.IsAsciiDigit).ToArray());
                Distinct("kz_phone", digits[^10..]);
            }
        foreach (Match match in Document.Matches(text))
        {
            var number = match.Groups[1];
            int end = number.Index + number.Length;
            if (end >= text.Length || !char.IsDigit(text[end]))
                Distinct("kz_id_document", number.Value.ToUpperInvariant());
        }
        foreach (Match match in Iban.Matches(text))
        {
            int end = match.Index + match.Length;
            if ((match.Index > 0 && WordChar(text[match.Index - 1])) || (end < text.Length && WordChar(text[end])))
                continue;
            string value = match.Value.ToUpperInvariant();
            if (ContentInspection.ValidIban(value))
                Distinct("iban_kz", value);
        }
        Occurrences("credentials", PrivateKey.Count(text));
        foreach (Match match in SecretAssignment.Matches(text))
            if (match.Index == 0 || !WordChar(text[match.Index - 1]))
                Occurrences("credentials", 1);
        string lower = text.ToLowerInvariant();
        foreach (var (id, words) in Dictionaries)
            Occurrences(id, words.Count(lower));
        return this;
    }

    /// <summary>Containers of private keys found by their bytes (the keys of an electronic signature).</summary>
    public void AddKeyContainers(int count) => Occurrences(ContentInspection.KeyClassifier, count);

    public bool Found => distinct.Values.Any(set => set.Count > 0) || occurrences.Values.Any(n => n > 0);

    /// <summary>How many times each classifier was found, in the order of the catalog; classifiers that found nothing are left out.</summary>
    public Dictionary<string, int> Result()
    {
        var result = new Dictionary<string, int>();
        foreach (string id in Catalog)
        {
            int count = (distinct.TryGetValue(id, out var set) ? set.Count : 0) + occurrences.GetValueOrDefault(id);
            if (count > 0)
                result[id] = count;
        }
        return result;
    }
}
