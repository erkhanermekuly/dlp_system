using System.Globalization;
using System.Security.Principal;
using Microsoft.Win32;

/// <summary>
/// What the agent tells the person, in Russian, Kazakh or English (ТЗ 2.1, AG-09). The language is the one of the
/// person at the computer: the language of their Windows (the display language of their account, read from their
/// part of the registry when the agent runs as a service), or DLP_NOTICE_LANGUAGE (ru, kk, en). The Russian text is
/// the key of its translations; {0}, {1}… are filled in after translation. Names given by the officer (policies,
/// reference documents) stay as they were written.
/// </summary>
static class Texts
{
    static readonly Dictionary<string, (string Kk, string En)> Table = new()
    {
        // What was found
        ["ИИН"] = ("ЖСН", "IIN"),
        ["удостоверение личности или паспорт"] = ("жеке куәлік немесе төлқұжат", "identity card or passport"),
        ["банковский счёт (IBAN)"] = ("банк шоты (IBAN)", "bank account (IBAN)"),
        ["номер платёжной карты"] = ("төлем картасының нөмірі", "payment card number"),
        ["пароли или ключи доступа"] = ("құпиясөздер немесе қатынау кілттері", "passwords or access keys"),
        ["ключ ЭЦП"] = ("ЭЦҚ кілті", "e-signature key"),
        ["учебная ведомость"] = ("оқу ведомосі", "academic record"),
        ["гриф конфиденциальности"] = ("құпиялылық белгісі", "confidentiality marking"),
        ["БИН"] = ("БСН", "BIN"),
        ["номер телефона"] = ("телефон нөмірі", "phone number"),
        ["персональные данные"] = ("дербес деректер", "personal data"),
        ["медицинские сведения"] = ("медициналық мәліметтер", "medical information"),
        ["фрагмент документа «{0}»"] = ("«{0}» құжатының үзіндісі", "part of the document «{0}»"),
        ["данные из выгрузки «{0}»"] = ("«{0}» жүктемесінің деректері", "data from the export «{0}»"),
        // Why a file could not be read
        ["файл или архив защищён паролем"] = ("файл немесе мұрағат құпиясөзбен қорғалған", "the file or archive is password-protected"),
        ["файл повреждён"] = ("файл зақымдалған", "the file is damaged"),
        ["формат файла не поддерживается"] = ("файл пішімі қолдау көрсетілмейді", "the file format is not supported"),
        ["файл слишком большой для проверки"] = ("файл тексеру үшін тым үлкен", "the file is too large to check"),
        ["в архиве слишком много файлов"] = ("мұрағатта файлдар тым көп", "the archive holds too many files"),
        ["в архиве слишком много вложенных архивов"] = ("мұрағатта кірістірілген мұрағаттар тым көп", "the archive holds too many nested archives"),
        ["проверка не уложилась во время"] = ("тексеру уақытында аяқталмады", "the check did not finish in time"),
        ["в файле нет текста"] = ("файлда мәтін жоқ", "the file has no text"),
        ["на компьютере не установлено распознавание текста"] = ("компьютерде мәтінді тану орнатылмаған", "text recognition is not installed on this computer"),
        ["файл не удалось прочитать"] = ("файлды оқу мүмкін болмады", "the file could not be read"),
        // Refusals in the browser
        [" Найдено: {0}."] = (" Табылды: {0}.", " Found: {0}."),
        [" Содержимое не проверено: {0}."] = (" Мазмұны тексерілмеді: {0}.", " Content not inspected: {0}."),
        ["Файл «{0}» не отправлен: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности."] = (
            "«{0}» файлы жіберілмеді: оған «{1}» саясаты тыйым салады.{2} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
            "The file «{0}» was not sent: the policy «{1}» forbids it.{2} Please contact the information security service."
        ),
        ["Письмо «{0}»"] = ("«{0}» хаты", "The letter «{0}»"),
        ["Письмо без темы"] = ("Тақырыпсыз хат", "The letter without a subject"),
        ["{0} не отправлено: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности."] = (
            "{0} жіберілмеді: оған «{1}» саясаты тыйым салады.{2} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
            "{0} was not sent: the policy «{1}» forbids it.{2} Please contact the information security service."
        ),
        // Removable media
        ["Файл «{0}» убран со съёмного носителя по политике «{1}» и сохранён в карантине на этом компьютере. Обратитесь в службу информационной безопасности."] = (
            "«{0}» файлы «{1}» саясаты бойынша алынбалы тасымалдағыштан алынып, осы компьютердегі карантинге сақталды. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
            "The file «{0}» was taken off the removable medium by the policy «{1}» and kept in quarantine on this computer. Please contact the information security service."
        ),
        ["Съёмный носитель {0} заблокирован политикой защиты данных. У носителя нет серийного номера, поэтому доступ к нему открыть нельзя. Обратитесь в службу информационной безопасности."] = (
            "{0} алынбалы тасымалдағышы деректерді қорғау саясатымен бұғатталды. Тасымалдағыштың сериялық нөмірі жоқ, сондықтан оған қатынауды ашу мүмкін емес. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
            "The removable medium {0} is blocked by the data protection policy. It has no serial number, so access to it cannot be opened. Please contact the information security service."
        ),
        ["University DLP: носитель заблокирован"] = ("University DLP: тасымалдағыш бұғатталды", "University DLP: medium blocked"),
        ["Съёмный носитель {0} заблокирован политикой защиты данных"] = (
            "{0} алынбалы тасымалдағышы деректерді қорғау саясатымен бұғатталды",
            "The removable medium {0} is blocked by the data protection policy"
        ),
        [" и извлечён."] = (" және шығарылды.", " and ejected."),
        ["\n\nЗапросить у службы информационной безопасности доступ к этому носителю на этом компьютере?"] = (
            "\n\nАқпараттық қауіпсіздік қызметінен осы компьютерде осы тасымалдағышқа қатынау сұрау керек пе?",
            "\n\nAsk the information security service for access to this medium on this computer?"
        ),
        ["Запрос отправлен в службу информационной безопасности. Когда доступ откроют, придёт сообщение — тогда вставьте носитель заново."] = (
            "Сұрау ақпараттық қауіпсіздік қызметіне жіберілді. Қатынау ашылғанда хабарлама келеді — сонда тасымалдағышты қайта салыңыз.",
            "The request was sent to the information security service. When access is opened you will get a message; then insert the medium again."
        ),
        ["Доступ к съёмному носителю открыт до {0}. Вставьте носитель заново. Файлы, которые на него записывают, по-прежнему проверяются."] = (
            "Алынбалы тасымалдағышқа қатынау {0} дейін ашылды. Тасымалдағышты қайта салыңыз. Оған жазылатын файлдар бұрынғыдай тексеріледі.",
            "Access to the removable medium is open until {0}. Insert the medium again. Files written to it are still checked."
        ),
        ["Проверка уведомлений агента. Это сообщение закроется автоматически."] = (
            "Агент хабарландыруларын тексеру. Бұл хабарлама өздігінен жабылады.",
            "A test of the agent notices. This message closes by itself."
        ),
        // Indicators of recording and viewing
        ["Ведётся запись экрана (особый контроль)"] = ("Экран жазылып жатыр (ерекше бақылау)", "The screen is being recorded (special control)"),
        ["Экран просматривается службой ИБ (контроль)"] = ("Экранды АҚ қызметі көріп отыр (бақылау)", "The screen is being viewed by the IS service (control)"),
    };

    static string? forced = Normalize(Environment.GetEnvironmentVariable("DLP_NOTICE_LANGUAGE"));
    static (string Language, long At) cached = ("", 0);

    static string? Normalize(string? tag)
    {
        tag = (tag ?? "").Trim().ToLowerInvariant();
        return tag.StartsWith("kk") ? "kk" : tag.StartsWith("en") ? "en" : tag.StartsWith("ru") ? "ru" : null;
    }

    /// <summary>For the self-test: the language to use, or null for the language of the person.</summary>
    public static void Force(string? language) => forced = Normalize(language);

    /// <summary>The language of the person at the computer: ru, kk or en.</summary>
    public static string Language
    {
        get
        {
            if (forced != null)
                return forced;
            long now = Environment.TickCount64;
            if (cached.Language.Length > 0 && now - cached.At < 300_000)
                return cached.Language;
            string language = Normalize(UserLanguage()) ?? "ru";
            cached = (language, now);
            return language;
        }
    }

    /// <summary>
    /// The display language of the account at the console: the agent in that session reads its own culture; the
    /// service reads the part of the registry of that account (Control Panel\Desktop, then International).
    /// </summary>
    static string? UserLanguage()
    {
        try
        {
            if (System.Diagnostics.Process.GetCurrentProcess().SessionId != 0)
                return CultureInfo.CurrentUICulture.Name;
            string user = WatchOrders.AccountName(ServerTrustUser.Interactive());
            if (user.Length == 0)
                return null;
            string sid = ((SecurityIdentifier)new NTAccount(user).Translate(typeof(SecurityIdentifier))).Value;
            using var desktop = Registry.Users.OpenSubKey(sid + @"\Control Panel\Desktop");
            if (desktop?.GetValue("PreferredUILanguages") is string[] { Length: > 0 } preferred)
                return preferred[0];
            using var international = Registry.Users.OpenSubKey(sid + @"\Control Panel\International");
            return international?.GetValue("LocaleName") as string;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }

    /// <summary>A text in the language of the person, with {0}, {1}… filled in.</summary>
    public static string Say(string russian, params object?[] values)
    {
        string text = Language switch
        {
            "kk" when Table.TryGetValue(russian, out var t) => t.Kk,
            "en" when Table.TryGetValue(russian, out var t) => t.En,
            _ => russian,
        };
        return values.Length == 0 ? text : string.Format(CultureInfo.InvariantCulture, text, values);
    }

    /// <summary>Every Russian text has its Kazakh and English translation with the same placeholders (self-test).</summary>
    public static void Check()
    {
        foreach (var (russian, (kk, en)) in Table)
            foreach (string translated in new[] { kk, en })
                for (int i = 0; i < 4; i++)
                    if (russian.Contains("{" + i + "}") != translated.Contains("{" + i + "}"))
                        throw new Exception("Texts: placeholders differ in the translation of «" + russian + "»");
    }
}

/// <summary>The user name of the active console session, for the language of notices shown by the service.</summary>
static class ServerTrustUser
{
    public static string Interactive()
    {
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher("SELECT UserName FROM Win32_ComputerSystem");
            foreach (System.Management.ManagementObject item in searcher.Get())
                return item["UserName"] as string ?? "";
        }
        catch (Exception ex) when (ex is System.Management.ManagementException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { }
        return "";
    }
}
