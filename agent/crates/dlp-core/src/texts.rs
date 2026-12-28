//! What the agent tells the person, in Russian, Kazakh or English (ТЗ 2.1, AG-09). The language is the one of the
//! person at the computer: the display language of their Windows account (read from their part of the registry
//! when the agent runs as a service), or `DLP_NOTICE_LANGUAGE` (ru, kk, en). The Russian text is the key of its
//! translations; `{0}`, `{1}`… are filled in after translation. Names given by the officer (policies, reference
//! documents) stay as they were written.

use std::sync::Mutex;

use crate::{clock, session};

/// Russian text, Kazakh translation, English translation.
const TABLE: &[(&str, &str, &str)] = &[
    // What was found
    ("ИИН", "ЖСН", "IIN"),
    ("удостоверение личности или паспорт", "жеке куәлік немесе төлқұжат", "identity card or passport"),
    ("банковский счёт (IBAN)", "банк шоты (IBAN)", "bank account (IBAN)"),
    ("номер платёжной карты", "төлем картасының нөмірі", "payment card number"),
    ("пароли или ключи доступа", "құпиясөздер немесе қатынау кілттері", "passwords or access keys"),
    ("ключ ЭЦП", "ЭЦҚ кілті", "e-signature key"),
    ("учебная ведомость", "оқу ведомосі", "academic record"),
    ("гриф конфиденциальности", "құпиялылық белгісі", "confidentiality marking"),
    ("БИН", "БСН", "BIN"),
    ("номер телефона", "телефон нөмірі", "phone number"),
    ("персональные данные", "дербес деректер", "personal data"),
    ("медицинские сведения", "медициналық мәліметтер", "medical information"),
    ("фрагмент документа «{0}»", "«{0}» құжатының үзіндісі", "part of the document «{0}»"),
    ("данные из выгрузки «{0}»", "«{0}» жүктемесінің деректері", "data from the export «{0}»"),
    // Why a file could not be read
    ("файл или архив защищён паролем", "файл немесе мұрағат құпиясөзбен қорғалған", "the file or archive is password-protected"),
    ("файл повреждён", "файл зақымдалған", "the file is damaged"),
    ("формат файла не поддерживается", "файл пішімі қолдау көрсетілмейді", "the file format is not supported"),
    ("файл слишком большой для проверки", "файл тексеру үшін тым үлкен", "the file is too large to check"),
    ("в архиве слишком много файлов", "мұрағатта файлдар тым көп", "the archive holds too many files"),
    ("в архиве слишком много вложенных архивов", "мұрағатта кірістірілген мұрағаттар тым көп", "the archive holds too many nested archives"),
    ("проверка не уложилась во время", "тексеру уақытында аяқталмады", "the check did not finish in time"),
    ("в файле нет текста", "файлда мәтін жоқ", "the file has no text"),
    (
        "на компьютере не установлено распознавание текста",
        "компьютерде мәтінді тану орнатылмаған",
        "text recognition is not installed on this computer",
    ),
    ("файл не удалось прочитать", "файлды оқу мүмкін болмады", "the file could not be read"),
    ("нет доступа к файлу", "файлға қатынау жоқ", "there is no access to the file"),
    ("файл не удалось открыть", "файлды ашу мүмкін болмады", "the file could not be opened"),
    // Refusals in the browser
    (" Найдено: {0}.", " Табылды: {0}.", " Found: {0}."),
    (" Содержимое не проверено: {0}.", " Мазмұны тексерілмеді: {0}.", " Content not inspected: {0}."),
    (
        "Файл «{0}» не отправлен: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
        "«{0}» файлы жіберілмеді: оған «{1}» саясаты тыйым салады.{2} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The file «{0}» was not sent: the policy «{1}» forbids it.{2} Please contact the information security service.",
    ),
    ("Письмо «{0}»", "«{0}» хаты", "The letter «{0}»"),
    ("Письмо без темы", "Тақырыпсыз хат", "The letter without a subject"),
    ("Вставленное содержимое", "Қойылған мазмұн", "The pasted content"),
    ("Сообщение", "Хабарлама", "The message"),
    (
        "{0} не отправлено: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
        "{0} жіберілмеді: оған «{1}» саясаты тыйым салады.{2} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "{0} was not sent: the policy «{1}» forbids it.{2} Please contact the information security service.",
    ),
    // PL-04: held in the browser until the security officer approves it
    (
        "Файл «{0}» задержан: отправить его можно с разрешения службы информационной безопасности (политика «{1}»).{2} Запросите разрешение в этом окне.",
        "«{0}» файлы кідіртілді: оны ақпараттық қауіпсіздік қызметінің рұқсатымен жіберуге болады («{1}» саясаты).{2} Рұқсатты осы терезеде сұраңыз.",
        "The file «{0}» is held: it may be sent with the approval of the information security service (policy «{1}»).{2} Ask for the approval in this window.",
    ),
    (
        "{0} задержано: отправить его можно с разрешения службы информационной безопасности (политика «{1}»).{2} Запросите разрешение в этом окне.",
        "{0} кідіртілді: оны ақпараттық қауіпсіздік қызметінің рұқсатымен жіберуге болады («{1}» саясаты).{2} Рұқсатты осы терезеде сұраңыз.",
        "{0} is held: it may be sent with the approval of the information security service (policy «{1}»).{2} Ask for the approval in this window.",
    ),
    ("University DLP: решение по запросу", "University DLP: сұрау бойынша шешім", "University DLP: decision on your request"),
    (
        "Отправка «{0}» на {1} разрешена службой информационной безопасности до {2}. Повторите отправку.",
        "«{0}» мазмұнын {1} сайтына жіберуге ақпараттық қауіпсіздік қызметі {2} дейін рұқсат берді. Жіберуді қайталаңыз.",
        "Sending «{0}» to {1} is approved by the information security service until {2}. Send it again.",
    ),
    (
        "В отправке «{0}» на {1} служба информационной безопасности отказала: {2}",
        "«{0}» мазмұнын {1} сайтына жіберуден ақпараттық қауіпсіздік қызметі бас тартты: {2}",
        "The information security service refused to let «{0}» be sent to {1}: {2}",
    ),
    // Refusals on the clipboard, for all copied text or the desktop applications of AI services.
    (
        "Содержимое удалено из буфера обмена по политике «{0}».{1} Обратитесь в службу информационной безопасности.",
        "Мазмұн «{0}» саясаты бойынша алмасу буферінен өшірілді.{1} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The content was removed from the clipboard by policy «{0}».{1} Please contact the information security service.",
    ),
    (
        "Содержимое буфера обмена убрано: передавать его в «{0}» запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
        "Алмасу буферінің мазмұны алынып тасталды: оны «{0}» қолданбасына беруге «{1}» саясаты тыйым салады.{2} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The content of the clipboard was taken away: the policy «{1}» forbids passing it to «{0}».{2} Please contact the information security service.",
    ),
    (
        "Файл «{0}» убран из буфера обмена: передавать его в «{1}» запрещено политикой «{2}».{3} Обратитесь в службу информационной безопасности.",
        "«{0}» файлы алмасу буферінен алынып тасталды: оны «{1}» қолданбасына беруге «{2}» саясаты тыйым салады.{3} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The file «{0}» was taken off the clipboard: the policy «{2}» forbids passing it to «{1}».{3} Please contact the information security service.",
    ),
    (
        "Изображение убрано из буфера обмена: передавать его в «{0}» запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
        "Сурет алмасу буферінен алынып тасталды: оны «{0}» қолданбасына беруге «{1}» саясаты тыйым салады.{2} Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The picture was taken off the clipboard: the policy «{1}» forbids passing it to «{0}».{2} Please contact the information security service.",
    ),
    (
        " В других программах это содержимое снова будет в буфере обмена.",
        " Басқа бағдарламаларда бұл мазмұн алмасу буферінде қайтадан болады.",
        " In other programs this content will be on the clipboard again.",
    ),
    (
        "Скачивание файла «{0}» запрещено политикой «{1}». Файл перемещён в карантин. Обратитесь в службу информационной безопасности и сообщите номер {2}.",
        "«{0}» файлын жүктеп алуға «{1}» саясаты бойынша тыйым салынған. Файл карантинге ауыстырылды. Ақпараттық қауіпсіздік қызметіне хабарласып, {2} нөмірін айтыңыз.",
        "Policy «{1}» prohibits downloading «{0}». The file was moved to quarantine. Contact information security and quote reference {2}.",
    ),
    // Removable media
    (
        "Файл «{0}» убран со съёмного носителя по политике «{1}» и сохранён в карантине на этом компьютере. Обратитесь в службу информационной безопасности.",
        "«{0}» файлы «{1}» саясаты бойынша алынбалы тасымалдағыштан алынып, осы компьютердегі карантинге сақталды. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The file «{0}» was taken off the removable medium by the policy «{1}» and kept in quarantine on this computer. Please contact the information security service.",
    ),
    (
        "Файл «{0}» убран из папки облачного диска по политике «{1}» и сохранён в карантине на этом компьютере. Обратитесь в службу информационной безопасности.",
        "«{0}» файлы «{1}» саясаты бойынша бұлтты диск қалтасынан алынып, осы компьютердегі карантинге сақталды. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The file «{0}» was taken out of the cloud storage folder by the policy «{1}» and kept in quarantine on this computer. Please contact the information security service.",
    ),
    (
        "Файл «{0}» возвращён в папку облачного диска по решению службы информационной безопасности.",
        "«{0}» файлы ақпараттық қауіпсіздік қызметінің шешімі бойынша бұлтты диск қалтасына қайтарылды.",
        "The file «{0}» was given back to the cloud storage folder by decision of the information security service.",
    ),
    (
        "Файл «{0}» возвращён на съёмный носитель по решению службы информационной безопасности.",
        "«{0}» файлы ақпараттық қауіпсіздік қызметінің шешімі бойынша алынбалы тасымалдағышқа қайтарылды.",
        "The file «{0}» was given back to the removable medium by decision of the information security service.",
    ),
    (
        "Съёмный носитель {0} заблокирован политикой защиты данных. У носителя нет серийного номера, поэтому доступ к нему открыть нельзя. Обратитесь в службу информационной безопасности.",
        "{0} алынбалы тасымалдағышы деректерді қорғау саясатымен бұғатталды. Тасымалдағыштың сериялық нөмірі жоқ, сондықтан оған қатынауды ашу мүмкін емес. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The removable medium {0} is blocked by the data protection policy. It has no serial number, so access to it cannot be opened. Please contact the information security service.",
    ),
    ("University DLP: носитель заблокирован", "University DLP: тасымалдағыш бұғатталды", "University DLP: medium blocked"),
    (
        "Съёмный носитель {0} заблокирован политикой защиты данных",
        "{0} алынбалы тасымалдағышы деректерді қорғау саясатымен бұғатталды",
        "The removable medium {0} is blocked by the data protection policy",
    ),
    (" и извлечён.", " және шығарылды.", " and ejected."),
    (
        "\n\nЗапросить у службы информационной безопасности доступ к этому носителю на этом компьютере?",
        "\n\nАқпараттық қауіпсіздік қызметінен осы компьютерде осы тасымалдағышқа қатынау сұрау керек пе?",
        "\n\nAsk the information security service for access to this medium on this computer?",
    ),
    (
        "Съёмный носитель {0} заблокирован политикой защиты данных. Запросить доступ отсюда нельзя: сервер DLP больше не принимает этот компьютер. Обратитесь в службу информационной безопасности.",
        "{0} алынбалы тасымалдағышы деректерді қорғау саясатымен бұғатталды. Қатынауды осы жерден сұрау мүмкін емес: DLP сервері бұл компьютерді енді қабылдамайды. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The removable medium {0} is blocked by the data protection policy. Access cannot be requested from here: the DLP server no longer accepts this computer. Please contact the information security service.",
    ),
    (
        "Запрос сохранён: сейчас нет связи с сервером DLP, он уйдёт в службу информационной безопасности, когда связь появится. Когда доступ откроют, придёт сообщение — тогда вставьте носитель заново.",
        "Сұрау сақталды: қазір DLP серверімен байланыс жоқ, байланыс пайда болғанда ол ақпараттық қауіпсіздік қызметіне жіберіледі. Қатынау ашылғанда хабарлама келеді — сонда тасымалдағышты қайта салыңыз.",
        "The request is kept: there is no contact with the DLP server now, it goes to the information security service when contact is back. When access is opened you will get a message; then insert the medium again.",
    ),
    (
        "Запрос отправлен в службу информационной безопасности. Когда доступ откроют, придёт сообщение — тогда вставьте носитель заново.",
        "Сұрау ақпараттық қауіпсіздік қызметіне жіберілді. Қатынау ашылғанда хабарлама келеді — сонда тасымалдағышты қайта салыңыз.",
        "The request was sent to the information security service. When access is opened you will get a message; then insert the medium again.",
    ),
    (
        "Доступ к съёмному носителю открыт до {0}. Вставьте носитель заново. Файлы, которые на него записывают, по-прежнему проверяются.",
        "Алынбалы тасымалдағышқа қатынау {0} дейін ашылды. Тасымалдағышты қайта салыңыз. Оған жазылатын файлдар бұрынғыдай тексеріледі.",
        "Access to the removable medium is open until {0}. Insert the medium again. Files written to it are still checked.",
    ),
    (
        "Проверка уведомлений агента. Это сообщение закроется автоматически.",
        "Агент хабарландыруларын тексеру. Бұл хабарлама өздігінен жабылады.",
        "A test of the agent notices. This message closes by itself.",
    ),
    // Indicators of recording and viewing
    ("Ведётся запись экрана (особый контроль)", "Экран жазылып жатыр (ерекше бақылау)", "The screen is being recorded (special control)"),
    ("Экран просматривается службой ИБ (контроль)", "Экранды АҚ қызметі көріп отыр (бақылау)", "The screen is being viewed by the IS service (control)"),
    // Programs forbidden by a policy (MS-03)
    (
        "Программа «{0}» закрыта: её запуск на этом компьютере запрещён политикой «{1}». Обратитесь в службу информационной безопасности.",
        "«{0}» бағдарламасы жабылды: оны осы компьютерде іске қосуға «{1}» саясаты тыйым салады. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The program «{0}» was closed: the policy «{1}» forbids running it on this computer. Please contact the information security service.",
    ),
    (
        "Запуск программы «{0}» зарегистрирован по политике «{1}».",
        "«{0}» бағдарламасының іске қосылуы «{1}» саясаты бойынша тіркелді.",
        "The start of the program «{0}» was recorded by the policy «{1}».",
    ),
    // Self-protection (SP-01, AG-08)
    (
        "Удаление агента запускает специалист ИБ из консоли DLP.",
        "Агентті жоюды ақпараттық қауіпсіздік маманы DLP консолінен бастайды.",
        "An information security specialist starts agent removal from the DLP console.",
    ),
    // Mass export: many files within a short time (owner, 30.11.2026)
    ("на съёмный носитель", "алынбалы тасымалдағышқа", "to a removable medium"),
    ("в облачное хранилище", "бұлттық қоймаға", "to cloud storage"),
    ("через браузер", "браузер арқылы", "through the browser"),
    (
        "Массовая выгрузка {2}: {0} файлов за {1} мин. В карантин на этом компьютере помещено файлов: {3}. Обратитесь в службу информационной безопасности.",
        "Жаппай жүктеу {2}: {1} минутта {0} файл. Осы компьютердегі карантинге {3} файл орналастырылды. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "Mass export {2}: {0} files in {1} minutes. Files placed in quarantine on this computer: {3}. Please contact the information security service.",
    ),
    (
        "Массовая выгрузка через браузер: {0} файлов за {1} мин. Отправка текущего файла отклонена. Обратитесь в службу информационной безопасности.",
        "Браузер арқылы жаппай жүктеу: {1} минутта {0} файл. Ағымдағы файл жіберілмеді. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "Mass export through the browser: {0} files in {1} minutes. The current file was refused. Please contact the information security service.",
    ),
    (
        "Файл «{0}» не отправлен: массовая выгрузка — слишком много файлов за короткое время. Отправка файлов через браузер закрыта на {1} мин. Обратитесь в службу информационной безопасности.",
        "«{0}» файлы жіберілмеді: жаппай жүктеу — қысқа уақытта тым көп файл. Браузер арқылы файл жіберу {1} минутқа жабылды. Ақпараттық қауіпсіздік қызметіне хабарласыңыз.",
        "The file «{0}» was not sent: mass export — too many files in a short time. Sending files through the browser is closed for {1} min. Please contact the information security service.",
    ),
];

struct State {
    forced: Option<&'static str>,
    cached: Option<(&'static str, u64)>,
}

static STATE: Mutex<State> = Mutex::new(State { forced: None, cached: None });

fn normalize(tag: &str) -> Option<&'static str> {
    let tag = tag.trim().to_lowercase();
    if tag.starts_with("kk") {
        Some("kk")
    } else if tag.starts_with("en") {
        Some("en")
    } else if tag.starts_with("ru") {
        Some("ru")
    } else {
        None
    }
}

/// For tests: the language to use, or `None` for the language of the person.
pub fn force(language: Option<&str>) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.forced = language.and_then(normalize);
    state.cached = None;
}

/// The language of the person at the computer: «ru», «kk» or «en».
pub fn language() -> &'static str {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(forced) = state.forced {
        return forced;
    }
    if let Some(named) = std::env::var("DLP_NOTICE_LANGUAGE").ok().as_deref().and_then(normalize) {
        return named;
    }
    let now = clock::ticks();
    if let Some((language, at)) = state.cached {
        if now.saturating_sub(at) < 300_000 {
            return language;
        }
    }
    let language = user_language().as_deref().and_then(normalize).unwrap_or("ru");
    state.cached = Some((language, now));
    language
}

/// The display language of the account at the console: the agent in that session asks Windows; the service reads
/// the part of the registry of that account (Control Panel\Desktop, then International).
#[cfg(windows)]
fn user_language() -> Option<String> {
    use winreg::enums::HKEY_USERS;
    use winreg::RegKey;
    if session::current_session() != 0 {
        return own_language();
    }
    let user = session::interactive_user();
    if user.is_empty() {
        return None;
    }
    let sid = session::account_sid(&user)?;
    let users = RegKey::predef(HKEY_USERS);
    if let Ok(desktop) = users.open_subkey(format!("{sid}\\Control Panel\\Desktop")) {
        if let Ok(preferred) = desktop.get_value::<Vec<String>, _>("PreferredUILanguages") {
            if let Some(first) = preferred.into_iter().find(|language| !language.is_empty()) {
                return Some(first);
            }
        }
    }
    let international = users.open_subkey(format!("{sid}\\Control Panel\\International")).ok()?;
    international.get_value::<String, _>("LocaleName").ok()
}

#[cfg(windows)]
fn own_language() -> Option<String> {
    use windows::Win32::Globalization::{GetUserDefaultUILanguage, LCIDToLocaleName};
    let mut name = [0u16; 85];
    // SAFETY: the buffer is valid for its length; the API writes a NUL-terminated name into it.
    let length = unsafe { LCIDToLocaleName(GetUserDefaultUILanguage() as u32, Some(&mut name), 0) };
    (length > 1).then(|| String::from_utf16_lossy(&name[..length as usize - 1]))
}

#[cfg(not(windows))]
fn user_language() -> Option<String> {
    let _ = session::interactive_user;
    std::env::var("LANG").ok()
}

fn translated(russian: &str, language: &str) -> &'static str {
    // The table is small; a linear search costs less than building a map.
    for &(key, kk, en) in TABLE {
        if key == russian {
            return match language {
                "kk" => kk,
                "en" => en,
                _ => key,
            };
        }
    }
    ""
}

/// Puts the values in place of `{0}`, `{1}`… in one pass: a value that itself holds «{1}» (a file name may) is
/// left as it is.
fn fill(text: &str, values: &[&str]) -> String {
    let mut filled = String::with_capacity(text.len() + values.iter().map(|value| value.len()).sum::<usize>());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        filled.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let placeholder = after.find('}').and_then(|close| after[..close].parse::<usize>().ok().map(|index| (index, close)));
        match placeholder {
            Some((index, close)) if index < values.len() => {
                filled.push_str(values[index]);
                rest = &after[close + 1..];
            }
            _ => {
                filled.push('{');
                rest = after;
            }
        }
    }
    filled.push_str(rest);
    filled
}

/// A text in the language of the person, with `{0}`, `{1}`… filled in. A text without a translation stays Russian.
pub fn say(russian: &str, values: &[&str]) -> String {
    say_in(language(), russian, values)
}

/// As [`say`], in a language named by the caller.
pub fn say_in(language: &str, russian: &str, values: &[&str]) -> String {
    let text = match language {
        "kk" | "en" => match translated(russian, language) {
            "" => russian,
            found => found,
        },
        _ => russian,
    };
    fill(text, values)
}

/// Every Russian text has its Kazakh and English translation with the same placeholders.
pub fn check() -> Result<(), String> {
    for &(russian, kk, en) in TABLE {
        for translation in [kk, en] {
            if translation.is_empty() {
                return Err(format!("no translation of «{russian}»"));
            }
            for index in 0..4 {
                let mark = format!("{{{index}}}");
                if russian.contains(&mark) != translation.contains(&mark) {
                    return Err(format!("placeholders differ in the translation of «{russian}»"));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_text_is_translated_with_its_placeholders() {
        check().unwrap();
        let mut keys: Vec<&str> = TABLE.iter().map(|entry| entry.0).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), TABLE.len(), "a text is in the table twice");
    }

    #[test]
    fn the_person_is_told_in_their_language() {
        let text = "Файл «{0}» не отправлен: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.";
        assert_eq!(
            say_in("en", text, &["a.pdf", "ИИН", ""]),
            "The file «a.pdf» was not sent: the policy «ИИН» forbids it. Please contact the information security service."
        );
        assert!(say_in("kk", text, &["a.pdf", "ИИН", ""]).starts_with("«a.pdf» файлы жіберілмеді"));
        assert!(say_in("ru", text, &["a.pdf", "ИИН", ""]).starts_with("Файл «a.pdf» не отправлен"));
        // A text the table does not know stays as it was written.
        assert_eq!(say_in("en", "Название политики {0}", &["X"]), "Название политики X");
        // A value is never filled a second time, and a placeholder without a value stays visible.
        assert_eq!(say_in("ru", "Файл «{0}», политика «{1}»", &["отчёт {1}.txt", "ИИН"]), "Файл «отчёт {1}.txt», политика «ИИН»");
        assert_eq!(say_in("ru", "{0} и {1} {x}", &["a"]), "a и {1} {x}");
        force(Some("kk-KZ"));
        assert_eq!(language(), "kk");
        assert_eq!(say("ИИН", &[]), "ЖСН");
        force(None);
    }
}
