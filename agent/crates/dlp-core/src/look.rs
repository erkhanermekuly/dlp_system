//! What the person at the computer sees of the protection, as the security officer sets it in the console: the window
//! that tells about a refusal (its title, text and warning in Russian and Kazakh, how long it stays) and the watermark
//! over the screen (ФИО, computer, address, date and time). The settings travel with the policies; the agent keeps
//! them under the protection of the computer (`look.bin`) so the helpers in the session of the person read them too.

use std::io;
use std::path::Path;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fsx;

/// The file that keeps the settings beside the policies.
pub const FILE: &str = "look.bin";

/// The window about a refusal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Notice {
    pub title_ru: String,
    pub title_kk: String,
    pub text_ru: String,
    pub text_kk: String,
    pub warning_ru: String,
    pub warning_kk: String,
    /// How long the window stays before it closes by itself, in seconds.
    pub seconds: u32,
}

impl Default for Notice {
    fn default() -> Notice {
        Notice {
            title_ru: "Действие заблокировано".into(),
            title_kk: "Әрекет бұғатталды".into(),
            text_ru: "Отправка данных заблокирована политикой безопасности университета.".into(),
            text_kk: "Деректерді жіберу университеттің қауіпсіздік саясатымен бұғатталды.".into(),
            warning_ru: "Передача персональных и конфиденциальных данных во внешние сервисы нарушает внутренние правила университета и закон о персональных данных. Событие зарегистрировано.".into(),
            warning_kk: "Дербес және құпия деректерді сыртқы сервистерге беру университеттің ішкі ережелерін және дербес деректер туралы заңды бұзады. Оқиға тіркелді.".into(),
            seconds: 15,
        }
    }
}

/// The watermark over the screen.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Watermark {
    pub enabled: bool,
    /// The text, with {user} {computer} {ip} {date} {time} {domain} put in; «\n» starts a line.
    pub text: String,
    pub font: String,
    pub font_size: u32,
    /// 0–100: how much of the screen behind it the text covers.
    pub opacity: u32,
    /// Degrees, counter-clockwise.
    pub angle: i32,
    /// The distance between the copies of the text, in pixels.
    pub step_x: u32,
    pub step_y: u32,
    /// «#RRGGBB».
    pub color: String,
}

impl Default for Watermark {
    fn default() -> Watermark {
        Watermark {
            enabled: false,
            text: "{user}\n{computer} {ip}\n{date} {time}".into(),
            font: "Segoe UI".into(),
            font_size: 16,
            opacity: 12,
            angle: 30,
            step_x: 420,
            step_y: 260,
            color: "#808080".into(),
        }
    }
}

impl Watermark {
    /// The colour as red, green and blue; grey when the setting is not a colour.
    pub fn rgb(&self) -> (u8, u8, u8) {
        let hex = self.color.trim().trim_start_matches('#');
        if hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            let part = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).unwrap_or(128);
            return (part(0), part(2), part(4));
        }
        (128, 128, 128)
    }

    /// The text with the facts of this moment put in.
    pub fn fill(&self, facts: &[(&str, &str)]) -> String {
        let mut text = self.text.replace("\\n", "\n");
        for (name, value) in facts {
            text = text.replace(&format!("{{{name}}}"), value);
        }
        text
    }
}

/// Everything the person sees of the protection.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Look {
    pub notice: Notice,
    pub watermark: Watermark,
}

impl Look {
    /// Reads the settings out of the answer of the server about the policies; what it does not name keeps its default.
    pub fn from_answer(answer: &Value) -> Look {
        Look {
            notice: answer.get("user_notice").and_then(|value| serde_json::from_value(value.clone()).ok()).unwrap_or_default(),
            watermark: answer.get("watermark").and_then(|value| serde_json::from_value(value.clone()).ok()).unwrap_or_default(),
        }
    }
}

static CURRENT: RwLock<Option<Look>> = RwLock::new(None);

/// The settings in force in this process.
pub fn current() -> Look {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default()
}

/// Puts the settings of the answer in force and keeps them for the helpers of the agent.
pub fn apply(answer: &Value, root: &Path) -> io::Result<Look> {
    let look = Look::from_answer(answer);
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(look.clone());
    let bytes = serde_json::to_vec(&look).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    fsx::write_protected(&root.join(FILE), &bytes)?;
    Ok(look)
}

/// The settings kept by the agent (a helper in the session of the person reads them); defaults when there are none.
pub fn load(root: &Path) -> Look {
    let look: Look = fsx::read_protected(&root.join(FILE)).ok().flatten().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(look.clone());
    look
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_settings_of_the_console_are_read_and_what_is_missing_keeps_its_default() {
        let look = Look::from_answer(&json!({"user_notice": {"title_ru": "Стоп", "seconds": 30}, "watermark": {"enabled": true, "opacity": 20, "color": "#ff0000"}}));
        assert_eq!((look.notice.title_ru.as_str(), look.notice.title_kk.as_str(), look.notice.seconds), ("Стоп", "Әрекет бұғатталды", 30));
        assert!(look.watermark.enabled && look.watermark.opacity == 20 && look.watermark.rgb() == (255, 0, 0) && look.watermark.font_size == 16);
        assert_eq!(Look::from_answer(&json!({"policies": []})), Look::default());
        assert_eq!(Watermark { color: "red".into(), ..Watermark::default() }.rgb(), (128, 128, 128));
    }

    #[test]
    fn the_text_of_the_watermark_is_filled_with_the_facts() {
        let mark = Watermark { text: "{user} · {computer}\\n{ip} {date} {time} {unknown}".into(), ..Watermark::default() };
        assert_eq!(
            mark.fill(&[("user", "KAZTBU\\aigerim"), ("computer", "BUH-01"), ("ip", "10.0.1.5"), ("date", "24.11.2026"), ("time", "11:30")]),
            "KAZTBU\\aigerim · BUH-01\n10.0.1.5 24.11.2026 11:30 {unknown}"
        );
    }

    #[test]
    fn the_settings_are_kept_for_the_helpers() {
        let folder = std::env::temp_dir().join(format!("dlp-look-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let look = apply(&json!({"watermark": {"enabled": true, "text": "{user}"}}), &folder).unwrap();
        assert_eq!(load(&folder), look);
        let _ = std::fs::remove_dir_all(&folder);
    }
}
