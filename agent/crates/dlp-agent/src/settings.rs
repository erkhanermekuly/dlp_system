//! The settings of the agent on this computer.
//!
//! Every setting has the name of an environment variable (`DLP_SERVER_URL`, `DLP_WATCH_DIRECTORIES`…). It is
//! taken, in this order, from the environment of the process (tests, a start by hand), from the group policy
//! (`HKLM\SOFTWARE\Policies\UniversityDlp\Agent`, see `installer\policy\UniversityDlp.admx`) and from what the
//! installer wrote (`HKLM\SOFTWARE\UniversityDlp\Agent`). The values found are put into the environment of the
//! process once, at the start, so that every part of the agent reads its settings the same way.

const POLICY_KEY: &str = r"SOFTWARE\Policies\UniversityDlp\Agent";
const INSTALLED_KEY: &str = r"SOFTWARE\UniversityDlp\Agent";
const TOKEN: &str = "DLP_ENROLLMENT_TOKEN";

/// What the sources hold, the most trusted first; a later source never replaces an earlier one, and an empty
/// value is no value.
fn merge(sources: &[Vec<(String, String)>]) -> Vec<(String, String)> {
    let mut merged: Vec<(String, String)> = Vec::new();
    for source in sources {
        for (name, value) in source {
            let name = name.to_ascii_uppercase();
            if name.starts_with("DLP_") && !value.trim().is_empty() && !merged.iter().any(|(known, _)| *known == name) {
                merged.push((name, value.trim().to_string()));
            }
        }
    }
    merged
}

#[cfg(windows)]
fn registry_values(key: &str) -> Vec<(String, String)> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY) else { return Vec::new() };
    key.enum_values()
        .filter_map(Result::ok)
        .filter_map(|(name, _)| key.get_value::<String, _>(&name).ok().map(|value| (name, value)))
        .collect()
}

#[cfg(not(windows))]
fn registry_values(_key: &str) -> Vec<(String, String)> {
    Vec::new()
}

/// Puts the settings of the group policy and of the installer into the environment of the process, where the
/// environment does not name them already. Called once, before any other thread starts.
pub fn load() {
    let own: Vec<(String, String)> = std::env::vars().filter(|(name, _)| name.to_ascii_uppercase().starts_with("DLP_")).collect();
    for (name, value) in merge(&[own, registry_values(POLICY_KEY), registry_values(INSTALLED_KEY)]) {
        if std::env::var_os(&name).is_none_or(|current| current.is_empty()) {
            std::env::set_var(&name, value);
        }
    }
}

/// The enrolment token configured on this computer: in the environment of the process, or put into the settings
/// of the group policy or of the installer since the agent started — those are read again, so that a computer whose
/// registration the server no longer knows registers with a new token without a restart.
pub fn enrollment_token() -> Option<String> {
    token_of(std::env::var(TOKEN).ok(), || vec![registry_values(POLICY_KEY), registry_values(INSTALLED_KEY)])
}

fn token_of(own: Option<String>, sources: impl FnOnce() -> Vec<Vec<(String, String)>>) -> Option<String> {
    if let Some(token) = own.map(|token| token.trim().to_string()).filter(|token| !token.is_empty()) {
        return Some(token);
    }
    let token = merge(&sources()).into_iter().find(|(name, _)| name == TOKEN).map(|(_, value)| value)?;
    // As if it had been there at the start: every part of the agent reads its settings from the environment.
    std::env::set_var(TOKEN, &token);
    Some(token)
}

/// Removes the enrolment token once the computer is registered: it is of no use any more and must not lie around
/// (a token given by group policy is the policy's to take away; it runs out by itself).
pub fn forget_enrollment_token() {
    std::env::remove_var(TOKEN);
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY};
        use winreg::RegKey;
        let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(key) = machine.open_subkey_with_flags(INSTALLED_KEY, KEY_SET_VALUE | KEY_WOW64_64KEY) {
            let _ = key.delete_value(TOKEN);
        }
        // An installation by the script of the C# agent kept the token in the environment of the service.
        let service = format!(r"SYSTEM\CurrentControlSet\Services\{}", dlp_core::SERVICE_NAME);
        if let Ok(key) = machine.open_subkey_with_flags(&service, winreg::enums::KEY_READ | KEY_SET_VALUE) {
            if let Ok(environment) = key.get_value::<Vec<String>, _>("Environment") {
                let kept: Vec<String> = environment.iter().filter(|line| !line.to_ascii_uppercase().starts_with("DLP_ENROLLMENT_TOKEN=")).cloned().collect();
                if kept.len() != environment.len() {
                    let _ = key.set_value("Environment", &kept);
                }
            }
        }
    }
}

/// A whole number setting within bounds; the default when it is absent or not a number.
pub fn number(name: &str, low: i64, high: i64, default: i64) -> i64 {
    std::env::var(name).ok().and_then(|value| value.trim().parse::<i64>().ok()).map_or(default, |value| value.clamp(low, high))
}

/// A list of folders separated by «;».
pub fn folders(name: &str) -> Vec<std::path::PathBuf> {
    std::env::var(name)
        .unwrap_or_default()
        .split(';')
        .map(str::trim)
        .filter(|folder| !folder.is_empty())
        .filter_map(|folder| std::path::absolute(folder).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
    }

    #[test]
    fn the_environment_comes_before_the_policy_and_the_policy_before_the_installer() {
        let merged = merge(&[
            pairs(&[("DLP_POLL_SECONDS", "5"), ("PATH", "x")]),
            pairs(&[("DLP_SERVER_URL", "https://policy.example"), ("dlp_poll_seconds", "30"), ("DLP_WATCH_DIRECTORIES", "  ")]),
            pairs(&[("DLP_SERVER_URL", "https://installer.example"), ("DLP_WATCH_DIRECTORIES", r"C:\Docs"), ("Other", "1")]),
        ]);
        assert_eq!(
            merged,
            pairs(&[("DLP_POLL_SECONDS", "5"), ("DLP_SERVER_URL", "https://policy.example"), ("DLP_WATCH_DIRECTORIES", r"C:\Docs")])
        );
    }

    #[test]
    fn the_enrollment_token_is_the_one_of_the_environment_or_one_put_into_the_settings_since() {
        let never = || -> Vec<Vec<(String, String)>> { panic!("the registry is read only when the environment has no token") };
        assert_eq!(token_of(Some(" T-1 ".into()), never), Some("T-1".into()));
        // Put by the group policy, or by a new installation, after the agent started.
        let token = token_of(None, || vec![pairs(&[("DLP_SERVER_URL", "https://dlp")]), pairs(&[("dlp_enrollment_token", "T-2")])]);
        assert_eq!(token.as_deref(), Some("T-2"));
        assert_eq!(std::env::var(TOKEN).as_deref(), Ok("T-2"));
        std::env::remove_var(TOKEN);
        assert_eq!(token_of(Some(String::new()), || vec![pairs(&[("DLP_ENROLLMENT_TOKEN", "  ")])]), None);
        assert!(std::env::var(TOKEN).is_err());
    }

    #[test]
    fn numbers_stay_within_their_bounds() {
        std::env::set_var("DLP_TEST_NUMBER", "900");
        assert_eq!(number("DLP_TEST_NUMBER", 5, 300, 60), 300);
        std::env::set_var("DLP_TEST_NUMBER", "many");
        assert_eq!(number("DLP_TEST_NUMBER", 5, 300, 60), 60);
        std::env::remove_var("DLP_TEST_NUMBER");
        assert_eq!(number("DLP_TEST_NUMBER", 5, 300, 60), 60);
    }
}
