//! Folders the clients of cloud storage keep in step with the cloud: OneDrive, Google Drive, Dropbox, Yandex Disk,
//! Mail.ru Cloud, iCloud Drive.
//!
//! A file written into such a folder leaves the computer by itself, without a browser and without a removable
//! medium: the client of the storage uploads it. The agent therefore treats these folders as a place of their own
//! («location: cloud» of a file policy): what is written there is reported as written to a cloud folder, read like any
//! file, and — when a rule blocks — moved into quarantine, as on a removable medium.
//!
//! Where the folders are is found for the person at the computer: OneDrive names its folders in the registry of the
//! account, Dropbox in a file of its own, the others keep a folder of a known name in the profile; Google Drive may
//! also show itself as a disk of its own. An installation may name more folders (`DLP_CLOUD_FOLDERS`). What is found
//! is a best effort, said as such: a client installed into a folder of another name is not known until it is named.

use std::path::{Path, PathBuf};

use serde_json::Value;

/// Folders an installation names in addition to those found: «D:\Sync\Team=onedrive;E:\Shared», the client after «=».
pub const FOLDERS_SWITCH: &str = "DLP_CLOUD_FOLDERS";
/// «off»: the folders of the person at the computer are not looked for; only those the installation names count.
pub const DISCOVERY_SWITCH: &str = "DLP_CLOUD_DISCOVERY";

/// A file policy about the folders of cloud storage («location: cloud»), whatever its mode. Only while one is in
/// force does the agent look for these folders and watch them: the officer asked for it by publishing the rule.
pub fn rule(policy: &Value) -> bool {
    dlp_core::json::text(policy, "channel") == "file" && dlp_core::json::text(policy, "location") == "cloud"
}

fn discovery_enabled() -> bool {
    !matches!(std::env::var(DISCOVERY_SWITCH).map(|value| value.trim().to_ascii_lowercase()).as_deref(), Ok("off" | "false" | "0" | "no"))
}

/// A folder a client of cloud storage synchronises.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudFolder {
    pub path: PathBuf,
    /// «onedrive», «google_drive», «dropbox», «yandex_disk», «mailru_cloud», «icloud»; «cloud» when not known.
    pub provider: String,
}

/// The person the folders are looked for: the folder of the profile and the key of the account in the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub profile: PathBuf,
    pub sid: String,
}

/// Folders of a known name in the profile, and whose client keeps them.
const KNOWN_FOLDERS: [(&str, &str); 6] = [
    ("Dropbox", "dropbox"),
    ("Google Drive", "google_drive"),
    ("YandexDisk", "yandex_disk"),
    ("Yandex.Disk", "yandex_disk"),
    ("Cloud Mail.Ru", "mailru_cloud"),
    ("iCloudDrive", "icloud"),
];

/// What the clients keep in their folders for themselves: never a document of the person.
const CLIENT_FOLDERS: [&str; 4] = [".dropbox.cache", ".tmp.drivedownload", ".tmp.driveupload", ".sync"];
const CLIENT_FILES: [&str; 3] = ["desktop.ini", ".dropbox", ".ds_store"];

fn provider_name(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    if !name.is_empty() && name.len() <= 40 && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
        name
    } else {
        "cloud".to_string()
    }
}

/// The folders an installation names; one that is not there now is kept all the same and watched once it appears.
pub fn from_setting(setting: &str) -> Vec<CloudFolder> {
    let mut folders = Vec::new();
    for entry in setting.split(';').map(str::trim).filter(|entry| !entry.is_empty()) {
        // «C:\Sync=onedrive»: the last «=» parts the client from the path (a path may hold one).
        let (path, provider) = match entry.rsplit_once('=') {
            Some((path, provider)) if !provider.contains(['\\', '/', ':']) => (path.trim(), provider),
            _ => (entry, ""),
        };
        if let Ok(path) = std::path::absolute(path) {
            push(&mut folders, path, &provider_name(provider));
        }
    }
    folders
}

fn key(path: &Path) -> String {
    path.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase()
}

/// Whether `inner` is `outer` itself or lies inside it.
fn within(inner: &str, outer: &str) -> bool {
    inner == outer || (inner.starts_with(outer) && inner[outer.len()..].starts_with(['\\', '/']))
}

/// Adds a folder unless it, or a folder that holds it, is there already; a folder it holds gives way to it.
fn push(folders: &mut Vec<CloudFolder>, path: PathBuf, provider: &str) {
    let new = key(&path);
    if new.is_empty() || folders.iter().any(|known| within(&new, &key(&known.path))) {
        return;
    }
    folders.retain(|known| !within(&key(&known.path), &new));
    folders.push(CloudFolder { path, provider: provider.to_string() });
}

/// The folders of Dropbox as its client writes them down («info.json» in its folder of settings).
fn dropbox_folders(settings: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string(settings.join("Dropbox").join("info.json")) else { return Vec::new() };
    let Ok(info) = serde_json::from_str::<Value>(&text) else { return Vec::new() };
    ["personal", "business"].iter().filter_map(|account| info.get(*account)?.get("path")?.as_str()).filter(|path| !path.is_empty()).map(PathBuf::from).collect()
}

/// The folders found for an account. `onedrive` are the folders OneDrive names in the registry of the account and
/// `volumes` the disks a client shows as its own (Google Drive): both come from the system, see [`found`].
pub fn discover(account: &Account, onedrive: &[PathBuf], volumes: &[PathBuf]) -> Vec<CloudFolder> {
    let mut folders = Vec::new();
    let present = |path: &Path| path.is_dir();
    for path in onedrive.iter().filter(|path| present(path)) {
        push(&mut folders, path.clone(), "onedrive");
    }
    for settings in [account.profile.join("AppData").join("Local"), account.profile.join("AppData").join("Roaming")] {
        for path in dropbox_folders(&settings).into_iter().filter(|path| present(path)) {
            push(&mut folders, path, "dropbox");
        }
    }
    for (name, provider) in KNOWN_FOLDERS {
        let path = account.profile.join(name);
        if present(&path) {
            push(&mut folders, path, provider);
        }
    }
    for path in volumes.iter().filter(|path| present(path)) {
        push(&mut folders, path.clone(), "google_drive");
    }
    folders
}

/// The folder a path lies in, when it lies in one of them.
pub fn folder_of<'a>(folders: &'a [CloudFolder], path: &str) -> Option<&'a CloudFolder> {
    let path = path.trim_end_matches(['\\', '/']).to_lowercase();
    folders.iter().find(|folder| within(&path, &key(&folder.path)))
}

/// A file the client of the storage keeps for itself (its cache, its marks of a folder): not a document.
pub fn client_file(path: &Path) -> bool {
    let named = |name: &std::ffi::OsStr, list: &[&str]| list.iter().any(|known| name.to_string_lossy().eq_ignore_ascii_case(known));
    path.file_name().is_some_and(|name| named(name, &CLIENT_FILES)) || path.components().any(|part| named(part.as_os_str(), &CLIENT_FOLDERS))
}

#[cfg(windows)]
mod system {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use dlp_core::session;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    use winreg::RegKey;

    use super::Account;

    const DRIVE_FIXED: u32 = 3;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

    /// The person at the console: their profile folder and the key of their account, as Windows keeps them.
    pub fn account_at_console() -> Option<Account> {
        let user = session::interactive_user();
        if user.is_empty() {
            return None;
        }
        let sid = session::account_sid(&user)?;
        let profiles = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}")).ok()?;
        let profile: String = profiles.get_value("ProfileImagePath").ok()?;
        (!profile.is_empty()).then(|| Account { profile: PathBuf::from(profile), sid })
    }

    /// The folders OneDrive keeps for the accounts signed in to it («UserFolder» of every account of the client).
    pub fn onedrive_folders(account: &Account) -> Vec<PathBuf> {
        let Ok(accounts) = RegKey::predef(HKEY_USERS).open_subkey(format!(r"{}\Software\Microsoft\OneDrive\Accounts", account.sid)) else { return Vec::new() };
        accounts
            .enum_keys()
            .flatten()
            .filter_map(|name| accounts.open_subkey(name).ok()?.get_value::<String, _>("UserFolder").ok())
            .filter(|folder| !folder.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    /// Fixed disks a client of cloud storage shows as its own: Google Drive names its disk «Google Drive».
    pub fn cloud_volumes() -> Vec<PathBuf> {
        let mut found = Vec::new();
        // SAFETY: the call takes no arguments and returns a mask of the drive letters.
        let mask = unsafe { GetLogicalDrives() };
        for letter in 0..26u8 {
            if mask & (1 << letter) == 0 {
                continue;
            }
            let root = format!("{}:\\", char::from(b'A' + letter));
            let wide: Vec<u16> = Path::new(&root).as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            // SAFETY: the path is NUL-terminated and outlives both calls; the buffer is valid for its length.
            let label = unsafe {
                if GetDriveTypeW(PCWSTR(wide.as_ptr())) != DRIVE_FIXED {
                    continue;
                }
                let mut label = [0u16; 64];
                if GetVolumeInformationW(PCWSTR(wide.as_ptr()), Some(&mut label), None, None, None, None).is_err() {
                    continue;
                }
                let length = label.iter().position(|unit| *unit == 0).unwrap_or(label.len());
                String::from_utf16_lossy(&label[..length])
            };
            if label.trim().eq_ignore_ascii_case("Google Drive") {
                found.push(PathBuf::from(root));
            }
        }
        found
    }

    /// A file that is in the cloud only: opening it would make the client download it.
    pub fn online_only(path: &Path) -> bool {
        std::fs::symlink_metadata(path)
            .is_ok_and(|metadata| metadata.file_attributes() & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0)
    }
}

#[cfg(not(windows))]
mod system {
    use std::path::{Path, PathBuf};

    use super::Account;

    // Stage 2 (Linux, macOS) brings the clients of those systems.
    pub fn account_at_console() -> Option<Account> {
        None
    }

    pub fn onedrive_folders(_account: &Account) -> Vec<PathBuf> {
        Vec::new()
    }

    pub fn cloud_volumes() -> Vec<PathBuf> {
        Vec::new()
    }

    pub fn online_only(_path: &Path) -> bool {
        false
    }
}

pub use system::online_only;

/// The cloud folders of the person at the computer now, with those the installation names. Empty while nobody is at
/// the computer and the installation names none.
pub fn found() -> Vec<CloudFolder> {
    let mut folders = from_setting(&std::env::var(FOLDERS_SWITCH).unwrap_or_default());
    if !discovery_enabled() {
        return folders;
    }
    if let Some(account) = system::account_at_console() {
        for folder in discover(&account, &system::onedrive_folders(&account), &system::cloud_volumes()) {
            push(&mut folders, folder.path, &folder.provider);
        }
    }
    folders
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("dlp-media-cloud-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn found_in(folders: &[CloudFolder]) -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = folders.iter().map(|folder| (folder.path.file_name().unwrap().to_string_lossy().into_owned(), folder.provider.clone())).collect();
        found.sort();
        found
    }

    #[test]
    fn the_folders_of_the_clients_are_found_in_the_profile_of_the_person() {
        let profile = scratch("profile");
        for name in ["YandexDisk", "Cloud Mail.Ru", "Documents", "OneDrive - KazUTB", "Work Dropbox"] {
            fs::create_dir_all(profile.join(name)).unwrap();
        }
        // Dropbox writes its folders down itself; one of them is not there any more.
        fs::create_dir_all(profile.join("AppData").join("Local").join("Dropbox")).unwrap();
        let info = serde_json::json!({"personal": {"path": profile.join("Work Dropbox")}, "business": {"path": profile.join("Gone")}});
        fs::write(profile.join("AppData").join("Local").join("Dropbox").join("info.json"), info.to_string()).unwrap();
        let account = Account { profile: profile.clone(), sid: "S-1-5-21-0".into() };
        let onedrive = [profile.join("OneDrive - KazUTB"), profile.join("OneDrive - Old")];

        let folders = discover(&account, &onedrive, &[]);
        assert_eq!(
            found_in(&folders),
            vec![
                ("Cloud Mail.Ru".to_string(), "mailru_cloud".to_string()),
                ("OneDrive - KazUTB".to_string(), "onedrive".to_string()),
                ("Work Dropbox".to_string(), "dropbox".to_string()),
                ("YandexDisk".to_string(), "yandex_disk".to_string()),
            ]
        );
        // A file is of the folder it lies in, whatever the case of its path; a folder of a longer name is another one.
        let inside = profile.join("onedrive - kazutb").join("Отчёты").join("список.xlsx");
        assert_eq!(folder_of(&folders, &inside.to_string_lossy()).map(|folder| folder.provider.as_str()), Some("onedrive"));
        assert_eq!(folder_of(&folders, &profile.join("YandexDisk").to_string_lossy()).map(|folder| folder.provider.as_str()), Some("yandex_disk"));
        assert_eq!(folder_of(&folders, &profile.join("YandexDisk2").join("a.txt").to_string_lossy()), None);
        assert_eq!(folder_of(&folders, &profile.join("Documents").join("a.txt").to_string_lossy()), None);
        fs::remove_dir_all(&profile).unwrap();
    }

    #[test]
    fn the_folders_an_installation_names_are_taken_with_their_client() {
        let named = from_setting(r" C:\Sync\Team=OneDrive ; D:\Shared ;; C:\Sync\Team\Inner=dropbox ; E:\a=b\c ; F:\Odd=наш диск ");
        let listed: Vec<(String, &str)> = named.iter().map(|folder| (folder.path.to_string_lossy().into_owned(), folder.provider.as_str())).collect();
        // A folder inside a named one is not named twice; a name that is not a plain word is «cloud».
        assert_eq!(listed, vec![(r"C:\Sync\Team".to_string(), "onedrive"), (r"D:\Shared".to_string(), "cloud"), (r"E:\a=b\c".to_string(), "cloud"), (r"F:\Odd".to_string(), "cloud")]);
        assert!(from_setting("").is_empty());
        // The outer folder named later takes the place of the inner one named first.
        let widened = from_setting(r"C:\Sync\Team\Inner=dropbox;C:\Sync=onedrive");
        assert_eq!(widened.len(), 1);
        assert_eq!((widened[0].path.to_string_lossy().into_owned(), widened[0].provider.as_str()), (r"C:\Sync".to_string(), "onedrive"));
    }

    #[test]
    fn what_a_client_keeps_for_itself_is_not_a_document() {
        for path in [r"C:\Users\a\Dropbox\.dropbox.cache\2026\x.tmp", r"C:\Users\a\OneDrive\desktop.ini", r"G:\.tmp.driveupload\123", r"C:\Users\a\Dropbox\.dropbox"] {
            assert!(client_file(Path::new(path)), "{path}");
        }
        for path in [r"C:\Users\a\Dropbox\Отчёт.docx", r"C:\Users\a\OneDrive\Desktop\ini.txt", r"G:\My Drive\список.xlsx"] {
            assert!(!client_file(Path::new(path)), "{path}");
        }
    }
}
