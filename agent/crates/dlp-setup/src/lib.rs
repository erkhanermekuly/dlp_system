//! The custom action of the installer of the agent (`agent\installer\Package.wxs`).
//!
//! When the package is opened by hand, its window asks for the enrolment token. Before Windows is asked for
//! administrator rights, `PrepareInstall` looks at what was typed — as the user who installs, not as the system:
//!
//! * the token is freed of the spaces and quotation marks a copy brings, and must look like a token;
//! * the server must answer at its HTTPS address or at an HTTP loopback address on this computer.
//! * the folders whose files the agent watches (desktop, documents, downloads) are found here, because the rights
//!   may be given by another account, and its folders are not the ones.
//!
//! The verdict goes into the property `DlpCheck` (`ok`, `token`, `shape`, `address`, `server`); the window shows the
//! reason and stays open unless it is `ok`. A silent installation (`/qn`, group policy) shows no window and runs
//! none of this: its settings come with the command or inside the package.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// How long the server is waited for.
const PATIENCE: Duration = Duration::from_secs(4);

/// What the window does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ready,
    NoToken,
    NotToken,
    NotAddress,
    NoServer,
}

impl Verdict {
    /// The value of the property `DlpCheck` the window of the installer tells the reasons apart by.
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Ready => "ok",
            Verdict::NoToken => "token",
            Verdict::NotToken => "shape",
            Verdict::NotAddress => "address",
            Verdict::NoServer => "server",
        }
    }
}

/// What was typed or pasted as the token, without what a copy brings around it.
pub fn token_of(typed: &str) -> String {
    typed.trim_matches(|sign: char| sign.is_whitespace() || matches!(sign, '"' | '\'' | '«' | '»' | '“' | '”')).to_string()
}

/// The server issues 32 random bytes in the URL alphabet of base64; anything else was not copied from the console.
pub fn is_token(token: &str) -> bool {
    token.len() >= 16 && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// The server address, host and port. An omitted scheme defaults to HTTPS. Explicit HTTP is allowed on loopback.
pub fn server_of(typed: &str) -> Option<(String, String, u16)> {
    let typed = typed.trim();
    let (scheme, authority, default_port) = match typed.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => ("https", rest, 443),
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => ("http", rest, 80),
        Some(_) => return None,
        None => ("https", typed, 443),
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains(|sign: char| sign.is_whitespace() || sign == '@') {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // An IPv6 address stands in brackets: [::1]:8443.
        let (host, tail) = rest.split_once(']')?;
        (host, if tail.is_empty() { None } else { Some(tail.strip_prefix(':')?) })
    } else {
        if authority.contains(['[', ']']) {
            return None;
        }
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) => port.parse::<u16>().ok().filter(|port| *port != 0)?,
        Some(_) => return None,
        None => default_port,
    };
    if host.is_empty() || host.contains(':') != authority.starts_with('[') {
        return None;
    }
    if scheme == "http" && !(host.eq_ignore_ascii_case("localhost") || host == "::1" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())) {
        return None;
    }
    Some((format!("{scheme}://{authority}"), host.to_string(), port))
}

/// True when something listens at the address.
pub fn answers(host: &str, port: u16, patience: Duration) -> bool {
    let Ok(addresses) = (host, port).to_socket_addrs() else { return false };
    let deadline = Instant::now() + patience;
    for address in addresses {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if TcpStream::connect_timeout(&address, left).is_ok() {
            return true;
        }
    }
    false
}

/// What the package finds on the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// No agent.
    New,
    /// Another package of the agent (an older version, or this version built again): it is replaced and keeps its
    /// registration, so the token may be left out.
    Replaced,
    /// This very package: nothing is installed again, only a new token is written for a computer that has not
    /// registered. The address the installed agent uses is not known here (its settings are closed to the user), so
    /// the server is not asked.
    Installed,
}

/// The verdict on what the window holds, with the token and the address put in order.
pub fn examine(token: &str, server: &str, standing: Standing, answers: impl Fn(&str, u16) -> bool) -> (Verdict, String, String) {
    let token = token_of(token);
    let shape = if token.is_empty() {
        if standing == Standing::Replaced { Verdict::Ready } else { Verdict::NoToken }
    } else if is_token(&token) {
        Verdict::Ready
    } else {
        Verdict::NotToken
    };
    if standing == Standing::Installed {
        return (shape, token, server.trim().to_string());
    }
    let Some((address, host, port)) = server_of(server) else { return (Verdict::NotAddress, token, server.trim().to_string()) };
    let verdict = if shape != Verdict::Ready {
        shape
    } else if answers(&host, port) {
        Verdict::Ready
    } else {
        Verdict::NoServer
    };
    (verdict, token, address)
}

#[cfg(windows)]
mod installer {
    use super::{answers, examine, Standing, Verdict, PATIENCE};
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::System::ApplicationInstallationAndServicing::{MsiGetPropertyW, MsiSetPropertyW, MSIHANDLE};
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, KF_FLAG_DEFAULT};

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn property(install: MSIHANDLE, name: &str) -> String {
        let name = wide(name);
        let mut none = [0u16; 1];
        let mut length = 0u32;
        // The first call tells the length (without the closing zero), the second one reads.
        // SAFETY: the buffers live through the calls and their lengths are the ones passed.
        unsafe {
            MsiGetPropertyW(install, PCWSTR(name.as_ptr()), Some(PWSTR(none.as_mut_ptr())), Some(&mut length));
            let mut value = vec![0u16; length as usize + 1];
            let mut room = value.len() as u32;
            if MsiGetPropertyW(install, PCWSTR(name.as_ptr()), Some(PWSTR(value.as_mut_ptr())), Some(&mut room)) != 0 {
                return String::new();
            }
            String::from_utf16_lossy(&value[..(room as usize).min(value.len())])
        }
    }

    fn set_property(install: MSIHANDLE, name: &str, value: &str) {
        let (name, value) = (wide(name), wide(value));
        // SAFETY: both strings end with a zero and live through the call.
        unsafe {
            MsiSetPropertyW(install, PCWSTR(name.as_ptr()), PCWSTR(value.as_ptr()));
        }
    }

    /// A folder of the user who installs, where Windows keeps it now (it may have been moved to OneDrive).
    fn folder(id: &GUID) -> Option<String> {
        // SAFETY: the path Windows returns is read before it is freed, once.
        unsafe {
            let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
            let text = path.to_string().ok();
            CoTaskMemFree(Some(path.as_ptr() as *const core::ffi::c_void));
            text.filter(|text| std::path::Path::new(text).is_dir())
        }
    }

    fn prepare(install: MSIHANDLE) -> Verdict {
        let standing = if !property(install, "Installed").is_empty() {
            Standing::Installed
        } else if !property(install, "WIX_UPGRADE_DETECTED").is_empty() {
            Standing::Replaced
        } else {
            Standing::New
        };
        let local = standing != Standing::Installed && property(install, "DLPLOCALSERVER") == "1";
        let address = if local { "http://127.0.0.1:8000".to_string() } else { property(install, "SERVERURL") };
        let (verdict, token, server) = examine(&property(install, "ENROLLMENTTOKEN"), &address, standing, |host, port| answers(host, port, PATIENCE));
        set_property(install, "ENROLLMENTTOKEN", &token);
        if standing == Standing::Installed {
            return verdict;
        }
        set_property(install, "DlpCheckedServer", &server);
        if !local || verdict == Verdict::Ready {
            set_property(install, "SERVERURL", &server);
        }
        if property(install, "WATCHDIRECTORIES").trim().is_empty() {
            let mut folders: Vec<String> = Vec::new();
            for found in [&FOLDERID_Desktop, &FOLDERID_Documents, &FOLDERID_Downloads].into_iter().filter_map(folder) {
                if !folders.iter().any(|known| known.eq_ignore_ascii_case(&found)) {
                    folders.push(found);
                }
            }
            set_property(install, "WATCHDIRECTORIES", &folders.join(";"));
        }
        verdict
    }

    /// Called by the window of the installer when «Установить» is pressed. It never fails the installation: when
    /// something here goes wrong, the installation goes on as a silent one would.
    #[no_mangle]
    #[allow(non_snake_case)]
    pub extern "system" fn PrepareInstall(install: u32) -> u32 {
        let verdict = std::panic::catch_unwind(|| prepare(MSIHANDLE(install))).unwrap_or(Verdict::Ready);
        set_property(MSIHANDLE(install), "DlpCheck", verdict.name());
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "-Zx3kQ0a_9LhVtYw2uPq7RmCeB5nGdS1fJ8oIiAaXyE";

    #[test]
    fn a_pasted_token_loses_what_the_copy_brought() {
        assert_eq!(token_of(&format!("  \"{TOKEN}\"\r\n")), TOKEN);
        assert_eq!(token_of(&format!("«{TOKEN}»")), TOKEN);
        assert_eq!(token_of("   "), "");
        assert!(is_token(TOKEN));
        assert!(!is_token("короткий"));
        assert!(!is_token("abcdefghijklmnop qrstuvwxyz"));
        assert!(!is_token("https://192.168.1.10:8443"));
    }

    #[test]
    fn the_address_of_the_server_is_https_with_a_host() {
        assert_eq!(server_of(" https://192.168.1.10:8443/ "), Some(("https://192.168.1.10:8443".into(), "192.168.1.10".into(), 8443)));
        assert_eq!(server_of("dlp.example"), Some(("https://dlp.example".into(), "dlp.example".into(), 443)));
        assert_eq!(server_of("HTTPS://dlp.example:8443/console"), Some(("https://dlp.example:8443".into(), "dlp.example".into(), 8443)));
        assert_eq!(server_of("https://[fd00::1]:8443"), Some(("https://[fd00::1]:8443".into(), "fd00::1".into(), 8443)));
        assert_eq!(server_of("https://[fd00::1]"), Some(("https://[fd00::1]".into(), "fd00::1".into(), 443)));
        for refused in ["", "http://192.168.1.10:8443", "https://", "https://:8443", "https://host:0", "https://host:port", "https://a b", "https://user@host", "ftp://host", "fd00::1"] {
            assert_eq!(server_of(refused), None, "{refused}");
        }
    }

    #[test]
    fn plain_http_only_accepts_loopback_addresses() {
        for (typed, address, host, port) in [
            ("http://127.0.0.1:8000/", "http://127.0.0.1:8000", "127.0.0.1", 8000),
            ("http://127.42.0.1", "http://127.42.0.1", "127.42.0.1", 80),
            ("HTTP://LocalHOsT", "http://LocalHOsT", "LocalHOsT", 80),
            ("http://[::1]:8000", "http://[::1]:8000", "::1", 8000),
        ] {
            assert_eq!(server_of(typed), Some((address.into(), host.into(), port)));
        }
        for refused in [
            "http://192.0.2.5:8000",
            "http://127.0.0.1.example.com",
            "http://localhost.example.com",
            "http://localhost@192.0.2.5",
            "http://127.0.0.1:8000\\@192.0.2.5",
            "http://[::1]extra]",
            "http://[::1]:+8000",
            "http://127.0.0.1:65536",
            "http://[::ffff:127.0.0.1]:8000",
        ] {
            assert_eq!(server_of(refused), None, "{refused}");
        }
    }

    #[test]
    fn the_window_stays_open_until_everything_is_in_order() {
        let up = |_: &str, _: u16| true;
        let down = |_: &str, _: u16| false;
        let server = "https://192.168.1.10:8443";
        assert_eq!(examine(&format!(" {TOKEN} "), server, Standing::New, up), (Verdict::Ready, TOKEN.to_string(), server.to_string()));
        assert_eq!(examine("", server, Standing::New, up).0, Verdict::NoToken);
        assert_eq!(examine("not a token", server, Standing::New, up).0, Verdict::NotToken);
        assert_eq!(examine(TOKEN, "http://192.168.1.10", Standing::New, up).0, Verdict::NotAddress);
        let local = "http://127.0.0.1:8000";
        assert_eq!(examine(TOKEN, local, Standing::New, |host, port| host == "127.0.0.1" && port == 8000).0, Verdict::Ready);
        assert_eq!(examine(TOKEN, local, Standing::New, down).0, Verdict::NoServer);
        assert_eq!(examine(TOKEN, server, Standing::New, down).0, Verdict::NoServer);
        // An agent that is replaced keeps its registration: the token may be left out, but a wrong one is refused,
        // and the server must answer all the same.
        assert_eq!(examine("", server, Standing::Replaced, up).0, Verdict::Ready);
        assert_eq!(examine("not a token", server, Standing::Replaced, up).0, Verdict::NotToken);
        assert_eq!(examine("", server, Standing::Replaced, down).0, Verdict::NoServer);
        // The server is not asked before the rest is in order.
        let never = |_: &str, _: u16| -> bool { panic!("the server was asked") };
        assert_eq!(examine("", server, Standing::New, never).0, Verdict::NoToken);
        // The package opened again where it is installed writes a new token and nothing else: a token is needed,
        // the address is not looked at and the server is not asked.
        assert_eq!(examine(&format!("{TOKEN}\n"), "", Standing::Installed, never), (Verdict::Ready, TOKEN.to_string(), String::new()));
        assert_eq!(examine("", server, Standing::Installed, never).0, Verdict::NoToken);
        assert_eq!(examine("not a token", server, Standing::Installed, never).0, Verdict::NotToken);
    }

    #[test]
    fn a_listening_address_answers_and_a_closed_one_does_not() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(answers("127.0.0.1", port, Duration::from_secs(2)));
        drop(listener);
        assert!(!answers("127.0.0.1", port, Duration::from_secs(1)));
        assert!(!answers("no such host.invalid", 443, Duration::from_secs(1)));
    }
}
