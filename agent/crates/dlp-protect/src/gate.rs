//! The password gate (ТЗ 2.1, SP-01, AG-08): stopping or removing the agent needs the uninstall password of the
//! DLP administrator, or a permission given for this one computer from the console.
//!
//! The server sends, with the policies, the salt, the work factor and the hash of the password
//! (PBKDF2-HMAC-SHA-256, `server/internal/core/selfprotect.go`) and the time until which the console allows the
//! removal. Both are kept in `protection.bin` under the protection of the computer, so the check works without
//! the server. The file is the one of the C# agent, byte for byte in its JSON.

use std::fmt;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Mutex;
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::pbkdf2;
use serde_json::{json, Value};
use time::OffsetDateTime;

use dlp_core::{clock, fsx, json as fields};

const FILE: &str = "protection.bin";

/// More work than this is not a setting of the server (it sends 200 000) but a way to hang `--stop`.
const MOST_ITERATIONS: i64 = 10_000_000;

#[derive(Clone, PartialEq, Eq)]
struct Secret {
    salt: Vec<u8>,
    iterations: NonZeroU32,
    hash: Vec<u8>,
}

impl Secret {
    fn parse(password: &Value) -> Option<Secret> {
        let salt = STANDARD.decode(fields::text(password, "salt")).ok()?;
        let hash = STANDARD.decode(fields::text(password, "hash")).ok()?;
        let iterations = fields::number(password, "iterations").filter(|count| (1..=MOST_ITERATIONS).contains(count))?;
        if salt.is_empty() || hash.is_empty() {
            return None;
        }
        Some(Secret { salt, iterations: NonZeroU32::new(iterations as u32)?, hash })
    }
}

/// What the agent knows about who may stop or remove it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Gate {
    secret: Option<Secret>,
    /// A password was set but cannot be read here (a changed file, a broken answer): nothing passes the gate
    /// but a permission from the console.
    closed: bool,
    allowed_until: Option<OffsetDateTime>,
}

// The salt and the hash stay out of every log (AG-11).
impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate").field("password", &self.password_required()).field("allowed_until", &self.allowed_until).finish()
    }
}

impl Gate {
    /// Reads the part `protection` of the answer to `GET /api/v1/agents/policy`, or what [`cache`] kept of it.
    /// `None` when it is not an object: there is nothing to keep.
    pub fn parse(part: &Value) -> Option<Gate> {
        if !part.is_object() {
            return None;
        }
        let allowed_until = clock::parse(fields::text(part, "uninstall_allowed_until"));
        let (secret, closed) = match part.get("password") {
            // A permission may stand without a password being set.
            None | Some(Value::Null) => (None, false),
            Some(password) => match Secret::parse(password) {
                Some(secret) => (Some(secret), false),
                None => (None, true),
            },
        };
        Some(Gate { secret, closed, allowed_until })
    }

    /// The gate kept in the data folder. No file: no password was ever set here. A file that is there and cannot
    /// be read was changed by somebody: the gate stays closed, where the C# agent opened it.
    pub fn read(root: &Path) -> Gate {
        match fsx::read_protected(&root.join(FILE)) {
            Ok(None) => Gate::default(),
            Ok(Some(bytes)) => serde_json::from_slice::<Value>(&bytes).ok().as_ref().and_then(Gate::parse).unwrap_or_else(Gate::shut),
            Err(_) => Gate::shut(),
        }
    }

    fn shut() -> Gate {
        Gate { secret: None, closed: true, allowed_until: None }
    }

    /// The shape the server sends and [`Gate::parse`] reads, as the C# agent stored it.
    fn stored(&self) -> Value {
        let password = match &self.secret {
            Some(secret) => json!({
                "salt": STANDARD.encode(&secret.salt),
                "iterations": secret.iterations.get(),
                "hash": STANDARD.encode(&secret.hash),
            }),
            // An object without a hash reads back as a closed gate; no password at all is null.
            None if self.closed => json!({}),
            None => Value::Null,
        };
        json!({
            "password": password,
            "uninstall_allowed_until": self.allowed_until.map(clock::iso).unwrap_or_default(),
        })
    }

    /// False when no password was ever set: then the ordinary right of an administrator of the computer decides.
    pub fn password_required(&self) -> bool {
        self.secret.is_some() || self.closed
    }

    /// Checks a password the way the server hashes it; the comparison takes the same time whatever differs.
    pub fn check_password(&self, password: &str) -> bool {
        match &self.secret {
            Some(secret) => {
                pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, secret.iterations, &secret.salt, password.as_bytes(), &secret.hash).is_ok()
            }
            None => false,
        }
    }

    /// The console allowed this computer's agent to be stopped and removed without the password, and the time has
    /// not run out.
    pub fn uninstall_allowed(&self, now: OffsetDateTime) -> bool {
        self.allowed_until.is_some_and(|until| until > now)
    }

    /// Whether a stop or a removal may go on, and by what right: «password», «console_permission» or
    /// «no_password_set». Refused: «no_password» or «wrong_password».
    pub fn admit(&self, password: Option<&str>, now: OffsetDateTime) -> Result<&'static str, &'static str> {
        // An installer passes its empty default as an argument: that is no password.
        let password = password.filter(|given| !given.is_empty());
        if password.is_some_and(|given| self.check_password(given)) {
            Ok("password")
        } else if self.uninstall_allowed(now) {
            Ok("console_permission")
        } else if !self.password_required() {
            Ok("no_password_set")
        } else if password.is_some() {
            Err("wrong_password")
        } else {
            Err("no_password")
        }
    }
}

/// The size and the time of the kept file: enough to notice that somebody else wrote or removed it.
type Stamp = Option<(u64, SystemTime)>;

fn stamp(file: &Path) -> Stamp {
    let about = std::fs::metadata(file).ok()?;
    Some((about.len(), about.modified().ok()?))
}

/// The gate of this process — what [`load`] read or [`cache`] last kept — and the file as this process left it.
static CURRENT: Mutex<Option<(Gate, Stamp)>> = Mutex::new(None);

fn current() -> Gate {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|kept| kept.0.clone()).unwrap_or_default()
}

/// Reads the gate kept from the last exchange. Call when the agent starts, before the first exchange.
pub fn load(root: &Path) {
    let kept = (Gate::read(root), stamp(&root.join(FILE)));
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(kept);
}

/// Keeps the part `protection` of a policy answer, so that `--stop` and `--unlock` can check the password and
/// the permission on the computer without the server. `None` (the answer has no such part) clears the gate.
/// Call after every policy answer.
pub fn cache(protection: Option<&Value>, root: &Path) {
    let next = protection.and_then(Gate::parse);
    let file = root.join(FILE);
    let mut current = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    // The answer comes with every exchange and seldom differs. The file is written when it does — or when the
    // file is not as this process left it: removed or changed, it would open or close the gate for `--stop`.
    let as_left = current.as_ref().is_some_and(|(gate, left)| Some(gate) == next.as_ref() && left.is_some() && *left == stamp(&file));
    let kept = match &next {
        None => fsx::remove(&file),
        Some(_) if as_left => Ok(()),
        Some(gate) => fsx::write_protected(&file, gate.stored().to_string().as_bytes()),
    };
    if let Err(error) = kept {
        log::warn!("The password gate was not kept ({})", error.kind());
    }
    *current = Some((next.unwrap_or_default(), stamp(&file)));
}

/// See [`Gate::password_required`].
pub fn password_required() -> bool {
    current().password_required()
}

/// See [`Gate::check_password`].
pub fn check_password(password: &str) -> bool {
    current().check_password(password)
}

/// See [`Gate::uninstall_allowed`].
pub fn uninstall_allowed(now: OffsetDateTime) -> bool {
    current().uninstall_allowed(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    /// `hashlib.pbkdf2_hmac('sha256', 'пароль-удаления-12'.encode(), bytes(range(16)), 200000, 32)`, computed with
    /// the Python of the project; the server (`UninstallHash`, Go `crypto/pbkdf2`) gives the same bytes.
    const PASSWORD: &str = "пароль-удаления-12";
    const SALT: &str = "AAECAwQFBgcICQoLDA0ODw==";
    const HASH: &str = "oafNCRvXT+Ly7jjRvt3Yq9XVFWRilJQOqk7m7FUSf78=";

    fn part(until: &str) -> Value {
        json!({"password": {"salt": SALT, "iterations": 200000, "hash": HASH}, "uninstall_allowed_until": until})
    }

    #[test]
    fn the_password_is_checked_the_way_the_server_hashes_it() {
        let gate = Gate::parse(&part("")).unwrap();
        assert!(gate.password_required());
        assert!(gate.check_password(PASSWORD));
        assert!(!gate.check_password("не тот пароль"));
        assert!(!gate.check_password(""));
        // RFC 7914, section 11: PBKDF2-HMAC-SHA-256 of «passwd» with the salt «salt», one iteration, 64 bytes.
        let known = json!({"password": {
            "salt": STANDARD.encode("salt"),
            "iterations": 1,
            "hash": "VawEblbjCJ/sFpHCJUS2BflBhSFt3gRl5oudV8INrLxJypzM8Xm2RZkWZLOdd+8xfHG4RbHjC9UJESBB06GXgw==",
        }});
        assert!(Gate::parse(&known).unwrap().check_password("passwd"));
        assert!(!Gate::parse(&known).unwrap().check_password("password"));
    }

    #[test]
    fn a_permission_from_the_console_stands_until_its_time() {
        let now = clock::now();
        let gate = Gate::parse(&part(&clock::iso(now + Duration::minutes(30)))).unwrap();
        assert!(gate.uninstall_allowed(now));
        assert!(!gate.uninstall_allowed(now + Duration::hours(1)));
        // The server sends "" when no permission was given, and may send none without a password being set.
        assert!(!Gate::parse(&part("")).unwrap().uninstall_allowed(now));
        let only_permission = Gate::parse(&json!({"uninstall_allowed_until": "2099-01-01T00:00:00Z"})).unwrap();
        assert!(only_permission.uninstall_allowed(now) && !only_permission.password_required());
    }

    #[test]
    fn a_stop_is_admitted_by_the_password_the_console_or_the_absence_of_a_password() {
        let now = clock::now();
        let locked = Gate::parse(&part("")).unwrap();
        assert_eq!(locked.admit(Some(PASSWORD), now), Ok("password"));
        assert_eq!(locked.admit(Some("guess"), now), Err("wrong_password"));
        assert_eq!(locked.admit(None, now), Err("no_password"));
        assert_eq!(locked.admit(Some(""), now), Err("no_password"));
        let permitted = Gate::parse(&part(&clock::iso(now + Duration::minutes(5)))).unwrap();
        assert_eq!(permitted.admit(None, now), Ok("console_permission"));
        assert_eq!(permitted.admit(Some("guess"), now), Ok("console_permission"));
        assert_eq!(permitted.admit(Some(PASSWORD), now), Ok("password"));
        assert_eq!(Gate::default().admit(None, now), Ok("no_password_set"));
    }

    #[test]
    fn a_password_that_cannot_be_read_closes_the_gate() {
        let now = clock::now();
        for broken in [
            json!({"password": {"salt": SALT, "iterations": 200000}}),
            json!({"password": {"salt": "", "iterations": 200000, "hash": HASH}}),
            json!({"password": {"salt": SALT, "iterations": 0, "hash": HASH}}),
            json!({"password": {"salt": SALT, "iterations": 4_000_000_000_i64, "hash": HASH}}),
            json!({"password": {"salt": "не base64", "iterations": 200000, "hash": HASH}}),
            json!({"password": "secret"}),
        ] {
            let gate = Gate::parse(&broken).unwrap();
            assert!(gate.password_required(), "{broken}");
            assert!(!gate.check_password(PASSWORD));
            assert_eq!(gate.admit(Some(PASSWORD), now), Err("wrong_password"));
        }
        assert_eq!(Gate::parse(&json!("protection")), None);
        assert_eq!(Gate::parse(&Value::Null), None);
        assert!(!format!("{:?}", Gate::parse(&part("")).unwrap()).contains("oafN"));
    }

    #[cfg(windows)]
    #[test]
    fn the_gate_is_kept_for_the_time_without_the_server_and_cleared_with_the_password() {
        let scratch = crate::testing::Scratch::new("gate");
        let root = scratch.path();
        let until = clock::iso(clock::now() + Duration::minutes(30));
        // The functions over the gate of the process are checked here only: checks run side by side.
        load(root);
        assert!(!password_required());
        cache(Some(&part(&until)), root);
        assert!(password_required() && check_password(PASSWORD) && !check_password("не тот пароль"));
        assert!(uninstall_allowed(clock::now()) && !uninstall_allowed(clock::now() + Duration::hours(1)));

        // The file holds the JSON of the C# agent, under the protection of the computer.
        let kept: Value = serde_json::from_slice(&fsx::read_protected(&root.join(FILE)).unwrap().unwrap()).unwrap();
        assert_eq!(kept["password"], json!({"salt": SALT, "iterations": 200000, "hash": HASH}));
        assert_eq!(clock::parse(kept["uninstall_allowed_until"].as_str().unwrap()), clock::parse(&until));
        assert_eq!(kept.as_object().unwrap().keys().collect::<Vec<_>>(), ["password", "uninstall_allowed_until"]);
        let read = Gate::read(root);
        assert!(read.check_password(PASSWORD) && read.uninstall_allowed(clock::now()));

        // A file somebody removed or changed comes back with the next answer, though the answer did not change.
        std::fs::remove_file(root.join(FILE)).unwrap();
        cache(Some(&part(&until)), root);
        assert!(Gate::read(root).check_password(PASSWORD));
        std::fs::write(root.join(FILE), b"changed while the agent runs").unwrap();
        assert!(!Gate::read(root).check_password(PASSWORD));
        cache(Some(&part(&until)), root);
        assert!(Gate::read(root).check_password(PASSWORD));
        // An answer that is the same as the last one leaves the file alone.
        let left = std::fs::read(root.join(FILE)).unwrap();
        cache(Some(&part(&until)), root);
        assert_eq!(std::fs::read(root.join(FILE)).unwrap(), left);

        // What the C# agent wrote for «no password, no permission» is read as an open gate.
        fsx::write_protected(&root.join(FILE), br#"{"password":null,"uninstall_allowed_until":""}"#).unwrap();
        assert_eq!(Gate::read(root), Gate::default());

        // A changed file closes the gate; the C# agent opened it.
        std::fs::write(root.join(FILE), b"changed").unwrap();
        let changed = Gate::read(root);
        assert!(changed.password_required() && !changed.check_password(PASSWORD));
        assert_eq!(changed.admit(None, clock::now()), Err("no_password"));

        // A policy that clears the password turns the gate off; an answer without the part removes the file.
        cache(Some(&json!({"uninstall_allowed_until": ""})), root);
        assert!(!password_required() && !check_password(PASSWORD));
        assert_eq!(Gate::read(root), Gate::default());
        cache(None, root);
        assert!(!root.join(FILE).exists());
        assert!(!password_required());
    }
}
