//! Who this agent is for its server: the identifier of the computer and the token it presents (AG-02).
//! Kept in `identity.bin` under the protection of the computer; the token never appears in a log (AG-11).

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fsx;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentIdentity {
    pub endpoint_id: String,
    pub agent_token: String,
}

impl std::fmt::Debug for AgentIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentIdentity").field("endpoint_id", &self.endpoint_id).field("agent_token", &"<hidden>").finish()
    }
}

impl AgentIdentity {
    /// `Ok(None)`: not registered yet. An error: the file is there and cannot be read (another computer's file, a
    /// changed one) — a new enrolment token is needed.
    pub fn load(path: &Path) -> io::Result<Option<AgentIdentity>> {
        match fsx::read_protected(path)? {
            None => Ok(None),
            Some(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fsx::write_protected(path, &bytes)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn the_registration_is_kept_and_the_token_is_not_printed() {
        let folder = std::env::temp_dir().join(format!("dlp-core-identity-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("identity.bin");
        assert_eq!(AgentIdentity::load(&file).unwrap(), None);
        let identity = AgentIdentity { endpoint_id: "e-1".into(), agent_token: "secret-token".into() };
        identity.save(&file).unwrap();
        assert_eq!(AgentIdentity::load(&file).unwrap(), Some(identity.clone()));
        assert!(!format!("{identity:?}").contains("secret-token"));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
