//! The policies in force on this computer: the last set the server gave, kept on disk under the protection of
//! the computer and applied with or without the server (AR-02, AG-06).

use std::io;
use std::path::Path;
use std::sync::{Arc, RwLock};

use serde_json::Value;

use crate::{fsx, json};

/// The set every part of the agent reads. Cheap to clone; a reader holds a snapshot that does not change under it.
#[derive(Clone, Default)]
pub struct Policies {
    current: Arc<RwLock<Option<Arc<Vec<Value>>>>>,
}

impl Policies {
    pub fn new() -> Self {
        Self::default()
    }

    /// The policies as of now.
    pub fn get(&self) -> Arc<Vec<Value>> {
        self.snapshot().unwrap_or_default()
    }

    /// A verified cached or server-provided policy set, including an explicitly empty set.
    pub fn snapshot(&self) -> Option<Arc<Vec<Value>>> {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set(&self, policies: Vec<Value>) {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(policies));
    }

    /// Whether any policy watches the channel («usb», «file», «web», «app»…).
    pub fn observes(&self, channel: &str) -> bool {
        self.get().iter().any(|policy| json::text(policy, "channel") == channel)
    }

    /// Reads the cache (`policy.bin`); an altered cache is refused and reported by the caller.
    pub fn load(&self, path: &Path) -> io::Result<bool> {
        match fsx::read_protected(path)? {
            None => Ok(false),
            Some(bytes) => {
                let policies: Vec<Value> = serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                self.set(policies);
                Ok(true)
            }
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self.get().as_ref()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fsx::write_protected(path, &bytes)
    }
}

/// «id» and «version» of a policy, as events name the rules that decided them.
pub fn reference(policy: &Value) -> Value {
    serde_json::json!({ "policy_id": json::text(policy, "id"), "version": json::number_or(policy, "version", 0) })
}

#[cfg(test)]
#[test]
fn absent_policy_is_not_an_explicitly_empty_policy() {
    let policies = Policies::new();
    assert!(policies.snapshot().is_none());
    assert!(policies.get().is_empty());
    policies.set(Vec::new());
    assert!(policies.snapshot().unwrap().is_empty());
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_cache_survives_a_restart_and_an_altered_cache_is_refused() {
        let folder = std::env::temp_dir().join(format!("dlp-core-policy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("policy.bin");
        let policies = Policies::new();
        assert!(!policies.load(&file).unwrap());
        policies.set(vec![json!({"id": "p1", "version": 2, "channel": "file"})]);
        assert!(policies.observes("file") && !policies.observes("usb"));
        policies.save(&file).unwrap();
        let again = Policies::new();
        assert!(again.load(&file).unwrap());
        assert_eq!(reference(&again.get()[0]), json!({"policy_id": "p1", "version": 2}));
        std::fs::write(&file, b"not ours").unwrap();
        assert!(Policies::new().load(&file).is_err());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
