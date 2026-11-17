//! Which removable volumes came and went (US-01). The list of removable drives of the system (`dlp_media::volumes`)
//! is looked at every second; a volume that appeared or went away since the last look is reported once.

use std::collections::BTreeSet;

/// What changed between two looks at the drives.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub arrived: Vec<String>,
    pub removed: Vec<String>,
}

/// Remembers the volumes seen at the last look.
#[derive(Default)]
pub struct Volumes {
    known: BTreeSet<String>,
}

impl Volumes {
    /// Starts from the volumes attached now: they are not reported as newly arrived.
    pub fn starting_with(present: BTreeSet<String>) -> Volumes {
        Volumes { known: present }
    }

    #[cfg(test)]
    fn known(&self) -> &BTreeSet<String> {
        &self.known
    }

    /// Compares with what is attached now.
    pub fn look(&mut self, present: BTreeSet<String>) -> Change {
        let change = Change {
            arrived: present.difference(&self.known).cloned().collect(),
            removed: self.known.difference(&present).cloned().collect(),
        };
        self.known = present;
        change
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(volumes: &[&str]) -> BTreeSet<String> {
        volumes.iter().map(|volume| volume.to_string()).collect()
    }

    #[test]
    fn a_volume_is_reported_once_when_it_comes_and_once_when_it_goes() {
        let mut volumes = Volumes::starting_with(set(&["E:\\"]));
        assert_eq!(volumes.look(set(&["E:\\"])), Change::default());
        assert_eq!(volumes.look(set(&["E:\\", "F:\\"])), Change { arrived: vec!["F:\\".into()], removed: vec![] });
        assert_eq!(volumes.look(set(&["E:\\", "F:\\"])), Change::default());
        assert_eq!(volumes.look(set(&["F:\\"])), Change { arrived: vec![], removed: vec!["E:\\".into()] });
        assert_eq!(volumes.known(), &set(&["F:\\"]));
    }
}
