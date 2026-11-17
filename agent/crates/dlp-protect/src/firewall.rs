//! Watching the network access of the agent itself (ТЗ 2.1, SP-04): a rule of Windows Firewall that cuts the
//! agent off from its server is an attempt to silence it.
//!
//! The rules are read through the interface of the firewall (`INetFwPolicy2`), not from the output of `netsh`:
//! that output is translated with Windows («Блокировать», «Да»), and the C# agent, which looked for «Block» and
//! «Yes» in it, saw nothing on a Russian or Kazakh system.
//!
//! Two things are called a block. A rule that names the executable of the agent, is enabled, outbound, blocking
//! and belongs to an active profile: nobody writes such a rule by accident. And an outbound policy of «block by
//! default» in every active profile with no rule that could let the agent out. The second is judged with care —
//! a rule without a program that allows TCP may be what lets the agent through, so it counts as a way out —
//! because a false alarm of high severity on every computer of a strict network would teach the officer to
//! ignore the true one.

use std::path::{Path, PathBuf};

use dlp_core::intercept::NetworkWatch;

/// The name under which a default outbound block is reported in place of a rule.
pub const DEFAULT_BLOCK: &str = "default_outbound_block";

const TCP: i32 = 6;
const ANY_PROTOCOL: i32 = 256;

/// A rule of the firewall, as far as the decision needs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    pub outbound: bool,
    pub block: bool,
    /// The program the rule is about, with environment variables expanded; empty: every program.
    pub program: String,
    /// The service the rule is about; empty: not limited to a service.
    pub service: String,
    /// The profiles the rule belongs to, as bits (domain 1, private 2, public 4).
    pub profiles: i32,
    pub protocol: i32,
}

/// A profile in force on some network of the computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub id: i32,
    /// The firewall is switched on for the profile.
    pub enabled: bool,
    /// Outbound connections are blocked unless a rule allows them.
    pub outbound_blocked: bool,
}

/// The state of the firewall at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub profiles: Vec<Profile>,
    pub rules: Vec<Rule>,
}

fn same_program(rule: &str, program: &str) -> bool {
    let plain = |path: &str| path.trim().trim_matches('"').replace('/', "\\").to_lowercase();
    !rule.trim().is_empty() && plain(rule) == plain(program)
}

/// The name of the rule that blocks the program, [`DEFAULT_BLOCK`] when the outbound policy itself does, `None`
/// when nothing in the firewall stands between the program and the network.
pub fn blocking(snapshot: &Snapshot, program: &str) -> Option<String> {
    let active: Vec<&Profile> = snapshot.profiles.iter().filter(|profile| profile.enabled).collect();
    if active.is_empty() {
        return None;
    }
    let in_force = active.iter().fold(0, |bits, profile| bits | profile.id);
    let outbound = || snapshot.rules.iter().filter(|rule| rule.enabled && rule.outbound);
    if let Some(rule) = outbound().find(|rule| rule.block && rule.profiles & in_force != 0 && same_program(&rule.program, program)) {
        return Some(if rule.name.trim().is_empty() { "(unnamed rule)".to_string() } else { rule.name.clone() });
    }
    let way_out = |profile: &Profile| {
        outbound().any(|rule| {
            let for_everyone = rule.program.trim().is_empty() && rule.service.trim().is_empty() && matches!(rule.protocol, TCP | ANY_PROTOCOL);
            !rule.block && rule.profiles & profile.id != 0 && (same_program(&rule.program, program) || for_everyone)
        })
    };
    active.iter().all(|profile| profile.outbound_blocked && !way_out(profile)).then(|| DEFAULT_BLOCK.to_string())
}

#[cfg(windows)]
mod imp {
    use super::{Profile, Rule, Snapshot};
    use windows::core::{Interface, BSTR, HSTRING};
    use windows::Win32::Foundation::S_OK;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2, NET_FW_ACTION_BLOCK, NET_FW_PROFILE_TYPE2, NET_FW_RULE_DIR_OUT,
    };
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_DISPATCH};

    const PROFILES: [i32; 3] = [1, 2, 4];

    /// «%ProgramFiles%\…» as the firewall stores it → the path it means.
    fn expanded(path: &str) -> String {
        if !path.contains('%') {
            return path.to_string();
        }
        let mut buffer = vec![0u16; 1024];
        // SAFETY: the source is NUL-terminated for the call and the buffer is valid for its length.
        let length = unsafe { ExpandEnvironmentStringsW(&HSTRING::from(path), Some(&mut buffer)) } as usize;
        if length == 0 || length > buffer.len() {
            return path.to_string();
        }
        String::from_utf16_lossy(&buffer[..length - 1])
    }

    fn text(value: windows::core::Result<BSTR>) -> String {
        value.map(|text| text.to_string()).unwrap_or_default()
    }

    /// One rule of the collection; `None` for an entry that is not a rule or does not answer.
    unsafe fn rule(entry: &VARIANT) -> Option<Rule> {
        // SAFETY (caller): the variant was filled by the enumerator of the rules.
        let rule: INetFwRule = unsafe {
            let inner = &entry.Anonymous.Anonymous;
            if inner.vt != VT_DISPATCH {
                return None;
            }
            inner.Anonymous.pdispVal.as_ref()?.cast().ok()?
        };
        // SAFETY: calls on a live interface; every answer is copied before the next call.
        unsafe {
            // Inbound rules are most of the list and do not matter here: one call each, not eight.
            if rule.Direction().ok()? != NET_FW_RULE_DIR_OUT {
                return None;
            }
            Some(Rule {
                name: text(rule.Name()),
                enabled: rule.Enabled().ok()?.as_bool(),
                outbound: true,
                block: rule.Action().ok()? == NET_FW_ACTION_BLOCK,
                program: expanded(&text(rule.ApplicationName())),
                service: text(rule.ServiceName()),
                profiles: rule.Profiles().ok()?,
                protocol: rule.Protocol().unwrap_or(super::ANY_PROTOCOL),
            })
        }
    }

    unsafe fn snapshot() -> Option<Snapshot> {
        // SAFETY (caller): COM is initialised on this thread. The interfaces are released when they go out of scope.
        unsafe {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).ok()?;
            let current = policy.CurrentProfileTypes().ok()?;
            let mut profiles = Vec::new();
            for id in PROFILES.into_iter().filter(|id| current & id != 0) {
                profiles.push(Profile {
                    id,
                    enabled: policy.get_FirewallEnabled(NET_FW_PROFILE_TYPE2(id)).ok()?.as_bool(),
                    outbound_blocked: policy.get_DefaultOutboundAction(NET_FW_PROFILE_TYPE2(id)).ok()? == NET_FW_ACTION_BLOCK,
                });
            }
            let enumerator: IEnumVARIANT = policy.Rules().ok()?._NewEnum().ok()?.cast().ok()?;
            let mut rules = Vec::new();
            loop {
                let mut entry = [VARIANT::default()];
                let mut fetched = 0u32;
                if enumerator.Next(&mut entry, &mut fetched) != S_OK || fetched == 0 {
                    break;
                }
                rules.extend(rule(&entry[0]));
                let _ = VariantClear(&mut entry[0]);
            }
            Some(Snapshot { profiles, rules })
        }
    }

    pub fn read() -> Option<Snapshot> {
        // SAFETY: COM is initialised for this call and released after it; when the thread already uses COM in
        // another mode the call still works there and nothing is released here.
        unsafe {
            let initialised = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
            let found = snapshot();
            if initialised {
                CoUninitialize();
            }
            found
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Snapshot;

    // Stage 2 (Linux, macOS) reads the packet filters of those systems.
    pub fn read() -> Option<Snapshot> {
        None
    }
}

/// The firewall of this computer; `None` when it does not answer (its service is stopped): nothing is concluded
/// from that.
pub fn read() -> Option<Snapshot> {
    imp::read()
}

/// The firewall of this computer as the agent watches it for its own executable.
pub struct Firewall {
    program: PathBuf,
}

impl Firewall {
    /// `program`: the executable that talks to the server — `dlp-agent.exe` of the service.
    pub fn new(program: &Path) -> Firewall {
        Firewall { program: program.to_path_buf() }
    }

    /// The rule that blocks the agent now: its name, or [`DEFAULT_BLOCK`].
    pub fn blocking_rule(&self) -> Option<String> {
        blocking(&read()?, &self.program.to_string_lossy())
    }
}

impl NetworkWatch for Firewall {
    fn agent_blocked(&self) -> bool {
        self.blocking_rule().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = r"C:\Program Files\UniversityDlp\dlp-agent.exe";
    const DOMAIN: i32 = 1;
    const PRIVATE: i32 = 2;
    const PUBLIC: i32 = 4;
    const ALL: i32 = 0x7fff_ffff;

    fn profile(id: i32, outbound_blocked: bool) -> Profile {
        Profile { id, enabled: true, outbound_blocked }
    }

    fn rule(name: &str, block: bool, program: &str) -> Rule {
        let (name, program) = (name.to_string(), program.to_string());
        Rule { name, enabled: true, outbound: true, block, program, profiles: ALL, protocol: ANY_PROTOCOL, ..Rule::default() }
    }

    fn firewall(profiles: Vec<Profile>, rules: Vec<Rule>) -> Snapshot {
        Snapshot { profiles, rules }
    }

    #[test]
    fn an_enabled_outbound_block_rule_that_names_the_agent_blocks_it() {
        let open = vec![profile(PRIVATE, false)];
        let blocked = firewall(open.clone(), vec![rule("Core Networking", false, ""), rule("Тишина", true, AGENT)]);
        assert_eq!(blocking(&blocked, AGENT), Some("Тишина".to_string()));
        // The path is compared as Windows compares paths: case, quotes and slashes do not matter.
        let spelled = firewall(open.clone(), vec![rule("quiet", true, r#""c:/program files/universitydlp/DLP-AGENT.EXE""#)]);
        assert_eq!(blocking(&spelled, AGENT), Some("quiet".to_string()));
        assert_eq!(blocking(&firewall(open.clone(), vec![rule(" ", true, AGENT)]), AGENT), Some("(unnamed rule)".to_string()));

        // Not a block of the agent: a disabled rule, an inbound one, an allowing one, one for another program, one
        // of a profile that is not in force, one that names no program.
        for harmless in [
            Rule { enabled: false, ..rule("off", true, AGENT) },
            Rule { outbound: false, ..rule("inbound", true, AGENT) },
            rule("allow", false, AGENT),
            rule("other", true, r"C:\Program Files\Other\dlp-agent.exe"),
            Rule { profiles: PUBLIC, ..rule("public only", true, AGENT) },
            rule("smb", true, ""),
        ] {
            assert_eq!(blocking(&firewall(open.clone(), vec![harmless.clone()]), AGENT), None, "{harmless:?}");
        }
        // A firewall that is switched off blocks nothing, whatever its rules say.
        let off = firewall(vec![Profile { id: PRIVATE, enabled: false, outbound_blocked: true }], vec![rule("quiet", true, AGENT)]);
        assert_eq!(blocking(&off, AGENT), None);
        assert_eq!(blocking(&Snapshot::default(), AGENT), None);
    }

    #[test]
    fn an_outbound_policy_of_block_by_default_blocks_the_agent_unless_a_rule_lets_it_out() {
        let strict = vec![profile(DOMAIN, true)];
        assert_eq!(blocking(&firewall(strict.clone(), vec![]), AGENT), Some(DEFAULT_BLOCK.to_string()));
        // A rule for another program, for a service, for a protocol the agent does not speak, or of another
        // profile is no way out.
        let no_way_out = vec![
            rule("browser", false, r"C:\Program Files\Browser\browser.exe"),
            Rule { service: "Dnscache".to_string(), ..rule("dns", false, "") },
            Rule { protocol: 17, ..rule("udp", false, "") },
            Rule { profiles: PRIVATE, ..rule("at home", false, AGENT) },
            Rule { enabled: false, ..rule("off", false, AGENT) },
        ];
        assert_eq!(blocking(&firewall(strict.clone(), no_way_out.clone()), AGENT), Some(DEFAULT_BLOCK.to_string()));
        // A rule that allows the agent, or allows TCP to every program, is.
        for way_out in [rule("agent", false, AGENT), Rule { protocol: TCP, ..rule("https", false, "") }, rule("everything", false, "")] {
            let mut rules = no_way_out.clone();
            rules.push(way_out);
            assert_eq!(blocking(&firewall(strict.clone(), rules), AGENT), None);
        }
        // With two networks, one of them open, the agent is not called blocked: it may well reach its server.
        assert_eq!(blocking(&firewall(vec![profile(DOMAIN, true), profile(PRIVATE, false)], vec![]), AGENT), None);
        assert_eq!(blocking(&firewall(vec![profile(DOMAIN, true), profile(PUBLIC, true)], vec![]), AGENT), Some(DEFAULT_BLOCK.to_string()));
        // A rule against the agent itself is named even then.
        let both = firewall(strict, vec![rule("agent", false, AGENT), rule("quiet", true, AGENT)]);
        assert_eq!(blocking(&both, AGENT), Some("quiet".to_string()));
    }

    /// Reading the rules needs no rights: the firewall of the computer the checks run on is read as it is.
    #[cfg(windows)]
    #[test]
    fn the_firewall_of_this_computer_is_read_without_its_translated_texts() {
        let program = std::env::current_exe().unwrap();
        let watch = Firewall::new(&program);
        match read() {
            Some(snapshot) => {
                assert!(snapshot.rules.iter().all(|rule| rule.outbound));
                assert!(snapshot.profiles.iter().all(|profile| [DOMAIN, PRIVATE, PUBLIC].contains(&profile.id)));
                assert_eq!(watch.agent_blocked(), blocking(&snapshot, &program.to_string_lossy()).is_some());
            }
            // The firewall service is stopped here: that is «unknown», not «blocked».
            None => assert!(!watch.agent_blocked()),
        }
    }
}
