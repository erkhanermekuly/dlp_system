//! The owner of a file and who may read it (DS-02): the report of the search shows not only where protected
//! data lies but who can reach it.

use std::path::Path;

/// The owner of a file, the accounts allowed to read it and whether «everybody» is among them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Access {
    /// «DOMAIN\name», or the identifier («S-1-5-21-…») of an account that has no name any more.
    pub owner: String,
    /// The accounts with an allow rule that lets them read the data of the file, each once, at most [`MAX_READERS`].
    pub readers: Vec<String>,
    /// Whether everybody, every authenticated user, the users of the computer or the users of a domain may read it.
    pub open_to_all: bool,
}

/// The server keeps at most so many readers of a file.
pub const MAX_READERS: usize = 50;

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        GetAce, LookupAccountSidW, SidTypeAlias, SidTypeComputer, SidTypeGroup, SidTypeUser, SidTypeWellKnownGroup, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
    };

    use super::Access;
    use crate::rules::{allowed_to_read, summary, Account, Rule, Sid};

    /// A path as the security API takes it. Past the classic limit of 260 characters, and for a name that ends
    /// with a dot or a space, only the extended form («\\?\…») reaches the file.
    fn wide(path: &Path) -> Vec<u16> {
        let plain: Vec<u16> = path.as_os_str().encode_wide().collect();
        let begins = |prefix: &str| plain.iter().copied().take(prefix.len()).eq(prefix.encode_utf16());
        let odd_end = plain.last().is_some_and(|last| *last == u16::from(b'.') || *last == u16::from(b' '));
        let mut wide: Vec<u16> = Vec::with_capacity(plain.len() + 8);
        if (plain.len() >= 260 || odd_end) && !begins(r"\\?\") && !begins(r"\\.\") {
            if begins(r"\\") {
                wide.extend(r"\\?\UNC\".encode_utf16());
                wide.extend_from_slice(&plain[2..]);
            } else {
                wide.extend(r"\\?\".encode_utf16());
                wide.extend_from_slice(&plain);
            }
        } else {
            wide.extend_from_slice(&plain);
        }
        wide.push(0);
        wide
    }

    /// The name of an account as Windows shows it («DOMAIN\name», or the name alone when it has no domain);
    /// `None` when the identifier names no user, group or computer known here (a removed account, a domain that
    /// cannot be asked).
    fn account_name(sid: &Sid) -> Option<String> {
        let mut name = vec![0u16; 256];
        let mut domain = vec![0u16; 256];
        let mut kind = SID_NAME_USE::default();
        for _ in 0..2 {
            let mut name_size = name.len() as u32;
            let mut domain_size = domain.len() as u32;
            // SAFETY: the bytes hold a whole identifier (its length was checked when it was read) and are not
            // changed by the call; every buffer is valid for the size passed with it.
            let found = unsafe {
                LookupAccountSidW(
                    PCWSTR::null(),
                    PSID(sid.bytes.as_ptr().cast_mut().cast()),
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut name_size,
                    Some(PWSTR(domain.as_mut_ptr())),
                    &mut domain_size,
                    &mut kind,
                )
            };
            if found.is_ok() {
                if ![SidTypeUser, SidTypeGroup, SidTypeAlias, SidTypeWellKnownGroup, SidTypeComputer].contains(&kind) {
                    return None;
                }
                let name = String::from_utf16_lossy(&name[..name_size as usize]);
                let domain = String::from_utf16_lossy(&domain[..domain_size as usize]);
                return Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") });
            }
            // A name longer than the buffers: the API has written the sizes it needs.
            if name_size as usize <= name.len() && domain_size as usize <= domain.len() {
                return None;
            }
            name.resize(name_size as usize + 1, 0);
            domain.resize(domain_size as usize + 1, 0);
        }
        None
    }

    fn account(sid: Sid) -> Account {
        let text = sid.text();
        Account { name: account_name(&sid).unwrap_or_else(|| text.clone()), sid: text }
    }

    pub fn access(path: &Path) -> Access {
        let wide = wide(path);
        let mut owner = PSID::default();
        let mut list: *mut ACL = std::ptr::null_mut();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the API allocates the descriptor, into which `owner` and `list` point; it is freed with
        // LocalFree after everything needed was copied out of it. The owner is read as far as its own count of
        // parts says; every rule is read inside the list the system returned, as far as its own header says it
        // reaches.
        let (owner, rules) = unsafe {
            let status = GetNamedSecurityInfoW(
                PCWSTR(wide.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut list),
                None,
                &mut descriptor,
            );
            if status != ERROR_SUCCESS {
                // No right to read the descriptor, or the file is gone by now: nobody is named.
                return Access::default();
            }
            let owner = if owner.0.is_null() {
                None
            } else {
                let start = owner.0.cast::<u8>();
                Sid::parse(std::slice::from_raw_parts(start, 8 + 4 * usize::from(start.add(1).read())))
            };
            let rules = if list.is_null() {
                vec![Rule::everybody()]
            } else {
                let mut rules = Vec::new();
                for index in 0..u32::from((*list).AceCount) {
                    let mut rule = std::ptr::null_mut();
                    if GetAce(list, index, &mut rule).is_err() || rule.is_null() {
                        continue;
                    }
                    let size = usize::from(rule.cast::<ACE_HEADER>().read_unaligned().AceSize);
                    rules.extend(Rule::parse(std::slice::from_raw_parts(rule.cast::<u8>(), size)));
                }
                rules
            };
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            (owner, rules)
        };
        summary(owner.map(|owner| account(owner).name).unwrap_or_default(), allowed_to_read(rules).into_iter().map(account).collect())
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use super::Access;

    // Stage 2 (Linux, macOS) reads the owner and the mode of the file; until then nobody is named.
    pub fn access(_path: &Path) -> Access {
        Access::default()
    }
}

/// The owner of a file and who may read it (allow rules with the right to read data), named as the C# agent
/// named them. A file whose security descriptor cannot be read names nobody.
pub fn access(path: &Path) -> Access {
    imp::access(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_not_there_names_nobody() {
        assert_eq!(access(Path::new(r"C:\no-such-folder-of-dlp-discovery\no-such-file.docx")), Access::default());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::rules::{CIRCLE, TURNS};
    use crate::testing::Scratch;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::process::Command;
    use windows::core::{BOOL, PCWSTR};
    use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT};
    use windows::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    /// An account no computer knows: a user of a domain that does not exist.
    const UNNAMED: &str = "S-1-5-21-1004336348-1177238915-682003330-51399";
    /// The users of that domain (RID 513).
    const DOMAIN_USERS: &str = "S-1-5-21-1004336348-1177238915-682003330-513";

    /// Replaces the rules of a file with those written in the language of Windows for security descriptors
    /// (SDDL); nothing is inherited from the folder. Accounts are given by identifier or by the two-letter names
    /// of that language, so the test does not depend on the language of the system.
    fn rules(file: &Path, sddl: &str) {
        let path: Vec<u16> = file.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut list: *mut ACL = std::ptr::null_mut();
        let (mut present, mut defaulted) = (BOOL::default(), BOOL::default());
        // SAFETY: both strings end with zero and live through the calls; the descriptor the API allocates holds
        // the list of rules and is freed after the list was applied.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut descriptor, None).unwrap();
            GetSecurityDescriptorDacl(descriptor, &mut present, &mut list, &mut defaulted).unwrap();
            let status =
                SetNamedSecurityInfoW(PCWSTR(path.as_ptr()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, None, None, Some(list), None);
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            assert_eq!(status, ERROR_SUCCESS);
        }
    }

    /// What the C# agent answered for the files: its very question (`DiscoveryScanner.Access`) asked of .NET,
    /// through the PowerShell of Windows.
    fn as_the_c_sharp_agent(files: &[PathBuf]) -> Vec<Access> {
        const QUESTION: &str = r#"
            [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
            $sid = [Security.Principal.SecurityIdentifier]
            function Name($identity) { try { $identity.Translate([Security.Principal.NTAccount]).Value } catch { $identity.Value } }
            foreach ($file in $env:DLP_DISCOVERY_TEST_FILES.Split('|')) {
                $security = (New-Object IO.FileInfo $file).GetAccessControl('Owner, Access')
                $readers = New-Object 'Collections.Generic.List[string]'
                $open = $false
                foreach ($rule in $security.GetAccessRules($true, $true, $sid)) {
                    if ($rule.AccessControlType -ne 'Allow' -or -not ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadData)) { continue }
                    $value = $rule.IdentityReference.Value
                    if ('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545' -ccontains $value -or $value.EndsWith('-513')) { $open = $true }
                    $name = Name $rule.IdentityReference
                    if (-not $readers.Contains($name)) { $readers.Add($name) }
                }
                (@((Name $security.GetOwner($sid)), $open) + @($readers | Select-Object -First 50)) -join "`t"
            }
        "#;
        let files: Vec<String> = files.iter().map(|file| file.to_string_lossy().into_owned()).collect();
        let answered = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", QUESTION])
            .env("DLP_DISCOVERY_TEST_FILES", files.join("|"))
            .output()
            .expect("the PowerShell of Windows runs");
        assert!(answered.status.success(), "{}", String::from_utf8_lossy(&answered.stderr));
        String::from_utf8(answered.stdout)
            .expect("UTF-8")
            .lines()
            .map(|line| {
                let mut parts = line.trim_start_matches('\u{feff}').split('\t').map(str::to_string);
                Access { owner: parts.next().unwrap(), open_to_all: parts.next().unwrap() == "True", readers: parts.collect() }
            })
            .collect()
    }

    #[test]
    fn the_owner_and_the_readers_of_a_file_are_named_as_the_c_sharp_agent_named_them() {
        let scratch = Scratch::new("access");
        let mut cases = vec![
            // Rules inherited from the folder, as a file of a person usually has.
            ("унаследовано.docx".to_string(), None, false),
            ("закрыто.docx".to_string(), Some("D:P(A;;FA;;;SY)(A;;FR;;;BA)".to_string()), false),
            // A rule that denies, a rule that allows to write but not to read, and an account without a name.
            ("правила.docx".to_string(), Some(format!("D:P(D;;FR;;;BG)(A;;FA;;;SY)(A;;FR;;;BA)(A;;0x2;;;BU)(A;;FR;;;{UNNAMED})")), false),
            // Explicit rules are read by account, not as written: everybody comes before the system.
            ("всем.docx".to_string(), Some("D:P(A;;FA;;;SY)(A;;FR;;;WD)".to_string()), true),
            ("вошедшим.docx".to_string(), Some("D:P(A;;FA;;;SY)(A;;FR;;;AU)".to_string()), true),
            ("пользователям.docx".to_string(), Some("D:P(A;;FA;;;SY)(A;;0x120089;;;BU)".to_string()), true),
            ("домену.docx".to_string(), Some(format!("D:P(A;;FA;;;SY)(A;;FR;;;{DOMAIN_USERS})")), true),
            // Nobody but the owner, who is named in no rule.
            ("никому.docx".to_string(), Some("D:P".to_string()), false),
            // No list of rules at all: Windows lets everybody in.
            ("без правил.docx".to_string(), Some("D:NO_ACCESS_CONTROL".to_string()), true),
            // Not in the canonical order (allow before deny): read as written.
            ("не по порядку.docx".to_string(), Some("D:P(A;;FR;;;BU)(A;;FA;;;SY)(D;;FW;;;BG)".to_string()), true),
            // The same account twice, and a rule that only passes down (it means nothing on a file).
            ("дважды.docx".to_string(), Some("D:P(A;;FR;;;BA)(A;;FA;;;SY)(A;;FW;;;BA)(A;OICIIO;FR;;;WD)".to_string()), false),
        ];
        // Accounts of three domains in every order: the order of .NET that goes in a circle.
        for (given, _) in TURNS {
            let list: String = given.iter().map(|place| format!("(A;;FR;;;{})", CIRCLE[*place])).collect();
            cases.push((format!("круг-{}{}{}.docx", given[0], given[1], given[2]), Some(format!("D:P{list}")), false));
        }
        let files: Vec<PathBuf> = cases
            .iter()
            .map(|(name, sddl, _)| {
                let file = scratch.write(&format!("Документы/{name}"), "ИИН 900515300018");
                if let Some(sddl) = sddl {
                    rules(&file, sddl);
                }
                file
            })
            .collect();
        let ours: Vec<Access> = files.iter().map(|file| access(file)).collect();
        let theirs = as_the_c_sharp_agent(&files);
        assert_eq!(ours.len(), theirs.len());
        for (((name, _, open), ours), theirs) in cases.iter().zip(&ours).zip(&theirs) {
            assert_eq!(ours, theirs, "{name}");
            assert!(!ours.owner.is_empty() && !ours.owner.starts_with("S-1-"), "{name}: {ours:?}");
            assert_eq!(ours.open_to_all, *open, "{name}: {ours:?}");
        }

        assert!(!ours[0].readers.is_empty());
        assert_eq!(ours[1].readers.len(), 2);
        assert!(ours[1].readers.iter().all(|reader| reader.contains('\\')), "{:?}", ours[1]);
        // The account without a name is shown by its identifier, after the two that have one.
        assert_eq!(ours[2].readers[..2], ours[1].readers[..]);
        assert_eq!(ours[2].readers[2], UNNAMED);
        assert_eq!(ours[3].readers[1], ours[1].readers[0]);
        assert_eq!(ours[6].readers[1], DOMAIN_USERS);
        assert!(ours[7].readers.is_empty());
        assert_eq!(ours[8].readers, [ours[3].readers[0].clone()]);
        assert_eq!(ours[9].readers[1], ours[1].readers[0]);
        assert_eq!(ours[10].readers, ours[1].readers);
        for ((_, expected), ours) in TURNS.iter().zip(&ours[11..]) {
            assert_eq!(ours.readers, expected.map(|place| CIRCLE[place]));
        }
    }

    #[test]
    fn a_file_with_a_very_long_path_still_names_its_owner_and_readers() {
        let scratch = Scratch::new("access-long");
        let near = scratch.write("заявление.docx", "ИИН 900515300018");
        let deep = (0..12).map(|_| "очень-длинное-имя-папки-для-проверки").collect::<Vec<_>>().join("/");
        let far = scratch.write(&format!("{deep}/заявление.docx"), "ИИН 900515300018");
        assert!(far.to_string_lossy().chars().count() > 300);
        let named = access(&far);
        assert!(!named.owner.is_empty() && !named.readers.is_empty(), "{named:?}");
        // Both files inherit the rules of the same folder.
        assert_eq!(named, access(&near));
    }
}
