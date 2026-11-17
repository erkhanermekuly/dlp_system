//! The access rules of a file as the C# agent read them.
//!
//! The C# agent asked .NET for the rules. .NET does not hand them out as Windows keeps them: it drops those that
//! never apply to a file and, when the list is in the canonical order of Windows, sorts the explicit ones by
//! account. The readers are named here in that very order, so the report — and which fifty readers are kept of
//! a file with more — does not change with the agent.

use crate::access::{Access, MAX_READERS};

/// The right to read the data of a file in the access mask of a rule (`FILE_READ_DATA`).
const READ_DATA: u32 = 0x0001;
/// A rule that only passes down to what is created below, and one that came down from the folder above.
const INHERIT_ONLY: u8 = 0x08;
const INHERITED: u8 = 0x10;
/// Kinds of rules: allow, and allow under a condition; a compound rule (reserved by Windows).
const ALLOWED: u8 = 0;
const ALLOWED_ON_CONDITION: u8 = 9;
const COMPOUND: u8 = 4;
/// «Everyone» (S-1-1-0) in the binary form of Windows.
const WORLD: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

/// A security identifier as it lies in the rules of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sid {
    /// The binary form of Windows, for the questions asked of the system.
    pub bytes: Vec<u8>,
    authority: u64,
    parts: Vec<u32>,
}

impl Sid {
    /// Reads the identifier at the start of `bytes`; `None` when it does not fit in them.
    pub fn parse(bytes: &[u8]) -> Option<Sid> {
        let count = usize::from(*bytes.get(1)?);
        let whole = bytes.get(..8 + 4 * count)?;
        let authority = whole[2..8].iter().fold(0u64, |value, byte| value << 8 | u64::from(*byte));
        let parts = whole[8..].as_chunks::<4>().0.iter().map(|part| u32::from_le_bytes(*part)).collect();
        Some(Sid { bytes: whole.to_vec(), authority, parts })
    }

    /// «S-1-5-21-…».
    pub fn text(&self) -> String {
        self.parts.iter().fold(format!("S-1-{}", self.authority), |text, part| format!("{text}-{part}"))
    }

    /// The order .NET gives identifiers: by authority, by the number of parts, then by the first part that
    /// differs — as the difference of two signed numbers, which may wrap around. That is why this is not a
    /// plain comparison, and why the sorting below is the one of .NET step by step.
    fn order(&self, other: &Sid) -> i32 {
        if self.authority != other.authority {
            return if self.authority < other.authority { -1 } else { 1 };
        }
        if self.parts.len() != other.parts.len() {
            return if self.parts.len() < other.parts.len() { -1 } else { 1 };
        }
        self.parts.iter().zip(&other.parts).map(|(mine, theirs)| (*mine as i32).wrapping_sub(*theirs as i32)).find(|difference| *difference != 0).unwrap_or(0)
    }
}

/// How the bytes of a rule are laid out.
#[derive(PartialEq)]
enum Shape {
    /// Access mask, then the account: allow, deny, audit, alarm, and the same under a condition.
    Common,
    /// Access mask, flags, up to two object types, then the account: rules of directory objects.
    Object,
    /// Anything else.
    Other,
}

fn shape(kind: u8) -> Shape {
    match kind {
        0..=3 | 9 | 10 | 13 | 14 => Shape::Common,
        5..=8 | 11 | 12 | 15 | 16 => Shape::Object,
        _ => Shape::Other,
    }
}

fn allows(kind: u8) -> bool {
    matches!(kind, 0 | 5 | 9 | 11)
}

fn denies(kind: u8) -> bool {
    matches!(kind, 1 | 6 | 10 | 12)
}

/// A rule of the list of a file, as Windows keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    kind: u8,
    flags: u8,
    mask: u32,
    sid: Option<Sid>,
}

impl Rule {
    /// Reads a rule from its bytes (header: kind, flags, size; then what the kind holds).
    pub fn parse(bytes: &[u8]) -> Option<Rule> {
        let (kind, flags) = (*bytes.first()?, *bytes.get(1)?);
        let number = |at: usize| bytes.get(at..at + 4).map(|four| u32::from_le_bytes([four[0], four[1], four[2], four[3]]));
        let sid = match shape(kind) {
            Shape::Common => bytes.get(8..).and_then(Sid::parse),
            Shape::Object => {
                // Each object type that is present (two flags) takes sixteen bytes before the account.
                let present = number(8)?;
                bytes.get(12 + 16 * (present & 1) as usize + 16 * (present >> 1 & 1) as usize..).and_then(Sid::parse)
            }
            Shape::Other => None,
        };
        Some(Rule { kind, flags, mask: number(4).unwrap_or(0), sid })
    }

    /// The rule that stands for a file without a list of rules: Windows lets everybody do everything with it.
    pub fn everybody() -> Rule {
        Rule { kind: ALLOWED, flags: 0, mask: u32::MAX, sid: Sid::parse(&WORLD) }
    }

    /// Where .NET puts a rule when it sorts a list: explicit deny, explicit allow, then those it does not know
    /// and the inherited ones, each of the last two groups in the order found (`place`).
    fn rank(&self, place: usize) -> usize {
        const GROUP: usize = u16::MAX as usize;
        if self.flags & INHERITED != 0 {
            return 2 * GROUP + place;
        }
        match self.kind {
            1 | 10 => 0,
            6 | 12 => 1,
            0 | 9 => 2,
            5 | 11 => 3,
            _ => GROUP + place,
        }
    }
}

/// The rules of a file as .NET hands them out, in its order.
fn as_dotnet_reads(mut rules: Vec<Rule>) -> Vec<Rule> {
    // Rules that never take part in the access to a file: without any right, only to be passed down, or
    // (in a list of access rules) for auditing.
    rules.retain(|rule| {
        let has_mask = shape(rule.kind) != Shape::Other || rule.kind == COMPOUND;
        !(has_mask && rule.mask == 0) && rule.flags & INHERIT_ONLY == 0 && (shape(rule.kind) == Shape::Other || allows(rule.kind) || denies(rule.kind))
    });
    // The canonical order of Windows: explicit deny, explicit allow, inherited. A list in another order (written
    // by a program that did not care) is left as it is.
    let mut stage = 0;
    for rule in &rules {
        let now = if rule.flags & INHERITED != 0 {
            2
        } else if shape(rule.kind) == Shape::Other {
            return rules;
        } else {
            usize::from(allows(rule.kind))
        };
        if now < stage {
            return rules;
        }
        stage = now;
    }
    let mut order: Vec<usize> = (0..rules.len()).collect();
    if order.len() > 1 {
        let last = order.len() - 1;
        quick_sort(&mut order, &rules, 0, last);
    }
    order.into_iter().map(|place| rules[place].clone()).collect()
}

/// -1, 0, 1: how two rules (by their places in the list as found) stand to each other for .NET.
fn compare(rules: &[Rule], one: usize, other: usize) -> i32 {
    let (rank, other_rank) = (rules[one].rank(one), rules[other].rank(other));
    if rank != other_rank {
        return if rank < other_rank { -1 } else { 1 };
    }
    match (&rules[one].sid, &rules[other].sid) {
        (Some(sid), Some(other_sid)) => sid.order(other_sid).signum(),
        _ => 0,
    }
}

/// The sorting of .NET (`CommonAcl.QuickSort`), kept step for step: with an order of identifiers that is not
/// always consistent, another way of sorting would put the same rules in another order.
fn quick_sort(order: &mut [usize], rules: &[Rule], mut left: usize, mut right: usize) {
    if left >= right {
        return;
    }
    let (first, last) = (left, right);
    let pivot = order[left];
    while left < right {
        while compare(rules, order[right], pivot) != -1 && left < right {
            right -= 1;
        }
        if left != right {
            order[left] = order[right];
            left += 1;
        }
        while compare(rules, order[left], pivot) != 1 && left < right {
            left += 1;
        }
        if left != right {
            order[right] = order[left];
            right -= 1;
        }
    }
    order[left] = pivot;
    let middle = left;
    if first < middle {
        quick_sort(order, rules, first, middle - 1);
    }
    if last > middle {
        quick_sort(order, rules, middle + 1, last);
    }
}

/// The accounts a list of rules lets read the data of the file, in the order of .NET.
pub(crate) fn allowed_to_read(rules: Vec<Rule>) -> Vec<Sid> {
    as_dotnet_reads(rules)
        .into_iter()
        .filter(|rule| matches!(rule.kind, ALLOWED | ALLOWED_ON_CONDITION) && rule.mask & READ_DATA != 0)
        .filter_map(|rule| rule.sid)
        .collect()
}

/// An account named in the security descriptor of a file: its identifier and its name.
pub(crate) struct Account {
    pub sid: String,
    pub name: String,
}

/// Everyone, Authenticated Users, the Users of the computer; Domain Users (RID 513) of any domain reads as
/// «everybody of the organisation».
fn everybody(sid: &str) -> bool {
    matches!(sid, "S-1-1-0" | "S-1-5-11" | "S-1-5-32-545") || sid.ends_with("-513")
}

/// What the report keeps of the accounts allowed to read a file.
pub(crate) fn summary(owner: String, allowed: Vec<Account>) -> Access {
    let mut access = Access { owner, ..Access::default() };
    for account in allowed {
        access.open_to_all |= everybody(&account.sid);
        if !access.readers.contains(&account.name) {
            access.readers.push(account.name);
        }
    }
    access.readers.truncate(MAX_READERS);
    access
}

/// Three accounts of different domains whose first parts differ by more than a signed number holds: each stands
/// «before» the next and the last «before» the first.
#[cfg(test)]
pub(crate) const CIRCLE: [&str; 3] = ["S-1-5-21-0-1-1-1001", "S-1-5-21-1500000000-1-1-1001", "S-1-5-21-3000000000-1-1-1001"];
/// The six lists of the three, by their places in [`CIRCLE`], and what .NET makes of each.
#[cfg(test)]
pub(crate) const TURNS: [([usize; 3], [usize; 3]); 6] =
    [([0, 1, 2], [2, 0, 1]), ([1, 2, 0], [0, 1, 2]), ([2, 0, 1], [1, 2, 0]), ([2, 1, 0], [1, 2, 0]), ([0, 2, 1], [2, 0, 1]), ([1, 0, 2], [0, 1, 2])];

#[cfg(test)]
mod tests {
    use super::*;

    fn account(sid: &str, name: &str) -> Account {
        Account { sid: sid.into(), name: name.into() }
    }

    /// The binary form of an identifier written as text.
    fn sid(text: &str) -> Vec<u8> {
        let mut numbers = text.split('-').skip(2).map(|number| number.parse::<u64>().unwrap());
        let authority = numbers.next().unwrap();
        let parts: Vec<u32> = numbers.map(|part| part as u32).collect();
        let mut bytes = vec![1, parts.len() as u8];
        bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
        parts.iter().for_each(|part| bytes.extend_from_slice(&part.to_le_bytes()));
        bytes
    }

    /// A rule of a common kind, read from its bytes as Windows keeps them.
    fn rule(kind: u8, flags: u8, mask: u32, account: &str) -> Rule {
        let account = sid(account);
        let mut bytes = vec![kind, flags];
        bytes.extend_from_slice(&((8 + account.len()) as u16).to_le_bytes());
        bytes.extend_from_slice(&mask.to_le_bytes());
        bytes.extend_from_slice(&account);
        Rule::parse(&bytes).unwrap()
    }

    fn readers(rules: Vec<Rule>) -> Vec<String> {
        allowed_to_read(rules).iter().map(Sid::text).collect()
    }

    const SYSTEM: &str = "S-1-5-18";
    const ADMINISTRATORS: &str = "S-1-5-32-544";
    const USERS: &str = "S-1-5-32-545";
    const EVERYONE: &str = "S-1-1-0";
    const IVANOV: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
    const READ: u32 = 0x0012_0089;
    const FULL: u32 = 0x001F_01FF;
    const DENIED: u8 = 1;

    #[test]
    fn an_identifier_is_read_from_its_bytes_and_written_as_text() {
        for text in [EVERYONE, SYSTEM, USERS, IVANOV, "S-1-5-21-3000000000-4294967295-1-513", "S-1-15-2-1"] {
            let bytes = sid(text);
            let read = Sid::parse(&bytes).unwrap();
            assert_eq!(read.text(), text);
            assert_eq!(read.bytes, bytes);
        }
        assert_eq!(Sid::parse(&WORLD).unwrap().text(), EVERYONE);
        // What follows an identifier in a rule is not a part of it; an identifier cut short is none.
        let mut longer = sid(USERS);
        longer.extend_from_slice(&[7, 7, 7, 7]);
        assert_eq!(Sid::parse(&longer).unwrap().text(), USERS);
        assert_eq!(Sid::parse(&sid(USERS)[..15]), None);
        assert_eq!(Sid::parse(&[]), None);
    }

    #[test]
    fn explicit_rules_of_a_canonical_list_are_read_by_account_and_inherited_ones_in_their_order() {
        // By authority, then by the number of parts, then by the parts.
        let explicit = vec![rule(ALLOWED, 0, FULL, IVANOV), rule(ALLOWED, 0, READ, USERS), rule(ALLOWED, 0, FULL, SYSTEM), rule(ALLOWED, 0, READ, EVERYONE)];
        assert_eq!(readers(explicit), [EVERYONE, SYSTEM, USERS, IVANOV]);
        let inherited = vec![rule(ALLOWED, INHERITED, FULL, IVANOV), rule(ALLOWED, INHERITED, READ, USERS), rule(ALLOWED, INHERITED, FULL, SYSTEM)];
        assert_eq!(readers(inherited), [IVANOV, USERS, SYSTEM]);
        let mixed = vec![
            rule(DENIED, 0, READ, "S-1-5-32-546"),
            rule(ALLOWED, 0, READ, USERS),
            rule(ALLOWED, 0, READ, ADMINISTRATORS),
            rule(ALLOWED, INHERITED, FULL, IVANOV),
            rule(ALLOWED, INHERITED, FULL, SYSTEM),
        ];
        assert_eq!(readers(mixed), [ADMINISTRATORS, USERS, IVANOV, SYSTEM]);
    }

    #[test]
    fn a_list_that_is_not_in_the_canonical_order_is_read_as_it_is() {
        let allow_before_deny = vec![rule(ALLOWED, 0, READ, USERS), rule(ALLOWED, 0, FULL, SYSTEM), rule(DENIED, 0, READ, "S-1-5-32-546")];
        assert_eq!(readers(allow_before_deny), [USERS, SYSTEM]);
        let explicit_after_inherited = vec![rule(ALLOWED, INHERITED, READ, USERS), rule(ALLOWED, 0, FULL, SYSTEM), rule(ALLOWED, 0, READ, EVERYONE)];
        assert_eq!(readers(explicit_after_inherited), [USERS, SYSTEM, EVERYONE]);
        // A rule of a kind .NET does not know, written explicitly.
        let unknown = vec![rule(ALLOWED, 0, READ, USERS), rule(ALLOWED, 0, FULL, SYSTEM), Rule { kind: 17, flags: 0, mask: 1, sid: None }];
        assert_eq!(readers(unknown), [USERS, SYSTEM]);
    }

    #[test]
    fn only_rules_that_allow_to_read_the_data_of_the_file_itself_make_a_reader() {
        let rules = vec![
            rule(DENIED, 0, READ, EVERYONE),
            // May write, not read.
            rule(ALLOWED, 0, 0x2, USERS),
            // A generic right, not the right to read data.
            rule(ALLOWED, 0, 0x8000_0000, ADMINISTRATORS),
            // Only passed down to what is created below.
            rule(ALLOWED, INHERIT_ONLY, READ, IVANOV),
            // No right at all; a rule for auditing.
            rule(ALLOWED, 0, 0, SYSTEM),
            rule(2, 0, READ, SYSTEM),
            rule(ALLOWED_ON_CONDITION, 0, READ, "S-1-5-11"),
            rule(ALLOWED, 0, READ, "S-1-5-32-547"),
        ];
        assert_eq!(readers(rules), ["S-1-5-11", "S-1-5-32-547"]);
        // A rule of a directory object names an account but is not an access rule of a file.
        let mut object = vec![5, 0, 0, 0];
        object.extend_from_slice(&READ.to_le_bytes());
        object.extend_from_slice(&1u32.to_le_bytes());
        object.extend_from_slice(&[0xAB; 16]);
        object.extend_from_slice(&sid(USERS));
        let object = Rule::parse(&object).unwrap();
        assert_eq!(object.sid.as_ref().map(Sid::text).as_deref(), Some(USERS));
        assert!(readers(vec![object]).is_empty());
        // A file without a list of rules is open to everybody.
        assert_eq!(readers(vec![Rule::everybody()]), [EVERYONE]);
    }

    #[test]
    fn accounts_of_different_domains_are_read_in_the_order_of_dotnet_even_where_it_goes_in_a_circle() {
        let order = |one: usize, other: usize| Sid::parse(&sid(CIRCLE[one])).unwrap().order(&Sid::parse(&sid(CIRCLE[other])).unwrap()).signum();
        assert_eq!((order(0, 1), order(1, 2), order(2, 0)), (-1, -1, -1));
        assert_eq!((order(1, 0), order(2, 1), order(0, 2), order(1, 1)), (1, 1, 1, 0));
        // The same lists are given to .NET itself in the tests of the access to files on Windows.
        for (given, expected) in TURNS {
            let read = readers(given.iter().map(|place| rule(ALLOWED, 0, READ, CIRCLE[*place])).collect());
            assert_eq!(read, expected.map(|place| CIRCLE[place]), "{given:?}");
        }
    }

    #[test]
    fn many_rules_are_sorted_as_any_sorting_would_where_the_order_is_plain() {
        // Accounts of one domain differ in their last part only: the order of .NET is the order of numbers.
        let numbers: Vec<u32> = (0..500u32).map(|n| 1000 + (n * 7919) % 5003).collect();
        let rules: Vec<Rule> = numbers.iter().map(|number| rule(ALLOWED, 0, READ, &format!("S-1-5-21-1004336348-1177238915-682003330-{number}"))).collect();
        let mut sorted = numbers.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let mut read = readers(rules);
        read.dedup();
        assert_eq!(read, sorted.iter().map(|number| format!("S-1-5-21-1004336348-1177238915-682003330-{number}")).collect::<Vec<_>>());
    }

    #[test]
    fn everybody_is_the_world_the_authenticated_the_users_of_the_computer_and_of_a_domain() {
        assert!(everybody("S-1-1-0"));
        assert!(everybody("S-1-5-11"));
        assert!(everybody("S-1-5-32-545"));
        assert!(everybody("S-1-5-21-1004336348-1177238915-682003330-513"));
        assert!(!everybody("S-1-5-18"));
        assert!(!everybody("S-1-5-32-544"));
        assert!(!everybody("S-1-5-21-1004336348-1177238915-682003330-1513"));
    }

    #[test]
    fn readers_are_named_once_and_no_more_than_the_server_keeps() {
        let allowed = vec![
            account("S-1-5-21-1-2-3-1001", r"KAZTBU\ivanov"),
            account("S-1-5-18", r"NT AUTHORITY\SYSTEM"),
            account("S-1-5-21-1-2-3-1001", r"KAZTBU\ivanov"),
        ];
        let access = summary(r"KAZTBU\ivanov".into(), allowed);
        assert_eq!(access, Access { owner: r"KAZTBU\ivanov".into(), readers: vec![r"KAZTBU\ivanov".into(), r"NT AUTHORITY\SYSTEM".into()], open_to_all: false });

        let many: Vec<Account> = (0..60).map(|n| account(&format!("S-1-5-21-1-2-3-{}", 2000 + n), &format!("KAZTBU\\user{n}"))).collect();
        let crowded = summary(String::new(), many.into_iter().chain([account("S-1-5-32-545", r"BUILTIN\Users")]).collect());
        assert_eq!(crowded.readers.len(), MAX_READERS);
        // A file is open to everybody even when «everybody» did not fit among the names kept.
        assert!(crowded.open_to_all);
    }
}
