//! The permission check of Linux: `generic_permission` in `fs/namei.c` and
//! `posix_acl_permission` in `fs/posix_acl.c`.

use std::path::Path;

use crate::acl::{AccessList, PosixEntry, Tag};
use crate::node::{Meaning, Node};
use crate::perm::Perm;
use crate::rule::{Answer, Basis, Class, Doubt, Rule, Use};
use crate::subject::{Capability, Reach, Subject};

/// Decides whether the subject may use the file at `path`.
///
/// Where a number can stand for several users, every one of them has to lead to
/// the same answer.
pub(crate) fn check(path: &Path, node: &Node, subject: &Subject, purpose: Use) -> Answer {
    let mut answers = meanings(node).map(|owners| judge(path, node, owners, subject, purpose));
    let first = answers.next().expect("every number has a meaning");
    let is_allowed = |answer: &Answer| match answer {
        Answer::Allowed(_) => Some(true),
        Answer::Denied(_) => Some(false),
        Answer::Unsure(_) => None,
    };
    if answers.all(|other| is_allowed(&other) == is_allowed(&first)) {
        first
    } else {
        Answer::Unsure(Doubt::Owner(path.to_owned()))
    }
}

/// What the numbers of the owner and the group stand for.
#[derive(Clone, Copy)]
struct Owners {
    user: Meaning,
    group: Meaning,
}

fn meanings(node: &Node) -> impl Iterator<Item = Owners> {
    node.uid_means.iter().flat_map(|user| {
        node.gid_means.iter().map(|group| Owners {
            user: *user,
            group: *group,
        })
    })
}

impl Owners {
    const ITSELF: Self = Self {
        user: Meaning::Itself,
        group: Meaning::Itself,
    };

    fn is_owner(self, node: &Node, subject: &Subject) -> bool {
        self.user == Meaning::Itself && node.uid == subject.uid
    }

    fn is_in_group(self, node: &Node, subject: &Subject) -> bool {
        self.group == Meaning::Itself && subject.is_in(node.gid)
    }

    fn are_both(self, meaning: Meaning) -> bool {
        self.user == meaning && self.group == meaning
    }

    /// `HAS_UNMAPPED_ID` in `fs.h`.
    fn stop_writing(self) -> bool {
        self.user == Meaning::Unmapped || self.group == Meaning::Unmapped
    }
}

fn judge(path: &Path, node: &Node, owners: Owners, subject: &Subject, purpose: Use) -> Answer {
    let wanted = purpose.perm();
    if let AccessList::Unreadable = node.list
        && !owners.is_owner(node, subject)
    {
        return Answer::Unsure(Doubt::AccessList(path.to_owned()));
    }
    let (is_allowed, basis) = by_class(node, owners, subject, wanted);
    if purpose.changes() && owners.stop_writing() {
        return Answer::Denied(Rule::Permission { purpose, basis });
    }
    if is_allowed {
        return Answer::Allowed(basis);
    }
    for capability in overriding(node, wanted) {
        match counts_for(*capability, node, owners, subject) {
            Some(true) => return Answer::Allowed(Basis::Capability(*capability)),
            Some(false) => {}
            None => return Answer::Unsure(Doubt::UserNamespace(path.to_owned())),
        }
    }
    let is_stopped_by_bits = !node.is_directory()
        && wanted.contains(Perm::X)
        && counts_for(Capability::DacOverride, node, owners, subject) == Some(true);
    Answer::Denied(if is_stopped_by_bits {
        Rule::NoExecuteBit
    } else {
        Rule::Permission { purpose, basis }
    })
}

/// The bits that the subject has without any capability, each asked alone.
pub(crate) fn rights(node: &Node, subject: &Subject) -> Perm {
    let owners = meanings(node).next().unwrap_or(Owners::ITSELF);
    let mut rights = Perm::NONE;
    for bit in Perm::EACH {
        if by_class(node, owners, subject, bit).0 {
            rights |= bit;
        }
    }
    rights
}

/// Whether a capability of the subject counts for this file, which takes numbers
/// for both owners. Nothing when that depends on what cannot be seen from here.
pub(crate) fn counts(capability: Capability, node: &Node, subject: &Subject) -> Option<bool> {
    let mut answers = meanings(node).map(|owners| counts_for(capability, node, owners, subject));
    let first = answers.next()?;
    if answers.all(|other| other == first) {
        first
    } else {
        None
    }
}

fn counts_for(
    capability: Capability,
    node: &Node,
    owners: Owners,
    subject: &Subject,
) -> Option<bool> {
    if !subject.capabilities.has(capability) || !owners.are_both(Meaning::Itself) {
        return Some(false);
    }
    match &subject.reach {
        Reach::Everybody => Some(true),
        Reach::Among { users, groups } => {
            Some(users.contains(node.uid) && groups.contains(node.gid))
        }
        Reach::Unknown => None,
    }
}

/// The capabilities that make up for missing bits.
fn overriding(node: &Node, wanted: Perm) -> &'static [Capability] {
    use Capability::{DacOverride, DacReadSearch};
    if node.is_directory() {
        if wanted.contains(Perm::W) {
            &[DacOverride]
        } else {
            &[DacReadSearch, DacOverride]
        }
    } else if wanted == Perm::R {
        &[DacReadSearch, DacOverride]
    } else if !wanted.contains(Perm::X) || node.has_any_execute_bit() {
        &[DacOverride]
    } else {
        &[]
    }
}

fn by_class(node: &Node, owners: Owners, subject: &Subject, wanted: Perm) -> (bool, Basis) {
    let mode = |class, has: Perm| (has.contains(wanted), Basis::Mode { class, has });
    if owners.is_owner(node, subject) {
        return mode(Class::Owner, node.owner_has());
    }
    // The kernel looks at the list only when the group bits of the mode, which
    // hold its mask, are not all zero. Without them the entries do not count, and
    // somebody with an entry can have what others have.
    if let AccessList::Posix(entries) = &node.list
        && !node.group_has().is_empty()
        && let Some(answer) = by_list(entries, node, owners, subject, wanted)
    {
        return answer;
    }
    if owners.is_in_group(node, subject) {
        mode(Class::Group, node.group_has())
    } else {
        mode(Class::Others, node.others_have())
    }
}

/// Nothing when the list has no entry that applies, which a valid list always has.
fn by_list(
    entries: &[PosixEntry],
    node: &Node,
    owners: Owners,
    subject: &Subject,
    wanted: Perm,
) -> Option<(bool, Basis)> {
    let mask = entries
        .iter()
        .find(|entry| entry.tag == Tag::Mask)
        .map_or(Perm::ALL, |entry| entry.perm);
    let masked = |entry: &PosixEntry| {
        let left = entry.perm & mask;
        let basis = Basis::Entry {
            tag: entry.tag,
            has: entry.perm,
            left,
        };
        (left.contains(wanted), basis)
    };
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.tag == Tag::User(subject.uid))
    {
        return Some(masked(entry));
    }
    let groups: Vec<&PosixEntry> = entries
        .iter()
        .filter(|entry| match entry.tag {
            Tag::OwningGroup => owners.is_in_group(node, subject),
            Tag::Group(gid) => subject.is_in(gid),
            _ => false,
        })
        .collect();
    if let Some(entry) = groups.iter().find(|entry| entry.perm.contains(wanted)) {
        return Some(masked(entry));
    }
    match groups[..] {
        [] => {}
        [entry] => return Some(masked(entry)),
        _ => return Some((false, Basis::Groups)),
    }
    let others = entries.iter().find(|entry| entry.tag == Tag::Other)?;
    Some((
        others.perm.contains(wanted),
        Basis::Mode {
            class: Class::Others,
            has: others.perm,
        },
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::node::Kind;
    use crate::sample::{ANN, BOB, DEV, OPS, RW, node, root, user};
    use crate::subject::{Capabilities, IdMap};

    /// What `setfacl -m` does: it sets the entries, and the mask to everything that
    /// the entries hold unless one is given.
    pub(crate) fn set_entries(node: &mut Node, changes: &[PosixEntry]) {
        let entry = |tag, perm| PosixEntry { tag, perm };
        let mut entries = match &node.list {
            AccessList::Posix(entries) => entries.clone(),
            _ => vec![
                entry(Tag::Owner, node.owner_has()),
                entry(Tag::OwningGroup, node.group_has()),
                entry(Tag::Other, node.others_have()),
            ],
        };
        for change in changes {
            entries.retain(|known| known.tag != change.tag);
            entries.push(*change);
        }
        if !changes.iter().any(|change| change.tag == Tag::Mask) {
            entries.retain(|known| known.tag != Tag::Mask);
            let all = entries
                .iter()
                .filter(|known| known.is_masked())
                .fold(Perm::NONE, |all, known| all | known.perm);
            entries.push(entry(Tag::Mask, all));
        }
        let mask = entries
            .iter()
            .find(|known| known.tag == Tag::Mask)
            .map_or(Perm::NONE, |known| known.perm);
        node.mode = node.mode & !0o070 | mask.bits() << 3;
        node.list = AccessList::Posix(entries);
    }

    fn with(mode: u32, entries: &[(Tag, u32)]) -> Node {
        let mut node = node(Kind::File, mode, ANN, DEV);
        let entries: Vec<PosixEntry> = entries
            .iter()
            .map(|(tag, bits)| PosixEntry {
                tag: *tag,
                perm: Perm::from_bits(*bits),
            })
            .collect();
        set_entries(&mut node, &entries);
        node.mode = mode;
        node
    }

    fn allows(node: &Node, subject: &Subject, purpose: Use) -> bool {
        matches!(
            check(Path::new("/f"), node, subject, purpose),
            Answer::Allowed(_)
        )
    }

    #[test]
    fn one_class_decides_alone() {
        let open_to_others = node(Kind::File, 0o077, ANN, DEV);
        assert!(!allows(&open_to_others, &user(ANN, &[DEV]), Use::Read));
        assert!(allows(&open_to_others, &user(BOB, &[DEV]), Use::Read));
        let closed_to_group = node(Kind::File, 0o707, ANN, DEV);
        assert!(!allows(
            &closed_to_group,
            &user(BOB, &[OPS, DEV]),
            Use::Read
        ));
        assert!(allows(&closed_to_group, &user(BOB, &[OPS]), Use::Read));
    }

    #[test]
    fn the_mask_limits_named_entries_and_not_the_owner() {
        let masked = with(0o740, &[(Tag::User(BOB), 6), (Tag::Mask, 4)]);
        assert!(allows(&masked, &user(BOB, &[OPS]), Use::Read));
        assert!(!allows(&masked, &user(BOB, &[OPS]), Use::Write));
        assert!(allows(&masked, &user(ANN, &[OPS]), Use::Write));
        let Answer::Denied(Rule::Permission { basis, .. }) =
            check(Path::new("/f"), &masked, &user(BOB, &[]), Use::Write)
        else {
            panic!("it is refused")
        };
        assert_eq!(
            basis,
            Basis::Entry {
                tag: Tag::User(BOB),
                has: RW,
                left: Perm::R
            }
        );
    }

    #[test]
    fn one_group_entry_has_to_hold_every_bit() {
        let mut split = with(
            0o077,
            &[(Tag::OwningGroup, 2), (Tag::Group(OPS), 1), (Tag::Mask, 7)],
        );
        split.kind = Kind::Directory;
        let both = user(BOB, &[DEV, OPS]);
        assert!(allows(&split, &both, Use::Enter));
        assert_eq!(
            check(Path::new("/f"), &split, &both, Use::AddFile),
            Answer::Denied(Rule::Permission {
                purpose: Use::AddFile,
                basis: Basis::Groups
            })
        );
        assert_eq!(rights(&split, &both), Perm::W | Perm::X);
    }

    #[test]
    fn who_has_no_entry_gets_what_others_have() {
        let list = with(0o774, &[(Tag::User(BOB), 7), (Tag::Mask, 7)]);
        let stranger = user(1003, &[OPS]);
        assert!(allows(&list, &stranger, Use::Read));
        assert!(!allows(&list, &stranger, Use::Write));
    }

    #[test]
    fn an_empty_mask_turns_the_list_off() {
        let list = with(0o604, &[(Tag::User(BOB), 0), (Tag::Mask, 0)]);
        assert!(allows(&list, &user(BOB, &[OPS]), Use::Read));
        assert!(!allows(&list, &user(BOB, &[DEV]), Use::Read));
    }

    #[test]
    fn capabilities_make_up_for_missing_bits() {
        let reader = Subject {
            capabilities: Capabilities::from_bits(1 << 2),
            ..user(BOB, &[])
        };
        let closed = node(Kind::File, 0, ANN, DEV);
        assert!(allows(&closed, &reader, Use::Read));
        assert!(!allows(&closed, &reader, Use::Write));
        assert!(allows(&closed, &root(), Use::Write));
        assert_eq!(
            check(Path::new("/f"), &closed, &root(), Use::Execute),
            Answer::Denied(Rule::NoExecuteBit)
        );
        let executable = node(Kind::File, 0o001, ANN, DEV);
        assert!(allows(&executable, &root(), Use::Execute));
        let directory = node(Kind::Directory, 0, ANN, DEV);
        assert!(allows(&directory, &reader, Use::Enter));
        assert!(!allows(&directory, &reader, Use::AddFile));
        assert!(allows(&directory, &root(), Use::AddFile));
    }

    fn owned(mode: u32, uid: u32, gid: u32, means: &'static [Meaning]) -> Node {
        Node {
            uid_means: means,
            gid_means: means,
            ..node(Kind::File, mode, uid, gid)
        }
    }

    const NOBODY: u32 = 65534;

    /// The kernel compares the real owner, for which the same number is shown.
    #[test]
    fn a_number_that_stands_for_somebody_else_is_nobody() {
        let nobody = user(NOBODY, &[NOBODY]);
        let foreign = |mode| owned(mode, NOBODY, NOBODY, &[Meaning::Foreign]);
        assert!(!allows(&foreign(0o600), &nobody, Use::Read));
        assert!(!allows(&foreign(0o060), &nobody, Use::Read));
        assert!(allows(&foreign(0o004), &nobody, Use::Read));
        assert!(allows(&foreign(0o006), &nobody, Use::Write));
        assert!(!allows(&foreign(0o600), &root(), Use::Read));
        let unmapped = |mode| owned(mode, NOBODY, NOBODY, &[Meaning::Unmapped]);
        assert!(allows(&unmapped(0o666), &nobody, Use::Read));
        assert!(!allows(&unmapped(0o666), &nobody, Use::Write));
        assert!(!allows(&unmapped(0o666), &root(), Use::Write));
    }

    #[test]
    fn a_number_with_two_meanings_is_in_doubt_where_they_differ() {
        const EITHER: &[Meaning] = &[Meaning::Itself, Meaning::Foreign];
        let nobody = user(NOBODY, &[NOBODY]);
        let ask = |mode, subject: &Subject| {
            let node = owned(mode, NOBODY, NOBODY, EITHER);
            check(Path::new("/f"), &node, subject, Use::Read)
        };
        let doubt = Answer::Unsure(Doubt::Owner("/f".into()));
        assert_eq!(ask(0o600, &nobody), doubt);
        assert_eq!(ask(0o004, &nobody), doubt);
        assert_eq!(ask(0o600, &root()), doubt);
        assert!(matches!(ask(0o644, &nobody), Answer::Allowed(_)));
        assert!(matches!(ask(0o600, &user(BOB, &[])), Answer::Denied(_)));
        let node = owned(0o600, NOBODY, NOBODY, EITHER);
        assert_eq!(counts(Capability::Fowner, &node, &root()), None);
    }

    #[test]
    fn capabilities_in_another_user_namespace_count_for_its_users() {
        let ids = |first| IdMap::new(vec![(first, 100)]);
        let among = |users, groups| Subject {
            reach: Reach::Among {
                users: ids(users),
                groups: ids(groups),
            },
            ..root()
        };
        let closed = node(Kind::File, 0o600, ANN, DEV);
        assert!(allows(&closed, &among(1000, 0), Use::Read));
        assert!(!allows(&closed, &among(2000, 0), Use::Read));
        assert!(!allows(&closed, &among(1000, 100), Use::Read));
        let unknown = Subject {
            reach: Reach::Unknown,
            ..root()
        };
        assert_eq!(
            check(Path::new("/f"), &closed, &unknown, Use::Read),
            Answer::Unsure(Doubt::UserNamespace("/f".into()))
        );
        let open = node(Kind::File, 0o644, ANN, DEV);
        assert!(allows(&open, &unknown, Use::Read));
    }

    #[test]
    fn an_unreadable_list_is_not_guessed_at() {
        let mut node = node(Kind::File, 0o640, ANN, DEV);
        node.list = AccessList::Unreadable;
        assert!(allows(&node, &user(ANN, &[]), Use::Read));
        assert_eq!(
            check(Path::new("/f"), &node, &user(BOB, &[]), Use::Read),
            Answer::Unsure(Doubt::AccessList("/f".into()))
        );
    }
}
