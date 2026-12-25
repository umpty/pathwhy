//! The permission check of Linux: `generic_permission` in `fs/namei.c` and
//! `posix_acl_permission` in `fs/posix_acl.c`.

use std::path::Path;

use crate::acl::{AccessList, PosixEntry, Tag};
use crate::node::Node;
use crate::perm::Perm;
use crate::rule::{Answer, Basis, Class, Doubt, Rule, Use};
use crate::subject::{Capability, Subject};

/// Decides whether the subject may use the file at `path`.
pub(crate) fn check(path: &Path, node: &Node, subject: &Subject, purpose: Use) -> Answer {
    let wanted = purpose.perm();
    if let AccessList::Unreadable = node.list
        && node.uid != subject.uid
    {
        return Answer::Unsure(Doubt::AccessList(path.to_owned()));
    }
    let (is_allowed, basis) = by_class(node, subject, wanted);
    if is_allowed {
        return Answer::Allowed(basis);
    }
    for capability in overriding(node, wanted) {
        match counts(*capability, node, subject) {
            Some(true) => return Answer::Allowed(Basis::Capability(*capability)),
            Some(false) => {}
            None => return Answer::Unsure(Doubt::UserNamespace(path.to_owned())),
        }
    }
    let is_stopped_by_bits = !node.is_directory()
        && wanted.contains(Perm::X)
        && counts(Capability::DacOverride, node, subject) == Some(true);
    Answer::Denied(if is_stopped_by_bits {
        Rule::NoExecuteBit
    } else {
        Rule::Permission { purpose, basis }
    })
}

/// The bits that the subject has without any capability, each asked alone.
pub(crate) fn rights(node: &Node, subject: &Subject) -> Perm {
    let mut rights = Perm::NONE;
    for bit in Perm::EACH {
        if by_class(node, subject, bit).0 {
            rights |= bit;
        }
    }
    rights
}

/// Whether a capability of the subject counts for this file. Nothing when that
/// depends on a user namespace that cannot be seen from here.
pub(crate) fn counts(capability: Capability, node: &Node, subject: &Subject) -> Option<bool> {
    if !subject.capabilities.has(capability) {
        Some(false)
    } else if subject.is_in_other_namespace || node.may_be_unmapped {
        None
    } else {
        Some(true)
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

fn by_class(node: &Node, subject: &Subject, wanted: Perm) -> (bool, Basis) {
    let mode = |class, has: Perm| (has.contains(wanted), Basis::Mode { class, has });
    if node.uid == subject.uid {
        return mode(Class::Owner, node.owner_has());
    }
    // The kernel looks at the list only when the group bits of the mode, which
    // hold its mask, are not all zero. Without them the entries do not count, and
    // somebody with an entry can have what others have.
    if let AccessList::Posix(entries) = &node.list
        && !node.group_has().is_empty()
        && let Some(answer) = by_list(entries, node, subject, wanted)
    {
        return answer;
    }
    if subject.is_in(node.gid) {
        mode(Class::Group, node.group_has())
    } else {
        mode(Class::Others, node.others_have())
    }
}

/// Nothing when the list has no entry that applies, which a valid list always has.
fn by_list(
    entries: &[PosixEntry],
    node: &Node,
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
            Tag::OwningGroup => subject.is_in(node.gid),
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
    use crate::subject::Capabilities;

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

    #[test]
    fn a_user_namespace_leaves_capabilities_in_doubt() {
        let mut unmapped = node(Kind::File, 0o600, 65534, 65534);
        unmapped.may_be_unmapped = true;
        let expected = Answer::Unsure(Doubt::UserNamespace("/f".into()));
        assert_eq!(
            check(Path::new("/f"), &unmapped, &root(), Use::Read),
            expected
        );
        assert!(!allows(&unmapped, &user(BOB, &[]), Use::Read));
        let elsewhere = Subject {
            is_in_other_namespace: true,
            ..root()
        };
        let closed = node(Kind::File, 0o600, ANN, DEV);
        assert_eq!(
            check(Path::new("/f"), &closed, &elsewhere, Use::Read),
            expected
        );
        let open = node(Kind::File, 0o644, ANN, DEV);
        assert!(allows(&open, &elsewhere, Use::Read));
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
