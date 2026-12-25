//! The permission check of macOS: `vnode_authorize` in `bsd/vfs/vfs_subr.c` and
//! `kauth_acl_evaluate` in `bsd/kern/kern_authorization.c`.

use std::path::Path;

use crate::acl::{AccessList, Ace, Right, Who};
use crate::node::{Kind, Node};
use crate::perm::Perm;
use crate::rule::{Answer, Basis, Class, Doubt, Rule, Use};
use crate::subject::Subject;

/// Decides whether the subject may use the file at `path`.
///
/// Removing an entry is a question about two files, see [`check_removal`].
pub(crate) fn check(path: &Path, node: &Node, subject: &Subject, purpose: Use) -> Answer {
    if purpose == Use::Execute && node.kind == Kind::File && !node.has_any_execute_bit() {
        return Answer::Denied(Rule::NoExecuteBit);
    }
    if subject.uid == 0 {
        return Answer::Allowed(Basis::Superuser);
    }
    let (right, bit) = needs(purpose);
    by_list(path, node, subject, right).unwrap_or_else(|| by_mode(node, subject, purpose, bit))
}

/// Decides whether the subject may take `entry` out of `directory`.
///
/// An entry in the list of either allows it against the sticky bit.
pub(crate) fn check_removal(
    (path, entry): (&Path, &Node),
    (directory_path, directory): (&Path, &Node),
    subject: &Subject,
) -> Removal {
    if subject.uid == 0 {
        return Removal::Directory(Answer::Allowed(Basis::Superuser));
    }
    if let Some(answer) = by_list(path, entry, subject, Right::Delete) {
        return Removal::Entry(relabel(answer));
    }
    if let Some(answer) = by_list(directory_path, directory, subject, Right::DeleteChild) {
        return Removal::Directory(relabel(answer));
    }
    let answer = by_mode(directory, subject, Use::Remove, Perm::W);
    if matches!(answer, Answer::Allowed(_))
        && directory.is_sticky()
        && !is_owner(entry, subject)
        && !is_owner(directory, subject)
    {
        return Removal::Entry(Answer::Denied(Rule::Sticky {
            owner: entry.uid,
            directory_owner: directory.uid,
        }));
    }
    Removal::Directory(answer)
}

/// Which of the two files decided.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Removal {
    Entry(Answer),
    Directory(Answer),
}

fn relabel(answer: Answer) -> Answer {
    match answer {
        Answer::Denied(Rule::Permission { basis, .. }) => Answer::Denied(Rule::Permission {
            purpose: Use::Remove,
            basis,
        }),
        answer => answer,
    }
}

/// The right in an access list that a use takes, and the bit of the mode that
/// stands in for it.
pub(crate) const fn needs(purpose: Use) -> (Right, Perm) {
    match purpose {
        Use::Enter | Use::Execute => (Right::Execute, Perm::X),
        Use::Read => (Right::Read, Perm::R),
        Use::Write | Use::AddFile => (Right::Write, Perm::W),
        Use::AddDirectory => (Right::Append, Perm::W),
        Use::Remove => (Right::DeleteChild, Perm::W),
    }
}

const fn purpose_of(right: Right) -> Use {
    match right {
        Right::Read => Use::Read,
        Right::Write => Use::Write,
        Right::Execute => Use::Execute,
        Right::Append => Use::AddDirectory,
        Right::Delete | Right::DeleteChild => Use::Remove,
    }
}

/// The answer of the first entry that applies, or nothing when none does.
fn by_list(path: &Path, node: &Node, subject: &Subject, right: Right) -> Option<Answer> {
    let entries = match &node.list {
        AccessList::Extended(entries) => entries,
        AccessList::Unreadable => {
            return Some(Answer::Unsure(Doubt::AccessList(path.to_owned())));
        }
        _ => return None,
    };
    for (place, ace) in entries.iter().enumerate() {
        if ace.only_inherited || !ace.rights.contains(&right) {
            continue;
        }
        if applies(ace, subject) {
            let basis = Basis::Ace {
                place,
                ace: ace.clone(),
            };
            return Some(if ace.allows {
                Answer::Allowed(basis)
            } else {
                Answer::Denied(Rule::Permission {
                    purpose: purpose_of(right),
                    basis,
                })
            });
        }
        // The kernel assumes the worst about an account it cannot find.
        if ace.who == Who::Unknown && !ace.allows {
            return Some(Answer::Unsure(Doubt::AccessList(path.to_owned())));
        }
    }
    None
}

fn applies(ace: &Ace, subject: &Subject) -> bool {
    match ace.who {
        Who::User(uid) => uid == subject.uid,
        Who::Group(gid) => subject.is_in(gid),
        Who::Unknown => false,
    }
}

pub(crate) fn is_owner(node: &Node, subject: &Subject) -> bool {
    /// The user `_unknown`, whose files belong to whoever looks at them.
    const NOBODY_IN_PARTICULAR: u32 = 99;
    node.mount.ignores_owners || node.uid == NOBODY_IN_PARTICULAR || node.uid == subject.uid
}

fn by_mode(node: &Node, subject: &Subject, purpose: Use, bit: Perm) -> Answer {
    let (class, has) = if is_owner(node, subject) {
        (Class::Owner, node.owner_has())
    } else if subject.is_in(node.gid) {
        (Class::Group, node.group_has())
    } else {
        (Class::Others, node.others_have())
    };
    let basis = Basis::Mode { class, has };
    if has.contains(bit) {
        Answer::Allowed(basis)
    } else {
        Answer::Denied(Rule::Permission { purpose, basis })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sample::{ANN, BOB, DEV, OPS, node, user};

    /// What `chmod +a` does: denials come before permissions.
    pub(crate) fn add_entry(node: &mut Node, uid: u32, words: &[&str], is_first: bool) {
        let rights = [
            Right::Read,
            Right::Write,
            Right::Execute,
            Right::Append,
            Right::Delete,
            Right::DeleteChild,
        ];
        let ace = Ace {
            who: Who::User(uid),
            allows: true,
            rights: rights
                .into_iter()
                .filter(|right| right.words().iter().any(|word| words.contains(word)))
                .collect(),
            only_inherited: false,
            is_inherited: false,
        };
        let mut entries = match &node.list {
            AccessList::Extended(entries) => entries.clone(),
            _ => Vec::new(),
        };
        let place = if is_first {
            0
        } else {
            entries.iter().take_while(|known| !known.allows).count()
        };
        entries.insert(place, ace);
        node.list = AccessList::Extended(entries);
    }

    fn ace(who: Who, allows: bool, rights: &[Right]) -> Ace {
        Ace {
            who,
            allows,
            rights: rights.to_vec(),
            only_inherited: false,
            is_inherited: false,
        }
    }

    fn listed(kind: Kind, mode: u32, entries: Vec<Ace>) -> Node {
        Node {
            list: AccessList::Extended(entries),
            ..node(kind, mode, ANN, DEV)
        }
    }

    fn allows(node: &Node, subject: &Subject, purpose: Use) -> bool {
        matches!(
            check(Path::new("/f"), node, subject, purpose),
            Answer::Allowed(_)
        )
    }

    #[test]
    fn the_first_entry_that_applies_decides() {
        let bob = user(BOB, &[OPS]);
        let allowed = ace(Who::User(BOB), true, &[Right::Read]);
        let denied = ace(Who::Group(OPS), false, &[Right::Read, Right::Write]);
        let first = listed(Kind::File, 0, vec![allowed.clone(), denied.clone()]);
        assert!(allows(&first, &bob, Use::Read));
        let last = listed(Kind::File, 0o777, vec![denied, allowed]);
        assert!(!allows(&last, &bob, Use::Read));
        assert!(allows(&last, &user(BOB, &[]), Use::Write));
    }

    #[test]
    fn entries_go_before_the_mode_and_apply_to_the_owner() {
        let denied = listed(
            Kind::File,
            0o777,
            vec![ace(Who::User(ANN), false, &[Right::Read])],
        );
        assert!(!allows(&denied, &user(ANN, &[]), Use::Read));
        assert!(allows(&denied, &user(ANN, &[]), Use::Write));
        assert!(allows(&denied, &user(0, &[]), Use::Read));
    }

    #[test]
    fn entries_for_new_files_do_not_count() {
        let mut inherited = ace(Who::User(BOB), true, &[Right::Read]);
        inherited.only_inherited = true;
        let directory = listed(Kind::Directory, 0, vec![inherited]);
        assert!(!allows(&directory, &user(BOB, &[]), Use::Read));
    }

    #[test]
    fn a_denial_for_a_lost_account_is_in_doubt() {
        let lost = |allows| {
            listed(
                Kind::File,
                0o777,
                vec![ace(Who::Unknown, allows, &[Right::Read])],
            )
        };
        let bob = user(BOB, &[]);
        assert_eq!(
            check(Path::new("/f"), &lost(false), &bob, Use::Read),
            Answer::Unsure(Doubt::AccessList("/f".into()))
        );
        assert!(allows(&lost(true), &bob, Use::Read));
    }

    #[test]
    fn a_file_without_execute_bits_is_not_executed_by_anybody() {
        let entries = vec![ace(Who::User(BOB), true, &[Right::Execute])];
        let bare = listed(Kind::File, 0o644, entries.clone());
        for subject in [user(BOB, &[]), user(0, &[])] {
            assert_eq!(
                check(Path::new("/f"), &bare, &subject, Use::Execute),
                Answer::Denied(Rule::NoExecuteBit)
            );
        }
        assert!(allows(
            &listed(Kind::File, 0o744, entries),
            &user(BOB, &[]),
            Use::Execute
        ));
    }

    #[test]
    fn everybody_owns_the_files_of_a_volume_that_ignores_owners() {
        let mut file = node(Kind::File, 0o600, ANN, DEV);
        assert!(!allows(&file, &user(BOB, &[]), Use::Write));
        std::rc::Rc::make_mut(&mut file.mount).ignores_owners = true;
        assert!(allows(&file, &user(BOB, &[]), Use::Write));
        assert!(allows(
            &node(Kind::File, 0o600, 99, 99),
            &user(BOB, &[]),
            Use::Write
        ));
    }

    #[test]
    fn an_entry_that_allows_the_deletion_beats_the_sticky_bit() {
        let bob = user(BOB, &[]);
        let removal = |entry: &Node, directory: &Node| {
            check_removal(
                (Path::new("/d/f"), entry),
                (Path::new("/d"), directory),
                &bob,
            )
        };
        let sticky = node(Kind::Directory, 0o1777, 0, 0);
        let file = node(Kind::File, 0o666, ANN, DEV);
        assert_eq!(
            removal(&file, &sticky),
            Removal::Entry(Answer::Denied(Rule::Sticky {
                owner: ANN,
                directory_owner: 0
            }))
        );
        let allowed = listed(
            Kind::File,
            0,
            vec![ace(Who::User(BOB), true, &[Right::Delete])],
        );
        assert!(matches!(
            removal(&allowed, &sticky),
            Removal::Entry(Answer::Allowed(_))
        ));
        let holder = Node {
            list: AccessList::Extended(vec![ace(Who::User(BOB), true, &[Right::DeleteChild])]),
            ..sticky
        };
        assert!(matches!(
            removal(&file, &holder),
            Removal::Directory(Answer::Allowed(_))
        ));
        assert!(matches!(
            check_removal(
                (Path::new("/d/f"), &file),
                (Path::new("/d"), &node(Kind::Directory, 0, ANN, 0)),
                &user(0, &[])
            ),
            Removal::Directory(Answer::Allowed(Basis::Superuser))
        ));
    }
}
