//! Changes to the permissions of one file on macOS.

use std::path::Path;
use std::rc::Rc;

use super::{Advice, Change, Holder, Remedy, open_without_list};
use crate::acl::{AccessList, Ace, Right, is_canonical};
use crate::judge::Judgement;
use crate::node::{Kind, Node};
use crate::perm::Perm;
use crate::rule::{Basis, Class, Use};
use crate::rules::macos;
use crate::subject::Subject;

/// A right that is missing, and the place of the entry that denies it.
type Missing = (Right, Option<usize>);

/// Everything that is missing on one file.
pub(super) fn open(
    path: &Path,
    node: &Node,
    subject: &Subject,
    wanted: &[(Use, Option<&Basis>)],
    judgement: &Judgement,
) -> Vec<Remedy> {
    if !has_list(node) && !macos::is_owner(node, subject) && subject.uid != 0 {
        let missing = wanted.iter().fold(Perm::NONE, |all, (purpose, _)| {
            all | macos::needs(*purpose).1
        });
        return vec![open_without_list(path, node, subject, missing)];
    }
    let mut add = Perm::NONE;
    let mut missing: Vec<Missing> = Vec::new();
    let mut removal = None;
    for (purpose, basis) in wanted {
        let (right, bit) = macos::needs(*purpose);
        let denied_at = match basis {
            Some(Basis::Ace { place, .. }) => Some(*place),
            _ => None,
        };
        match basis {
            Some(Basis::Mode {
                class: Class::Owner,
                ..
            }) => add |= bit,
            Some(_) if *purpose == Use::Remove => {
                removal = Some(allow_removal((path, node), subject, denied_at, judgement));
            }
            Some(_) => missing.push((right, denied_at)),
            // One bit has to be there for anybody to execute it. That of the owner
            // opens the least.
            None => {
                add |= Perm::X;
                let is_enough = subject.uid == 0 || macos::is_owner(node, subject);
                if !is_enough {
                    missing.push((right, None));
                }
            }
        }
    }
    let mut changes = Vec::new();
    if !add.is_empty() {
        let is_first_bit = wanted.iter().any(|(_, basis)| basis.is_none());
        let is_for_owner = macos::is_owner(node, subject);
        let lets_others = entries(node).iter().any(|ace| ace.allows);
        changes.push(Remedy::Change(Change::Mode {
            path: path.to_owned(),
            node: Rc::new(node.clone()),
            is_key: false,
            holder: if is_first_bit && (lets_others || !is_for_owner) {
                Holder::AnyExecute
            } else {
                Holder::Owner
            },
            add,
        }));
    }
    if !missing.is_empty() {
        changes.push(allow(path, node, subject, &missing));
    }
    changes.extend(removal);
    changes
}

/// Allows it on the entry alone, and not for all of the directory, unless the entry
/// takes no list.
fn allow_removal(
    (path, node): (&Path, &Node),
    subject: &Subject,
    denied_at: Option<usize>,
    judgement: &Judgement,
) -> Remedy {
    match &judgement.entry {
        Some((entry, entry_node)) if has_list(entry_node) => {
            let denied_at = denied_at.filter(|_| entry == path);
            allow(entry, entry_node, subject, &[(Right::Delete, denied_at)])
        }
        _ => allow(path, node, subject, &[(Right::DeleteChild, denied_at)]),
    }
}

/// Whether macOS takes an access list for this file. It does not for devices, and
/// for pipes and sockets not in every version.
pub(super) fn has_list(node: &Node) -> bool {
    node.kind.is_stored() && node.list != AccessList::Unsupported
}

fn entries(node: &Node) -> &[Ace] {
    match &node.list {
        AccessList::Extended(entries) => entries,
        _ => &[],
    }
}

/// One entry for everything that is missing.
pub(super) fn allow(path: &Path, node: &Node, subject: &Subject, missing: &[Missing]) -> Remedy {
    let entries = entries(node);
    let denied_at = missing.iter().filter_map(|(_, place)| *place).min();
    let end = (!is_canonical(entries)).then_some(entries.len());
    let place = denied_at.or(end);
    let is_for_entering =
        node.is_directory() && missing.iter().any(|(right, _)| *right == Right::Execute);
    if is_for_entering && lets_everybody_in(node, place) {
        return Remedy::Advice(Advice::NotAlone {
            path: path.to_owned(),
        });
    }
    Remedy::Change(Change::Ace {
        path: path.to_owned(),
        is_key: false,
        kind: node.kind,
        uid: subject.uid,
        words: missing
            .iter()
            .map(|(right, _)| right.word(node.is_directory()))
            .collect(),
        place,
        is_link: node.kind == Kind::Link,
    })
}

/// Whether the kernel would forget the denials of a directory. When somebody enters
/// it, no denial was met on the way through the list, and the mode lets everybody
/// in, it remembers that the directory is open to all.
fn lets_everybody_in(node: &Node, place: Option<usize>) -> bool {
    const EVERYBODY: u32 = 0o111;
    let Some(place) = place else { return false };
    let (before, after) = entries(node).split_at(place);
    let denies =
        |ace: &Ace| !ace.allows && !ace.only_inherited && ace.rights.contains(&Right::Execute);
    node.mode & EVERYBODY == EVERYBODY && after.iter().any(denies) && !before.iter().any(denies)
}
