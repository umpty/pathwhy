//! What a change opens, and what it can break.

use std::path::Path;

use super::{Names, Words, and, escape};
use crate::acl::{AccessList, PosixEntry, Tag};
use crate::fix::{Change, Holder};
use crate::node::{Kind, Node};
use crate::perm::Perm;
use crate::rules::linux;

const EVERYTHING: &str = "make, rename, remove and replace everything in it";

impl<N: Names> Words<'_, N> {
    /// Everything that somebody can do after a change and could not do before.
    pub(crate) fn opens(&self, change: &Change) -> Option<String> {
        let user = || self.user(self.subject.uid);
        let (who, powers) = match change {
            Change::Mode {
                node, holder, add, ..
            } => {
                let (who, had) = match holder {
                    Holder::Owner => (user(), node.owner_has()),
                    Holder::AnyExecute => (
                        "its owner and whoever its access list lets execute it".to_owned(),
                        node.owner_has(),
                    ),
                    Holder::Group(gid) => {
                        let who = format!("everybody in group {}", self.group(*gid));
                        (who, node.group_has())
                    }
                };
                let is_owner = *holder == Holder::Owner;
                (who, powers(node, had, *add, is_owner))
            }
            Change::Entries { node, add, .. } => {
                let had = linux::rights(node, self.subject);
                (user(), powers(node, had, *add, false))
            }
            Change::Ace { words, .. } => (user(), words.iter().map(|word| power(word)).collect()),
            Change::Flag { is_back: false, .. } => (
                "whoever its permissions let".to_owned(),
                vec!["change it or remove it"],
            ),
            Change::Remount { is_back: false, .. } => (
                "whoever the permissions let".to_owned(),
                vec!["change what is on it"],
            ),
            Change::Flag { .. } | Change::Remount { .. } => return None,
        };
        let powers: Vec<String> = powers.into_iter().map(str::to_owned).collect();
        Some(format!("{who} can then {}", and(&powers)))
    }

    /// What a program can refuse after a change, because it looks at the mode. The
    /// mask of an access list takes the place of the bits for the group there.
    pub(crate) fn warning(&self, change: &Change) -> Option<String> {
        let (path, node, bits) = match change {
            Change::Mode {
                path,
                node,
                holder: Holder::Group(_),
                add,
            } => (path, node, node.group_has() | *add),
            Change::Entries {
                path,
                node,
                entries,
                ..
            } => (path, node, mask_after(node, entries)),
            _ => return None,
        };
        let gained = bits & !node.group_has();
        if gained.contains(Perm::W) && self.is_watched_by_ssh(path, node) {
            return Some(format!(
                "{} then has write permission for its group, and sshd can refuse the keys of {}",
                escape(path),
                self.user(node.uid)
            ));
        }
        (node.kind == Kind::File && node.group_has().is_empty() && !gained.is_empty()).then(|| {
            format!(
                "{} then has permissions for its group, and a program that wants it private can \
                 refuse it",
                escape(path)
            )
        })
    }

    /// Whether `sshd` looks at the mode before it takes the keys of the owner.
    fn is_watched_by_ssh(&self, path: &Path, node: &Node) -> bool {
        path.components().any(|name| name.as_os_str() == ".ssh")
            || self.names.home(node.uid).as_deref() == Some(path)
    }
}

/// What more there is to do for somebody who had these bits.
fn powers(node: &Node, had: Perm, add: Perm, is_owner: bool) -> Vec<&'static str> {
    let has = had | add;
    let gains = |perm| has.contains(perm) && !had.contains(perm);
    let powers = if node.is_directory() {
        let changes = if node.is_sticky() && !is_owner {
            "make files in it, and rename and remove their own"
        } else {
            EVERYTHING
        };
        let enters = if changes == EVERYTHING && gains(Perm::W | Perm::X) {
            changes
        } else {
            "use what is open in it"
        };
        [
            (Perm::R, "list the names in it"),
            (Perm::X, enters),
            (Perm::W | Perm::X, changes),
        ]
    } else {
        [
            (Perm::R, "read it"),
            (Perm::X, "execute it"),
            (Perm::W, "change it"),
        ]
    };
    let mut powers: Vec<&str> = powers
        .into_iter()
        .filter(|(perm, _)| gains(*perm))
        .map(|(_, power)| power)
        .collect();
    powers.dedup();
    powers
}

/// The same for a word of `chmod +a`.
fn power(word: &str) -> &'static str {
    match word {
        "read" => "read it",
        "write" | "append" => "change it",
        "execute" => "execute it",
        "delete" => "remove it",
        "list" => "list the names in it",
        "search" => "use what is open in it",
        "add_file" => "make files in it",
        "add_subdirectory" => "make directories in it",
        _ => "remove everything in it",
    }
}

/// The mask after `setfacl -m`, which fits every entry unless it is named.
fn mask_after(node: &Node, changes: &[PosixEntry]) -> Perm {
    let named = changes.iter().find(|entry| entry.tag == Tag::Mask);
    if let Some(mask) = named {
        return mask.perm;
    }
    let old: &[PosixEntry] = match &node.list {
        AccessList::Posix(entries) => entries,
        _ => &[],
    };
    let kept = old
        .iter()
        .filter(|entry| entry.is_masked() && !changes.iter().any(|new| new.tag == entry.tag));
    let group = if old.is_empty() {
        node.group_has()
    } else {
        Perm::NONE
    };
    kept.chain(changes)
        .fold(group, |all, entry| all | entry.perm)
}
