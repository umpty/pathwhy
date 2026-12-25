//! The smallest change that lifts what refuses an access.
//!
//! A change gives the missing right to the one user who asks and to nobody else.
//! Where the system has no such change there is advice instead.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::acl::{AccessList, PosixEntry, Right, Tag, is_canonical};
use crate::judge::{Judgement, Platform};
use crate::node::{Kind, Mount, Node};
use crate::perm::Perm;
use crate::rule::{Basis, Class, Rule, Use};
use crate::rules::{linux, macos};
use crate::subject::Subject;

/// File systems that make up the owner and mode of a file from mount options.
const WITHOUT_MODES: [&str; 6] = ["vfat", "msdos", "exfat", "ntfs3", "iso9660", "hfs"];

/// File systems that cannot be written at all.
const NEVER_WRITTEN: [&str; 4] = ["squashfs", "erofs", "iso9660", "cramfs"];

/// Whom new bits of the mode are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// The owner, who is the user that asks.
    Owner,
    /// The owner, because macOS executes a file only when its mode has one execute
    /// bit. Whoever the access list lets execute it can do so from then on.
    AnyExecute,
    Group(u32),
}

/// A change that a command can make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Adds bits to the mode.
    Mode {
        path: PathBuf,
        holder: Holder,
        add: Perm,
    },
    /// Sets entries of a POSIX list. The first one is that of the user, and the
    /// others keep everybody else at what they have.
    Entries {
        path: PathBuf,
        entries: Vec<PosixEntry>,
        /// The mask is empty, so the entries do not count and their holders have what
        /// others have. That ends with a mask that is not.
        ends_empty_mask: bool,
    },
    /// Adds an entry to an extended list.
    Ace {
        path: PathBuf,
        uid: u32,
        words: Vec<&'static str>,
        /// Before every other entry, because one of them denies it, or because
        /// they are in an order that `chmod +a` refuses.
        is_first: bool,
        is_link: bool,
    },
    /// Clears flags, or sets them again after another change.
    Flag {
        path: PathBuf,
        cleared_by: &'static str,
        is_back: bool,
        platform: Platform,
    },
    /// Mounts for writing, or read only again after another change.
    Remount {
        mount: Rc<Mount>,
        is_back: bool,
        platform: Platform,
    },
}

/// What to do where no command makes a change for this user alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advice {
    /// Only these users and root may remove it.
    RunAs {
        path: PathBuf,
        uids: Vec<u32>,
    },
    /// It takes no access list, or its file system has none.
    NoList {
        path: PathBuf,
    },
    /// Owner and mode come from the options of the mount.
    MountOptions(Rc<Mount>),
    NeverWritten(Rc<Mount>),
    /// Only who starts the process can mount this for writing.
    MountForProcess(Rc<Mount>),
    /// The same file has to be opened through another mount, that is not read only.
    OpenElsewhere {
        path: PathBuf,
        mount: Rc<Mount>,
    },
    /// Execute it from another file system.
    ExecuteElsewhere(Rc<Mount>),
    /// Mount it so that others may use it.
    AllowOthers(Rc<Mount>),
    /// Use the path that the link leads to.
    AvoidLink(PathBuf),
    /// The account is in these groups, and the process is not yet.
    NewSession {
        groups: Vec<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Remedy {
    Change(Change),
    Advice(Advice),
}

impl Advice {
    /// Whether nothing else helps as long as this is not followed.
    const fn is_whole(&self) -> bool {
        !matches!(
            self,
            Self::AvoidLink(_) | Self::MountForProcess(_) | Self::OpenElsewhere { .. }
        )
    }
}

/// The remedies for everything that refuses, in the order to carry them out.
/// `is_elsewhere` is for a process with mounts of its own.
pub fn remedies(
    judgement: &Judgement,
    subject: &Subject,
    platform: Platform,
    is_elsewhere: bool,
) -> Vec<Remedy> {
    let mut mounts: Vec<Remedy> = Vec::new();
    let mut restored: Vec<Remedy> = Vec::new();
    let mut changes: Vec<Remedy> = Vec::new();
    let mut seen: Vec<&Path> = Vec::new();
    for blocker in &judgement.blockers {
        let path = &blocker.path;
        match &blocker.rule {
            Rule::Permission { .. } | Rule::NoExecuteBit => {
                let Some(node) = &blocker.node else { continue };
                if seen.contains(&path.as_path()) {
                    continue;
                }
                seen.push(path);
                let opened = open(path, node, subject, platform, judgement);
                let is_read_only = node.mount.is_read_only || node.mount.is_read_only_everywhere;
                if is_elsewhere && is_read_only {
                    changes.push(Remedy::Advice(Advice::OpenElsewhere {
                        path: path.clone(),
                        mount: Rc::clone(&node.mount),
                    }));
                } else if opened.iter().any(is_change) {
                    if let Some((before, after)) = around_mount(node, platform, judgement)
                        && !mounts.contains(&before)
                    {
                        mounts.push(before);
                        restored.push(after);
                    }
                    changes.extend(around_flags(opened, path, node, platform, judgement));
                } else {
                    changes.extend(opened);
                }
            }
            Rule::Sticky {
                owner,
                directory_owner,
            } => changes.push(unstick(
                (path, blocker.node.as_ref()),
                *owner,
                *directory_owner,
                subject,
                platform,
            )),
            Rule::Immutable { cleared_by } | Rule::AppendOnly { cleared_by } => {
                changes.insert(0, clear(path, cleared_by, platform, false));
            }
            Rule::ReadOnly(mount) => mounts.push(if is_elsewhere {
                Remedy::Advice(Advice::MountForProcess(Rc::clone(mount)))
            } else {
                remount(mount, platform, false)
            }),
            Rule::NoExec(mount) => {
                changes.push(Remedy::Advice(Advice::ExecuteElsewhere(Rc::clone(mount))));
            }
            Rule::ProtectedLink { .. } => {
                changes.push(Remedy::Advice(Advice::AvoidLink(path.clone())));
            }
            Rule::Private { mount, .. } => {
                changes.push(Remedy::Advice(Advice::AllowOthers(Rc::clone(mount))));
            }
            _ => {}
        }
    }
    let mut remedies = mounts;
    remedies.extend(changes);
    remedies.extend(restored);
    let is_whole = |remedy: &Remedy| matches!(remedy, Remedy::Advice(advice) if advice.is_whole());
    if remedies.iter().any(is_whole) {
        remedies.retain(is_whole);
        remedies.dedup();
    }
    remedies
}

const fn is_change(remedy: &Remedy) -> bool {
    matches!(remedy, Remedy::Change(_))
}

/// Mounts for writing and read only again, when that is needed only to change the
/// permissions.
fn around_mount(
    node: &Node,
    platform: Platform,
    judgement: &Judgement,
) -> Option<(Remedy, Remedy)> {
    let mount = &node.mount;
    let is_read_only = mount.is_read_only || mount.is_read_only_everywhere;
    let is_lifted = judgement
        .blockers
        .iter()
        .any(|other| matches!(&other.rule, Rule::ReadOnly(known) if known == mount));
    (is_read_only && !is_lifted).then(|| {
        (
            remount(mount, platform, false),
            remount(mount, platform, true),
        )
    })
}

/// Clears the flags that refuse new permissions, and sets them again, unless they
/// refuse the access too.
fn around_flags(
    changes: Vec<Remedy>,
    path: &Path,
    node: &Node,
    platform: Platform,
    judgement: &Judgement,
) -> Vec<Remedy> {
    let is_lifted = judgement.blockers.iter().any(|other| {
        other.path == path && matches!(other.rule, Rule::Immutable { .. } | Rule::AppendOnly { .. })
    });
    let flags: Vec<&'static str> = [node.flags.immutable, node.flags.append_only]
        .into_iter()
        .flatten()
        .filter(|_| !is_lifted)
        .collect();
    let turn = |is_back| {
        flags
            .iter()
            .map(move |flag| clear(path, flag, platform, is_back))
    };
    turn(false).chain(changes).chain(turn(true)).collect()
}

fn clear(path: &Path, cleared_by: &'static str, platform: Platform, is_back: bool) -> Remedy {
    Remedy::Change(Change::Flag {
        path: path.to_owned(),
        cleared_by,
        is_back,
        platform,
    })
}

fn remount(mount: &Rc<Mount>, platform: Platform, is_back: bool) -> Remedy {
    let mount = Rc::clone(mount);
    let is_sealed = platform == Platform::MacOs && mount.point == Path::new("/");
    if is_sealed || NEVER_WRITTEN.contains(&mount.kind.as_str()) {
        Remedy::Advice(Advice::NeverWritten(mount))
    } else {
        Remedy::Change(Change::Remount {
            mount,
            is_back,
            platform,
        })
    }
}

/// Everything that is missing on one file, in as few changes as it takes.
fn open(
    path: &Path,
    node: &Node,
    subject: &Subject,
    platform: Platform,
    judgement: &Judgement,
) -> Vec<Remedy> {
    let wanted: Vec<(Use, Option<&Basis>)> = judgement
        .blockers
        .iter()
        .filter(|other| other.path == *path)
        .filter_map(|other| match &other.rule {
            Rule::Permission { purpose, basis } => Some((*purpose, Some(basis))),
            Rule::NoExecuteBit => Some((Use::Execute, None)),
            _ => None,
        })
        .collect();
    match platform {
        Platform::Linux { .. } => vec![open_on_linux(path, node, subject, &wanted)],
        Platform::MacOs => open_on_macos(path, node, subject, &wanted, judgement),
    }
}

/// On macOS an entry that allows the deletion counts for more than the sticky bit.
fn unstick(
    (path, node): (&Path, Option<&Node>),
    owner: u32,
    directory_owner: u32,
    subject: &Subject,
    platform: Platform,
) -> Remedy {
    if let (Platform::MacOs, Some(node)) = (platform, node.filter(|node| has_list(node))) {
        let words = vec![Right::Delete.word(false)];
        return add_ace(path, node, subject, words, false);
    }
    let mut uids = vec![owner, directory_owner, 0];
    uids.dedup();
    if uids.first() == Some(&0) {
        uids.truncate(1);
    }
    Remedy::Advice(Advice::RunAs {
        path: path.to_owned(),
        uids,
    })
}

/// Allows it on the entry alone, and not for all of the directory, unless the entry
/// takes no list.
fn allow_removal(
    (path, node): (&Path, &Node),
    subject: &Subject,
    is_denied: bool,
    judgement: &Judgement,
) -> Remedy {
    match &judgement.entry {
        Some((entry, entry_node)) if has_list(entry_node) => {
            let words = vec![Right::Delete.word(false)];
            add_ace(
                entry,
                entry_node,
                subject,
                words,
                is_denied && entry == path,
            )
        }
        _ => {
            let words = vec![Right::DeleteChild.word(true)];
            add_ace(path, node, subject, words, is_denied)
        }
    }
}

/// Whether macOS takes an access list for this file. It does not for devices, and
/// for pipes and sockets not in every version.
fn has_list(node: &Node) -> bool {
    node.kind.is_stored() && node.list != AccessList::Unsupported
}

fn add_ace(
    path: &Path,
    node: &Node,
    subject: &Subject,
    words: Vec<&'static str>,
    is_denied: bool,
) -> Remedy {
    let is_canonical = match &node.list {
        AccessList::Extended(entries) => is_canonical(entries),
        _ => true,
    };
    Remedy::Change(Change::Ace {
        path: path.to_owned(),
        uid: subject.uid,
        words,
        is_first: is_denied || !is_canonical,
        is_link: node.kind == Kind::Link,
    })
}

fn open_on_linux(
    path: &Path,
    node: &Node,
    subject: &Subject,
    wanted: &[(Use, Option<&Basis>)],
) -> Remedy {
    let missing = wanted
        .iter()
        .fold(Perm::NONE, |all, (purpose, _)| all | purpose.perm());
    if WITHOUT_MODES.contains(&node.mount.kind.as_str()) {
        return Remedy::Advice(Advice::MountOptions(Rc::clone(&node.mount)));
    }
    let mode = |holder, has: Perm| {
        Remedy::Change(Change::Mode {
            path: path.to_owned(),
            holder,
            add: missing & !has,
        })
    };
    if node.uid == subject.uid {
        return mode(Holder::Owner, node.owner_has());
    }
    let entries = match &node.list {
        AccessList::Posix(entries) => entries.as_slice(),
        AccessList::None => &[],
        AccessList::Unsupported | AccessList::Unreadable | AccessList::Extended(_) => {
            return open_without_list(path, node, subject, missing);
        }
    };
    let perm = linux::rights(node, subject) | missing;
    Remedy::Change(Change::Entries {
        path: path.to_owned(),
        entries: with_entry(entries, subject.uid, perm),
        ends_empty_mask: !entries.is_empty() && node.group_has().is_empty(),
    })
}

/// Opens it to the group that the user is in already, or to nobody.
fn open_without_list(path: &Path, node: &Node, subject: &Subject, missing: Perm) -> Remedy {
    if subject.is_in(node.gid) {
        Remedy::Change(Change::Mode {
            path: path.to_owned(),
            holder: Holder::Group(node.gid),
            add: missing & !node.group_has(),
        })
    } else {
        Remedy::Advice(Advice::NoList {
            path: path.to_owned(),
        })
    }
}

/// The entries to set so that this user has `perm` and nobody else gains.
///
/// `setfacl` widens the mask to fit every entry, which gives rights to those whom
/// the old mask held back. Their entries are cut to what the mask leaves of them
/// now, and the mask is set by hand.
fn with_entry(entries: &[PosixEntry], uid: u32, perm: Perm) -> Vec<PosixEntry> {
    let user = PosixEntry {
        tag: Tag::User(uid),
        perm,
    };
    let mut changed = vec![user];
    let Some(mask) = entries.iter().find(|entry| entry.tag == Tag::Mask) else {
        return changed;
    };
    let held_back: Vec<&PosixEntry> = entries
        .iter()
        .filter(|entry| entry.is_masked() && entry.tag != user.tag)
        .filter(|entry| !mask.perm.contains(entry.perm))
        .collect();
    if held_back.is_empty() {
        return changed;
    }
    let widened = mask.perm | perm;
    changed.extend(
        held_back
            .iter()
            .filter(|entry| entry.perm & widened != entry.perm & mask.perm)
            .map(|entry| PosixEntry {
                tag: entry.tag,
                perm: entry.perm & mask.perm,
            }),
    );
    changed.push(PosixEntry {
        tag: Tag::Mask,
        perm: widened,
    });
    changed
}

fn open_on_macos(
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
    let mut words = Vec::new();
    let mut is_first = false;
    let mut remedies = Vec::new();
    for (purpose, basis) in wanted {
        let (right, bit) = macos::needs(*purpose);
        let is_denied = matches!(basis, Some(Basis::Ace { .. }));
        match basis {
            Some(Basis::Mode {
                class: Class::Owner,
                ..
            }) => add |= bit,
            Some(_) if *purpose == Use::Remove => {
                remedies.push(allow_removal((path, node), subject, is_denied, judgement));
            }
            Some(_) => {
                words.push(right.word(node.is_directory()));
                is_first |= is_denied;
            }
            // One bit has to be there for anybody to execute it. That of the owner
            // opens the least.
            None => {
                add |= Perm::X;
                let is_enough = subject.uid == 0 || macos::is_owner(node, subject);
                if !is_enough {
                    words.push(right.word(false));
                }
            }
        }
    }
    let mut changes = Vec::new();
    if !add.is_empty() {
        let lets_others = match &node.list {
            AccessList::Extended(entries) => entries.iter().any(|ace| ace.allows),
            _ => false,
        };
        let is_for_owner = macos::is_owner(node, subject) && !lets_others;
        let wakes_list = wanted.iter().any(|(_, basis)| basis.is_none());
        changes.push(Remedy::Change(Change::Mode {
            path: path.to_owned(),
            holder: if wakes_list && !is_for_owner {
                Holder::AnyExecute
            } else {
                Holder::Owner
            },
            add,
        }));
    }
    if !words.is_empty() {
        changes.push(add_ace(path, node, subject, words, is_first));
    }
    changes.extend(remedies);
    changes
}

#[cfg(test)]
mod tests;
