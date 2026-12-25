//! The smallest change that lifts what refuses an access.
//!
//! A change gives the missing right to the one user who asks and to nobody else.
//! Where the system has no such change there is advice instead.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::acl::{AccessList, PosixEntry, Right, Tag};
use crate::judge::{Judgement, Platform, World};
use crate::node::{Enforcement, Kind, Mount, Node};
use crate::perm::Perm;
use crate::rule::{Basis, Rule, Use};
use crate::rules::linux;
use crate::subject::Subject;

mod macos;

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
        node: Rc<Node>,
        /// The file holds a private key.
        is_key: bool,
        holder: Holder,
        add: Perm,
    },
    /// Sets entries of a POSIX list. The first one is that of the user, and the
    /// others keep everybody else at what they have.
    Entries {
        path: PathBuf,
        node: Rc<Node>,
        is_key: bool,
        /// What the user gains.
        add: Perm,
        entries: Vec<PosixEntry>,
        /// The mask is empty, so the entries do not count and their holders have what
        /// others have. That ends with a mask that is not.
        ends_empty_mask: bool,
    },
    /// Adds an entry to an extended list.
    Ace {
        path: PathBuf,
        kind: Kind,
        is_key: bool,
        uid: u32,
        words: Vec<&'static str>,
        /// The place in the list, when it is not the one that `chmod +a` finds: before
        /// an entry that denies it, or at the end of a list in an order that
        /// `chmod +a` refuses.
        place: Option<usize>,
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
    /// The kernel of macOS would let everybody into the directory with this user.
    NotAlone {
        path: PathBuf,
    },
    /// Whether access lists count is up to the program behind the file system.
    OpenBelow {
        path: PathBuf,
        mount: Rc<Mount>,
    },
    /// It takes no access list, or its file system has none.
    NoList {
        path: PathBuf,
    },
    /// Owner and mode come from the options of the mount.
    MountOptions(Rc<Mount>),
    NeverWritten(Rc<Mount>),
    /// It is in a snapshot, which stays as it is.
    Snapshot(PathBuf),
    /// The unit of the process hides it with one of its settings.
    UnitSetting(Rc<Mount>),
    /// The unit of the process keeps it from writing there.
    LetUnitWrite {
        path: PathBuf,
        unit: String,
    },
    /// Only who starts the process can mount this for writing.
    MountForProcess(Rc<Mount>),
    /// It is used for swap until somebody ends that.
    EndSwap(PathBuf),
    /// `ssh` refuses a private key as soon as its mode has a bit for others.
    PrivateKey {
        path: PathBuf,
        owner: u32,
        /// It was read, and has not only the name of one.
        is_certain: bool,
    },
    /// Only a new file with other contents can take its place.
    Replace(PathBuf),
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
            Self::AvoidLink(_)
                | Self::LetUnitWrite { .. }
                | Self::MountForProcess(_)
                | Self::OpenElsewhere { .. }
        )
    }
}

/// The remedies for everything that refuses, in the order to carry them out.
pub fn remedies(world: &impl World, judgement: &Judgement, subject: &Subject) -> Vec<Remedy> {
    let platform = world.platform();
    // A process with a root of its own can have mounts of its own.
    let is_elsewhere = world.root().is_some();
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
                if node.is_frozen {
                    changes.push(Remedy::Advice(Advice::Snapshot(path.clone())));
                    continue;
                }
                let opened = open_unless_key(world, path, node, subject, judgement);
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
            Rule::ReadOnly(mount) => mounts.push(match &subject.unit {
                Some(unit) if is_elsewhere && !mount.is_read_only_everywhere => {
                    Remedy::Advice(Advice::LetUnitWrite {
                        path: path.clone(),
                        unit: unit.clone(),
                    })
                }
                _ if is_elsewhere => Remedy::Advice(Advice::MountForProcess(Rc::clone(mount))),
                _ => remount(mount, platform, false),
            }),
            Rule::Swap => changes.push(Remedy::Advice(Advice::EndSwap(path.clone()))),
            Rule::Sealed => changes.push(Remedy::Advice(Advice::Replace(path.clone()))),
            Rule::NoExec(mount) => {
                changes.push(Remedy::Advice(Advice::ExecuteElsewhere(Rc::clone(mount))));
            }
            Rule::Frozen => changes.push(Remedy::Advice(Advice::Snapshot(path.clone()))),
            Rule::HiddenBySystemd(mount) => {
                changes.push(Remedy::Advice(Advice::UnitSetting(Rc::clone(mount))));
            }
            Rule::ProtectedLink { .. } | Rule::NoLinks(_) => {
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

enum Key {
    None,
    /// One that `ssh` uses, or something with the name of one that cannot be read.
    Ssh {
        is_certain: bool,
    },
    /// One of a web server, for example.
    Other,
}

fn private_key(world: &impl World, path: &Path, node: &Node) -> Key {
    const LONGEST: usize = 32 * 1024;
    if node.kind != Kind::File {
        return Key::None;
    }
    let is_in_ssh = path.parent().is_some_and(|parent| parent.ends_with(".ssh"));
    let Ok(text) = world.read(path, 0, LONGEST) else {
        return if has_name_of_key(path, is_in_ssh) {
            Key::Ssh { is_certain: false }
        } else {
            Key::None
        };
    };
    let mut key = Key::None;
    for line in text.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii) {
        let is_start = line.starts_with(b"-----BEGIN ") && line.ends_with(b"PRIVATE KEY-----");
        if is_start && (is_in_ssh || line == OPENSSH_KEY) {
            return Key::Ssh { is_certain: true };
        }
        if is_start || line.starts_with(b"PuTTY-User-Key-File-") {
            key = Key::Other;
        }
    }
    key
}

/// The first line of a key that `ssh-keygen` made, in parts so that no scanner takes
/// it for one.
const OPENSSH_KEY: &[u8] = concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----").as_bytes();

fn has_name_of_key(path: &Path, is_in_ssh: bool) -> bool {
    const OTHERS: [&str; 5] = [
        "authorized_keys",
        "known_hosts",
        "config",
        "environment",
        "rc",
    ];
    const KINDS: [&str; 6] = ["rsa", "dsa", "ecdsa", "ecdsa_sk", "ed25519", "ed25519_sk"];
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let kind = name.strip_prefix("id_").or_else(|| {
        let name = name.strip_prefix("ssh_host_")?;
        name.strip_suffix("_key")
    });
    if is_in_ssh {
        !name.ends_with(".pub") && !OTHERS.iter().any(|other| name.starts_with(other))
    } else {
        kind.is_some_and(|kind| KINDS.contains(&kind))
    }
}

const fn mark_key(remedy: &mut Remedy) {
    if let Remedy::Change(
        Change::Mode { is_key, .. } | Change::Entries { is_key, .. } | Change::Ace { is_key, .. },
    ) = remedy
    {
        *is_key = true;
    }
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

/// The same as [`open`], except for a private key of `ssh`, which gets none, and with
/// a mark on what opens another private key.
fn open_unless_key(
    world: &impl World,
    path: &Path,
    node: &Node,
    subject: &Subject,
    judgement: &Judgement,
) -> Vec<Remedy> {
    let platform = world.platform();
    let key = if node.is_owned_by(subject.uid) == Some(true) {
        Key::None
    } else {
        private_key(world, path, node)
    };
    // On macOS an entry in a list leaves the mode as it is.
    let shows_in_mode = platform != Platform::MacOs || !macos::has_list(node);
    if let Key::Ssh { is_certain } = key
        && shows_in_mode
    {
        return vec![Remedy::Advice(Advice::PrivateKey {
            path: path.to_owned(),
            owner: node.uid,
            is_certain,
        })];
    }
    let mut opened = open(path, node, subject, platform, judgement);
    if matches!(key, Key::Ssh { is_certain: true } | Key::Other) {
        opened.iter_mut().for_each(mark_key);
    }
    opened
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
        Platform::MacOs => macos::open(path, node, subject, &wanted, judgement),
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
    if let (Platform::MacOs, Some(node)) = (platform, node.filter(|node| macos::has_list(node))) {
        return macos::allow(path, node, subject, &[(Right::Delete, None)]);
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
    if node.mount.enforcement == Enforcement::Twice && node.is_owned_by(subject.uid) != Some(true) {
        return if subject.is_in(node.gid) {
            open_without_list(path, node, subject, missing)
        } else {
            Remedy::Advice(Advice::OpenBelow {
                path: path.to_owned(),
                mount: Rc::clone(&node.mount),
            })
        };
    }
    let mode = |holder, has: Perm| {
        Remedy::Change(Change::Mode {
            path: path.to_owned(),
            node: Rc::new(node.clone()),
            is_key: false,
            holder,
            add: missing & !has,
        })
    };
    if node.is_owned_by(subject.uid) == Some(true) {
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
        node: Rc::new(node.clone()),
        is_key: false,
        add: missing,
        entries: with_entry(entries, subject.uid, perm),
        ends_empty_mask: !entries.is_empty() && node.group_has().is_empty(),
    })
}

/// Opens it to the group that the user is in already, or to nobody.
fn open_without_list(path: &Path, node: &Node, subject: &Subject, missing: Perm) -> Remedy {
    if subject.is_in(node.gid) {
        Remedy::Change(Change::Mode {
            path: path.to_owned(),
            node: Rc::new(node.clone()),
            is_key: false,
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

#[cfg(test)]
mod tests;
