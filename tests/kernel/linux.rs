//! Lists, flags and mounts of Linux.

use std::fs::File;
use std::path::Path;

use rustix::fs::{CWD, FileType, IFlags, Mode, XattrFlags};
use rustix::mount::{MountFlags, MountPropagationFlags, UnmountFlags};

use crate::random::Random;

pub(crate) const NESTS_SCRIPTS: bool = true;

/// The name of a program next to the trees. As an interpreter it reads the script,
/// and alone it does nothing.
pub(crate) const SAMPLE: &str = "sample";

pub(crate) fn make_sample(directory: &Path) {
    std::fs::copy("/bin/dash", directory.join(SAMPLE)).expect("there is space");
}

pub(crate) const CAN_MOUNT: bool = true;

const ACCESS_LIST: &str = "system.posix_acl_access";

pub(crate) fn users() -> Vec<u32> {
    vec![0, 61001, 61002, 61003, 61004, 61005]
}

pub(crate) fn groups() -> Vec<u32> {
    vec![0, 62001, 62002, 62003, 62004]
}

/// The entries of a list for named users and groups. The rest follows the mode.
#[derive(Debug, Clone, Default)]
pub(crate) struct List {
    users: Vec<(u32, u32)>,
    groups: Vec<(u32, u32)>,
    owning_group: u32,
}

impl List {
    pub(crate) fn random(random: &mut Random, _: bool) -> Self {
        let mut some = |ids: Vec<u32>| {
            let mut entries = Vec::new();
            for id in ids {
                if random.one_in(3) {
                    entries.push((id, random.perm()));
                }
            }
            entries
        };
        let (users, groups) = (some(users()), some(groups()));
        Self {
            users,
            groups,
            owning_group: random.perm(),
        }
    }

    /// Whether the group bits of the mode are its mask.
    pub(crate) const HAS_MASK: bool = true;

    fn is_set(&self) -> bool {
        !(self.users.is_empty() && self.groups.is_empty())
    }

    /// Writes the attribute, with the group bits of the mode as the mask.
    pub(crate) fn apply(&self, path: &Path, mode: u32) {
        const NOBODY: u32 = u32::MAX;
        if !self.is_set() {
            return;
        }
        let mut entries = vec![(0x01_u16, mode >> 6 & 7, NOBODY)];
        entries.extend(self.users.iter().map(|(id, perm)| (0x02, *perm, *id)));
        entries.push((0x04, self.owning_group, NOBODY));
        entries.extend(self.groups.iter().map(|(id, perm)| (0x08, *perm, *id)));
        entries.push((0x10, mode >> 3 & 7, NOBODY));
        entries.push((0x20, mode & 7, NOBODY));
        let mut value = 2_u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            value.extend(tag.to_le_bytes());
            value.extend(u16::try_from(perm).expect("it is three bits").to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        rustix::fs::setxattr(path, ACCESS_LIST, &value, XattrFlags::empty())
            .expect("the file system has access lists");
    }
}

pub(crate) fn clear_list(path: &Path) {
    // Most files have none.
    let _ = rustix::fs::removexattr(path, ACCESS_LIST);
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Flags(u32);

impl Flags {
    pub(crate) fn random(random: &mut Random) -> Self {
        Self(random.pick(&[IFlags::IMMUTABLE.bits(), IFlags::APPEND.bits()]))
    }
}

pub(crate) fn set_flags(path: &Path, flags: Flags) {
    let is_plain = path
        .symlink_metadata()
        .is_ok_and(|found| found.is_file() || found.is_dir());
    if !is_plain {
        return;
    }
    let file = File::open(path).expect("root may do that");
    let known = rustix::fs::ioctl_getflags(&file).expect("the file system has flags");
    let wanted =
        known.difference(IFlags::IMMUTABLE | IFlags::APPEND) | IFlags::from_bits_retain(flags.0);
    if wanted != known {
        rustix::fs::ioctl_setflags(&file, wanted).expect("root may do that");
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Options(MountFlags);

impl Options {
    pub(crate) fn random(random: &mut Random) -> Self {
        Self(random.pick(&[
            MountFlags::RDONLY,
            MountFlags::NOEXEC,
            MountFlags::NODEV,
            MountFlags::RDONLY.union(MountFlags::NOEXEC),
        ]))
    }
}

pub(crate) fn make_pipe(path: &Path) {
    rustix::fs::mknodat(CWD, path, FileType::Fifo, Mode::empty(), 0).expect("root may do that");
}

/// Another name for `/dev/null`.
pub(crate) fn make_null(path: &Path) {
    let device = rustix::fs::makedev(1, 3);
    rustix::fs::mknodat(CWD, path, FileType::CharacterDevice, Mode::empty(), device)
        .expect("root may do that");
}

pub(crate) fn mount(path: &Path) {
    rustix::mount::mount_bind(path, path).expect("root mounts");
    rustix::mount::mount_change(path, MountPropagationFlags::PRIVATE).expect("root mounts");
}

pub(crate) fn restrict(path: &Path, options: &Options) {
    remount(path, options.0);
}

pub(crate) fn free(path: &Path) {
    remount(path, MountFlags::empty());
}

fn remount(path: &Path, flags: MountFlags) {
    rustix::mount::mount_remount(path, MountFlags::BIND | flags, c"").expect("root mounts");
}

pub(crate) fn unmount(path: &Path) {
    rustix::mount::unmount(path, UnmountFlags::DETACH).expect("root unmounts");
}
