//! What is known about one file, directory or link.

use std::fmt;
use std::path::PathBuf;
use std::rc::Rc;

use crate::acl::AccessList;
use crate::perm::Perm;

const STICKY: u32 = 0o1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Link,
    BlockDevice,
    CharacterDevice,
    Pipe,
    Socket,
}

impl Kind {
    /// The first character of a line of `ls -l`.
    pub const fn letter(self) -> char {
        match self {
            Self::File => '-',
            Self::Directory => 'd',
            Self::Link => 'l',
            Self::BlockDevice => 'b',
            Self::CharacterDevice => 'c',
            Self::Pipe => 'p',
            Self::Socket => 's',
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Link => "link",
            Self::BlockDevice => "block device",
            Self::CharacterDevice => "character device",
            Self::Pipe => "pipe",
            Self::Socket => "socket",
        }
    }

    pub const fn is_device(self) -> bool {
        matches!(self, Self::BlockDevice | Self::CharacterDevice)
    }

    /// Whether writing to it changes the file system that holds it.
    pub const fn is_stored(self) -> bool {
        matches!(self, Self::File | Self::Directory | Self::Link)
    }
}

/// The flags that `chattr` sets on Linux and `chflags` on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    /// What clears it, in the words of `chattr` or `chflags`.
    pub immutable: Option<&'static str>,
    /// What clears it, likewise.
    pub append_only: Option<&'static str>,
    /// Protected by the system integrity protection of macOS.
    pub restricted: bool,
    /// Has fs-verity on Linux, and can never be written again.
    pub sealed: bool,
}

/// Who decides about access to the files of a file system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// The kernel, by the rules that are known here.
    Kernel,
    /// The kernel by the mode, and then the program behind the file system. Whether
    /// access lists count is known only to the two of them.
    Twice,
    /// A server that the kernel asks.
    Server,
    /// A program or a part of the kernel with rules of its own.
    Own,
    /// Nobody knows: the table of mounts does not name what holds the file.
    Unknown,
}

/// What the number of an owner or a group can stand for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meaning {
    /// Exactly that user or group.
    Itself,
    /// One that has no number in the user namespace of the caller.
    Foreign,
    /// One that a mount with mapped ids has no number for. Nobody writes to that.
    Unmapped,
}

/// A file system that is mounted by a program of a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fuse {
    pub uid: u32,
    pub gid: u32,
    pub allows_others: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a mount option of its own"
)]
pub struct Mount {
    pub point: PathBuf,
    /// The directory of the file system that is mounted here.
    pub source: PathBuf,
    /// The type of the file system, such as `ext4`.
    pub kind: String,
    /// This mount is read only.
    pub is_read_only: bool,
    /// The file system is read only, under every mount.
    pub is_read_only_everywhere: bool,
    pub no_exec: bool,
    pub no_devices: bool,
    pub no_setuid: bool,
    pub follows_no_links: bool,
    /// It shows other owners than the file system has.
    pub maps_ids: bool,
    /// On macOS, everybody counts as the owner.
    pub ignores_owners: bool,
    pub fuse: Option<Fuse>,
    pub enforcement: Enforcement,
}

impl Mount {
    /// Whether it is the empty file or directory that `ProtectHome` and
    /// `InaccessiblePaths` of a unit put in the place of another.
    pub fn is_put_by_systemd(&self) -> bool {
        self.source
            .parent()
            .is_some_and(|parent| parent.ends_with("systemd/inaccessible"))
    }

    /// Stands for a mount that no table names.
    pub fn unknown() -> Self {
        Self {
            enforcement: Enforcement::Unknown,
            kind: "unknown".to_owned(),
            ..Self::default()
        }
    }
}

impl Default for Mount {
    fn default() -> Self {
        Self {
            point: PathBuf::from("/"),
            source: PathBuf::from("/"),
            kind: "ext4".to_owned(),
            is_read_only: false,
            is_read_only_everywhere: false,
            no_exec: false,
            no_devices: false,
            no_setuid: false,
            follows_no_links: false,
            maps_ids: false,
            ignores_owners: false,
            fuse: None,
            enforcement: Enforcement::Kernel,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub kind: Kind,
    /// The permission bits, with the sticky, setuid and setgid bits.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub list: AccessList,
    pub flags: Flags,
    pub mount: Rc<Mount>,
    /// Everything that the two numbers can stand for.
    pub uid_means: &'static [Meaning],
    pub gid_means: &'static [Meaning],
    /// Major and minor number of a device.
    pub device: Option<(u32, u32)>,
    /// The file system refuses every change here, although its mount does not. A
    /// snapshot of btrfs is such a place.
    pub is_frozen: bool,
}

/// The number stands for itself.
pub const ITSELF: &[Meaning] = &[Meaning::Itself];

impl Node {
    /// The owner that is shown, when it is known who that is.
    pub fn owner(&self) -> Option<u32> {
        self.uid_means
            .contains(&Meaning::Itself)
            .then_some(self.uid)
    }

    pub fn group(&self) -> Option<u32> {
        self.gid_means
            .contains(&Meaning::Itself)
            .then_some(self.gid)
    }

    /// Whether this is the owner. Nothing when the number can stand for another.
    pub fn is_owned_by(&self, uid: u32) -> Option<bool> {
        if self.uid != uid || !self.uid_means.contains(&Meaning::Itself) {
            Some(false)
        } else {
            (self.uid_means == ITSELF).then_some(true)
        }
    }

    pub const fn owner_has(&self) -> Perm {
        Perm::from_bits(self.mode >> 6)
    }

    pub const fn group_has(&self) -> Perm {
        Perm::from_bits(self.mode >> 3)
    }

    pub const fn others_have(&self) -> Perm {
        Perm::from_bits(self.mode)
    }

    pub const fn is_sticky(&self) -> bool {
        self.mode & STICKY != 0
    }

    pub const fn has_any_execute_bit(&self) -> bool {
        self.mode & 0o111 != 0
    }

    pub fn is_directory(&self) -> bool {
        self.kind == Kind::Directory
    }

    /// Kind and mode as `ls -l` prints them.
    pub fn listing(&self) -> Listing<'_> {
        Listing(self)
    }
}

pub struct Listing<'a>(&'a Node);

impl fmt::Display for Listing<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let node = self.0;
        let mut text = format!(
            "{}{}{}{}",
            node.kind.letter(),
            node.owner_has(),
            node.group_has(),
            node.others_have()
        );
        for (bit, at, letter) in [(0o4000, 3, 's'), (0o2000, 6, 's'), (STICKY, 9, 't')] {
            if node.mode & bit != 0 {
                let has_execute = text.as_bytes()[at] == b'x';
                let letter = if has_execute {
                    letter
                } else {
                    letter.to_ascii_uppercase()
                };
                text.replace_range(at..=at, letter.encode_utf8(&mut [0; 4]));
            }
        }
        if node.list.has_entries() {
            text.push('+');
        }
        out.pad(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(kind: Kind, mode: u32) -> Node {
        Node {
            kind,
            mode,
            uid: 0,
            gid: 0,
            list: AccessList::None,
            flags: Flags::default(),
            mount: Rc::new(Mount::default()),
            uid_means: ITSELF,
            gid_means: ITSELF,
            device: None,
            is_frozen: false,
        }
    }

    #[test]
    fn lists_like_ls() {
        for (kind, mode, expected) in [
            (Kind::Directory, 0o1777, "drwxrwxrwt"),
            (Kind::Directory, 0o1770, "drwxrwx--T"),
            (Kind::File, 0o4755, "-rwsr-xr-x"),
            (Kind::File, 0o6644, "-rwSr-Sr--"),
            (Kind::Link, 0o777, "lrwxrwxrwx"),
            (Kind::BlockDevice, 0o660, "brw-rw----"),
            (Kind::CharacterDevice, 0o600, "crw-------"),
            (Kind::Pipe, 0o600, "prw-------"),
            (Kind::Socket, 0o755, "srwxr-xr-x"),
        ] {
            assert_eq!(node(kind, mode).listing().to_string(), expected);
        }
    }

    #[test]
    fn tells_stored_files_from_doors_to_something_else() {
        assert!(Kind::File.is_stored() && Kind::Directory.is_stored());
        assert!(!Kind::Socket.is_stored() && !Kind::Pipe.is_stored());
        assert!(Kind::BlockDevice.is_device() && !Kind::Pipe.is_device());
    }
}
