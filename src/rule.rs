//! The rules that allow or refuse an access, and what cannot be judged.

use std::path::PathBuf;
use std::rc::Rc;

use crate::acl::{Ace, Tag};
use crate::node::{Kind, Mount};
use crate::perm::Perm;
use crate::subject::Capability;

/// Which third of the mode applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Owner,
    Group,
    Others,
}

/// What a permission check rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Basis {
    /// One third of the mode.
    Mode {
        class: Class,
        has: Perm,
    },
    /// One entry of a POSIX list, and what its mask leaves of it.
    Entry {
        tag: Tag,
        has: Perm,
        left: Perm,
    },
    /// Several groups have an entry in the POSIX list, and none has every bit.
    Groups,
    /// One entry of an extended list, with its place in it.
    Ace {
        place: usize,
        ace: Ace,
    },
    Capability(Capability),
    /// Root on macOS.
    Superuser,
}

/// What a step does with a file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Look up a name in a directory.
    Enter,
    Read,
    Write,
    Execute,
    /// Make a file in a directory.
    AddFile,
    /// Make a directory in a directory.
    AddDirectory,
    /// Take a name out of a directory.
    Remove,
}

impl Use {
    /// The bits it takes on Linux, where entries are added and removed only by
    /// who may also look them up.
    pub fn perm(self) -> Perm {
        match self {
            Self::Enter | Self::Execute => Perm::X,
            Self::Read => Perm::R,
            Self::Write => Perm::W,
            Self::AddFile | Self::AddDirectory | Self::Remove => Perm::W | Perm::X,
        }
    }

    pub const fn changes(self) -> bool {
        matches!(
            self,
            Self::Write | Self::AddFile | Self::AddDirectory | Self::Remove
        )
    }
}

/// The error that a program gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::upper_case_acronyms,
    reason = "these are the names of the errors"
)]
pub enum Code {
    EACCES,
    EBUSY,
    EEXIST,
    EINVAL,
    ELOOP,
    ENAMETOOLONG,
    ENOENT,
    ENOEXEC,
    ENOTDIR,
    ENOTEMPTY,
    ENXIO,
    EOPNOTSUPP,
    EPERM,
    EROFS,
    ETXTBSY,
}

impl Code {
    pub const fn name(self) -> &'static str {
        match self {
            Self::EACCES => "EACCES",
            Self::EBUSY => "EBUSY",
            Self::EEXIST => "EEXIST",
            Self::EINVAL => "EINVAL",
            Self::ELOOP => "ELOOP",
            Self::ENAMETOOLONG => "ENAMETOOLONG",
            Self::ENOENT => "ENOENT",
            Self::ENOEXEC => "ENOEXEC",
            Self::ENOTDIR => "ENOTDIR",
            Self::ENOTEMPTY => "ENOTEMPTY",
            Self::ENXIO => "ENXIO",
            Self::EOPNOTSUPP => "EOPNOTSUPP",
            Self::EPERM => "EPERM",
            Self::EROFS => "EROFS",
            Self::ETXTBSY => "ETXTBSY",
        }
    }
}

/// Why an access is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// The mode or the access list does not give what the use takes.
    Permission {
        purpose: Use,
        basis: Basis,
    },
    /// Root may execute a file only when somebody may.
    NoExecuteBit,
    /// Only the owner of the entry or of the directory may take it away.
    Sticky {
        owner: u32,
        directory_owner: u32,
    },
    Immutable {
        cleared_by: &'static str,
    },
    AppendOnly {
        cleared_by: &'static str,
    },
    ReadOnly(Rc<Mount>),
    NoExec(Rc<Mount>),
    NoDevices(Rc<Mount>),
    /// A part of a file system that is read only, such as a snapshot of btrfs.
    Frozen,
    /// The kernel swaps to it.
    Swap,
    /// It has fs-verity, which keeps it as it is.
    Sealed,
    /// A mount with `nosymfollow`.
    NoLinks(Rc<Mount>),
    /// systemd put an empty file or directory in its place for this process.
    HiddenBySystemd(Rc<Mount>),
    /// Neither a program nor a script that names its interpreter.
    NoProgram,
    /// `fs.protected_symlinks`.
    ProtectedLink {
        owner: u32,
    },
    /// A user mounted it with a program, for nobody else.
    Private {
        owner: u32,
        mount: Rc<Mount>,
    },
    Missing,
    NotDirectory(Kind),
    TooManyLinks,
    TooLong,
    Exists(Kind),
    NotEmpty,
    MountPoint,
    /// The path ends in `.`, `..` or is `/`.
    NoName,
    NotExecutable(Kind),
    /// The interpreter of the script is a script, more often than the kernel allows.
    TooManyScripts,
    /// A socket is connected to, and not opened.
    NotOpened,
    /// The kernel refuses, and no rule that is known here explains it.
    Unexplained,
}

impl Rule {
    /// The name in the JSON output.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Permission { basis, .. } => match basis {
                Basis::Entry { .. } | Basis::Groups | Basis::Ace { .. } => "access-list",
                Basis::Mode { .. } | Basis::Capability(_) | Basis::Superuser => "mode",
            },
            Self::NoExecuteBit => "no-execute-bit",
            Self::Sticky { .. } => "sticky",
            Self::Immutable { .. } => "immutable",
            Self::AppendOnly { .. } => "append-only",
            Self::ReadOnly(_) => "read-only-mount",
            Self::NoExec(_) => "noexec-mount",
            Self::NoDevices(_) => "nodev-mount",
            Self::Frozen => "read-only-snapshot",
            Self::Swap => "swap-file",
            Self::Sealed => "fs-verity",
            Self::NoLinks(_) => "nosymfollow-mount",
            Self::HiddenBySystemd(_) => "hidden-by-systemd",
            Self::NoProgram => "no-program",
            Self::ProtectedLink { .. } => "protected-symlink",
            Self::Private { .. } => "private-mount",
            Self::Missing => "missing",
            Self::NotDirectory(_) => "not-a-directory",
            Self::TooManyLinks => "too-many-symlinks",
            Self::TooLong => "name-too-long",
            Self::Exists(_) => "exists",
            Self::NotEmpty => "not-empty",
            Self::MountPoint => "mount-point",
            Self::NoName => "no-name",
            Self::NotExecutable(_) => "not-executable",
            Self::TooManyScripts => "too-many-scripts",
            Self::NotOpened => "socket",
            Self::Unexplained => "unexplained",
        }
    }
}

/// Something that may refuse, or allow, and that cannot be judged from outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Doubt {
    /// `SELinux`, `AppArmor` or Smack, with the profile when it is known.
    SecurityModule {
        name: &'static str,
        profile: Option<String>,
    },
    /// A file system with rules of its own.
    FileSystem(Rc<Mount>),
    /// Capabilities that may not count for this file.
    UserNamespace(PathBuf),
    /// The owner or the group is one without a number here, or may be one.
    Owner(PathBuf),
    /// Who may make or remove files under a mount with mapped ids.
    MappedMount(Rc<Mount>),
    /// Nothing says which file system holds it, and how that is mounted.
    UnknownMount(PathBuf),
    /// A control group can refuse a device.
    Device(PathBuf),
    /// The path to it has become longer than one that can be looked up at once.
    TooDeep(PathBuf),
    /// The interpreter has no path, and is looked for where the process stands.
    RelativeProgram { file: PathBuf, program: PathBuf },
    /// A program for another processor, or in a format that the system may know.
    Format(PathBuf),
    /// The caller cannot look at it.
    Hidden(PathBuf),
    /// Looking at it failed.
    Failed { path: PathBuf, message: String },
    /// The caller may not read the file. It may be a script, and then an interpreter
    /// has a say.
    MaybeScript(PathBuf),
    /// A link of `/proc` that is another file for every process.
    KernelLink(PathBuf),
    /// A link to another link, before a slash. The versions of macOS differ there.
    LinkToLink(PathBuf),
    /// The access list could not be read, or names an account that is gone.
    AccessList(PathBuf),
    /// The privacy protection of macOS.
    Privacy(PathBuf),
    /// The system integrity protection of macOS.
    Integrity(PathBuf),
    /// Every process on macOS can have a sandbox.
    Sandbox,
}

impl Doubt {
    /// The name in the JSON output.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SecurityModule { .. } => "security-module",
            Self::FileSystem(_) => "file-system",
            Self::UserNamespace(_) => "user-namespace",
            Self::Owner(_) => "unknown-owner",
            Self::MappedMount(_) => "mapped-mount",
            Self::UnknownMount(_) => "unknown-mount",
            Self::Device(_) => "device",
            Self::TooDeep(_) => "too-deep",
            Self::RelativeProgram { .. } => "relative-interpreter",
            Self::Format(_) => "format",
            Self::Hidden(_) => "hidden",
            Self::Failed { .. } => "failed",
            Self::MaybeScript(_) => "maybe-script",
            Self::KernelLink(_) => "kernel-link",
            Self::LinkToLink(_) => "link-to-link",
            Self::AccessList(_) => "access-list",
            Self::Privacy(_) => "privacy-protection",
            Self::Integrity(_) => "integrity-protection",
            Self::Sandbox => "sandbox",
        }
    }
}

/// The outcome of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Allowed(Basis),
    Denied(Rule),
    Unsure(Doubt),
}
