//! The files of Linux, as the caller or as a process with a root of its own sees
//! them.

use std::cell::OnceCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rustix::buffer::spare_capacity;
use rustix::fs::{AtFlags, CWD, FileType, StatxAttributes, StatxFlags};
use rustix::io::Errno;

use super::mounts::Mounts;
use super::process::{Status, confinement, leaves_out_ids};
use super::{Failure, Surroundings, access_for, unseen};
use crate::acl::{AccessList, parse_posix};
use crate::judge::{Note, Platform, Unseen, World};
use crate::node::{Flags, Kind, Node};
use crate::rule::{Doubt, Use};
use crate::subject::{Capabilities, Origin, Subject};

const LIST: &str = "system.posix_acl_access";

/// The kernel limits the value of an attribute to this.
const LONGEST_ATTRIBUTE: usize = 64 * 1024;

pub struct System {
    /// The root of a process that does not see the files of the caller.
    root: Option<PathBuf>,
    /// The table of mounts that belongs to that root.
    table: PathBuf,
    mounts: OnceCell<Mounts>,
    platform: Platform,
    /// The numbers that stand for every user and group without one, where the user
    /// namespace of the caller has such.
    unmapped: Option<(u32, u32)>,
}

impl System {
    /// The files that the caller sees, or those that a process sees.
    pub fn new(process: Option<u32>) -> Self {
        let elsewhere = process.filter(|pid| !sees_the_same_files(*pid));
        let root = elsewhere.map(|pid| PathBuf::from(format!("/proc/{pid}/root")));
        let table = elsewhere.map_or_else(
            || PathBuf::from("/proc/self/mountinfo"),
            |pid| PathBuf::from(format!("/proc/{pid}/mountinfo")),
        );
        let setting = |name: &str| -> u8 { number(&format!("/proc/sys/fs/{name}")).unwrap_or(0) };
        let is_partial = ["/proc/self/uid_map", "/proc/self/gid_map"]
            .iter()
            .any(|map| fs::read_to_string(map).is_ok_and(|map| leaves_out_ids(&map)));
        let nobody = |name: &str| number(&format!("/proc/sys/kernel/{name}")).unwrap_or(65534);
        Self {
            root,
            table,
            mounts: OnceCell::new(),
            platform: Platform::Linux {
                protects_links: setting("protected_symlinks") > 0,
                protects_files: setting("protected_regular"),
                protects_pipes: setting("protected_fifos"),
            },
            unmapped: is_partial.then(|| (nobody("overflowuid"), nobody("overflowgid"))),
        }
    }

    /// The process that asks.
    pub fn caller() -> Result<Subject, Failure> {
        let status = status(None)?;
        Ok(Subject {
            uid: status.uid,
            groups: status.groups,
            capabilities: status.effective,
            capabilities_after_execution: status.after_execution,
            is_in_other_namespace: false,
            origin: Origin::Caller,
        })
    }

    /// A running process.
    pub fn process(pid: u32) -> Result<Subject, Failure> {
        let status = status(Some(pid))?;
        let root = PathBuf::from(format!("/proc/{pid}/root/"));
        fs::symlink_metadata(&root).map_err(|source| Failure::Process { pid, source })?;
        let namespace = |pid: &str| fs::read_link(format!("/proc/{pid}/ns/user")).ok();
        let own = namespace("self");
        Ok(Subject {
            uid: status.uid,
            groups: status.groups,
            capabilities: status.effective,
            capabilities_after_execution: status.after_execution,
            is_in_other_namespace: own.is_none() || own != namespace(&pid.to_string()),
            origin: Origin::Process(pid),
        })
    }

    /// The capabilities that a program of this user starts with here.
    pub fn capabilities_of(uid: u32) -> Capabilities {
        if uid != 0 {
            return Capabilities::NONE;
        }
        status(None).map_or(Capabilities::ALL, |status| status.bounding)
    }

    /// The security modules that have a say.
    pub fn surroundings(subject: &Subject) -> Surroundings {
        let mut surroundings = Surroundings::default();
        let label = |pid: &str| {
            fs::read(format!("/proc/{pid}/attr/current")).map_or_else(
                |_| String::new(),
                |label| String::from_utf8_lossy(&label).into_owned(),
            )
        };
        let own = confinement(&label("self"));
        let enforcing: Option<u8> = number("/sys/fs/selinux/enforce");
        let has_selinux = matches!(
            &own,
            Some(Doubt::SecurityModule {
                name: "SELinux",
                ..
            })
        );
        let is_enforcing = enforcing.map_or(has_selinux, |enforcing| enforcing == 1);
        let confined = match subject.origin {
            Origin::Caller => own,
            Origin::Process(pid) => confinement(&label(&pid.to_string())),
            Origin::Account => None,
        };
        match confined {
            Some(Doubt::SecurityModule {
                name: "SELinux", ..
            }) if !is_enforcing => {}
            Some(doubt) => surroundings.doubts.push(doubt),
            None if is_enforcing => surroundings.doubts.push(Doubt::SecurityModule {
                name: "SELinux",
                profile: None,
            }),
            None => {}
        }
        if Path::new("/sys/fs/smackfs").exists() {
            surroundings.doubts.push(Doubt::SecurityModule {
                name: "Smack",
                profile: None,
            });
        }
        let has_apparmor = fs::read("/sys/module/apparmor/parameters/enabled")
            .is_ok_and(|enabled| enabled.starts_with(b"Y"));
        if has_apparmor && subject.origin == Origin::Account {
            surroundings.notes.push(Note::Profiles);
        }
        surroundings
    }

    fn real(&self, path: &Path) -> PathBuf {
        match &self.root {
            // With a slash at the end, because the root of a process is a link.
            Some(root) => root.join(path.strip_prefix("/").unwrap_or(path)),
            None => path.to_owned(),
        }
    }

    fn mounts(&self) -> &Mounts {
        self.mounts
            .get_or_init(|| Mounts::parse(&fs::read(&self.table).unwrap_or_default()))
    }
}

/// Whether a process has the root and the mounts of the caller.
fn sees_the_same_files(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let identity = |path: String| {
        fs::metadata(path)
            .ok()
            .map(|found| (found.dev(), found.ino()))
    };
    ["root", "ns/mnt"].iter().all(|what| {
        let own = identity(format!("/proc/self/{what}"));
        own.is_some() && own == identity(format!("/proc/{pid}/{what}"))
    })
}

impl World for System {
    fn platform(&self) -> Platform {
        self.platform
    }

    fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    fn look(&self, path: &Path) -> Result<Node, Unseen> {
        let real = self.real(path);
        let wanted = StatxFlags::BASIC_STATS | StatxFlags::MNT_ID;
        let found = match rustix::fs::statx(CWD, &real, AtFlags::SYMLINK_NOFOLLOW, wanted) {
            Ok(found) => found,
            Err(Errno::ACCESS) => {
                let mount = self.mounts().on(path).filter(|mount| mount.fuse.is_some());
                return Err(mount.map_or(Unseen::Hidden, Unseen::Private));
            }
            Err(error) => return Err(unseen(error)),
        };
        let has_mount = found.stx_mask & StatxFlags::MNT_ID.bits() != 0;
        let mount_id = has_mount.then_some(found.stx_mnt_id);
        let mode = u32::from(found.stx_mode);
        let kind = super::kind(FileType::from_raw_mode(mode));
        let flag = |attribute, cleared_by| {
            found
                .stx_attributes
                .contains(attribute)
                .then_some(cleared_by)
        };
        Ok(Node {
            kind,
            mode: mode & 0o7777,
            uid: found.stx_uid,
            gid: found.stx_gid,
            list: if kind == Kind::Link {
                AccessList::None
            } else {
                list(&real)
            },
            flags: Flags {
                immutable: flag(StatxAttributes::IMMUTABLE, "-i"),
                append_only: flag(StatxAttributes::APPEND, "-a"),
                restricted: false,
            },
            mount: Rc::clone(&self.mounts().find(mount_id, path)),
            may_be_unmapped: self
                .unmapped
                .is_some_and(|(uid, gid)| uid == found.stx_uid || gid == found.stx_gid),
        })
    }

    fn target(&self, path: &Path) -> Result<PathBuf, Unseen> {
        super::target(&self.real(path))
    }

    fn is_empty(&self, directory: &Path) -> Result<bool, Unseen> {
        super::is_empty(&self.real(directory))
    }

    fn beginning(&self, file: &Path) -> Result<Vec<u8>, Unseen> {
        super::beginning(&self.real(file))
    }

    fn kernel_allows(&self, path: &Path, purpose: Use) -> Option<bool> {
        super::kernel_allows(&self.real(path), access_for(purpose))
    }
}

fn list(path: &Path) -> AccessList {
    let mut value = Vec::with_capacity(LONGEST_ATTRIBUTE);
    match rustix::fs::lgetxattr(path, LIST, spare_capacity(&mut value)) {
        Ok(_) => parse_posix(&value).map_or(AccessList::Unreadable, AccessList::Posix),
        Err(Errno::NODATA) => AccessList::None,
        Err(Errno::OPNOTSUPP) => AccessList::Unsupported,
        Err(_) => AccessList::Unreadable,
    }
}

fn status(process: Option<u32>) -> Result<Status, Failure> {
    let path = match process {
        None => PathBuf::from("/proc/self/status"),
        Some(pid) => PathBuf::from(format!("/proc/{pid}/status")),
    };
    let text = fs::read_to_string(&path).map_err(|source| match process {
        Some(pid) if source.kind() == io::ErrorKind::NotFound => Failure::NoProcess(pid),
        _ => Failure::Read {
            path: path.clone(),
            source,
        },
    })?;
    Status::parse(&text).ok_or(Failure::Read {
        path,
        source: io::ErrorKind::InvalidData.into(),
    })
}

fn number<T: std::str::FromStr>(path: &str) -> Option<T> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}
