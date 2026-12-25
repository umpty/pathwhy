//! The files of Linux, as the caller or as a process with a root of its own sees
//! them.

use std::cell::OnceCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rustix::buffer::spare_capacity;
use rustix::fs::{Access, AtFlags, CWD, FileType, Mode, OFlags, StatxAttributes, StatxFlags};
use rustix::io::Errno;

use super::identity;
use super::mounts::{Mounts, swap_files};
use super::process::{Side, Status, confinement, has_no_formats, parse_ids, unit};
use super::{Failure, Surroundings, access_for, unseen};
use crate::acl::{AccessList, parse_posix};
use crate::judge::{Note, Platform, Unseen, World};
use crate::node::{Enforcement, Flags, ITSELF, Kind, Meaning, Mount, Node};
use crate::rule::{Code, Doubt, Use};
use crate::subject::{Capabilities, IdMap, Origin, Reach, Subject};

const LIST: &str = "system.posix_acl_access";

/// The kernel limits the value of an attribute to this.
const LONGEST_ATTRIBUTE: usize = 64 * 1024;

pub struct System {
    /// The root of a process that does not see the files of the caller.
    root: Option<PathBuf>,
    /// The table of mounts that belongs to that root.
    table: PathBuf,
    mounts: OnceCell<Mounts>,
    /// The table of the caller, which can name more.
    mounts_of_caller: OnceCell<Mounts>,
    platform: Platform,
    users: Ids,
    groups: Ids,
}

/// The numbers that the user namespace of the caller has for users or for groups.
struct Ids {
    map: IdMap,
    /// Is shown for everybody who has none.
    nobody: u32,
}

impl Ids {
    fn new(map: &str, nobody: &str) -> Self {
        Self {
            map: parse_ids(&fs::read_to_string(map).unwrap_or_default(), Side::Inside),
            nobody: number(nobody).unwrap_or(65534),
        }
    }

    /// What a number that is shown can stand for.
    fn meaning_of(&self, id: u32, mount: &Mount) -> &'static [Meaning] {
        use Meaning::{Foreign, Itself, Unmapped};
        if id != self.nobody {
            return ITSELF;
        }
        let can_be_itself = self.map.contains(id);
        let can_be_foreign = !self.map.is_full();
        match (can_be_itself, can_be_foreign, mount.maps_ids) {
            (true, false, false) => ITSELF,
            (true, true, false) => &[Itself, Foreign],
            (true, false, true) => &[Itself, Unmapped],
            (true, true, true) => &[Itself, Foreign, Unmapped],
            (false, _, false) => &[Foreign],
            (false, _, true) => &[Foreign, Unmapped],
        }
    }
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
        Self {
            root,
            table,
            mounts: OnceCell::new(),
            mounts_of_caller: OnceCell::new(),
            platform: Platform::Linux {
                protects_links: setting("protected_symlinks") > 0,
                protects_files: setting("protected_regular"),
                protects_pipes: setting("protected_fifos"),
            },
            users: Ids::new("/proc/self/uid_map", "/proc/sys/kernel/overflowuid"),
            groups: Ids::new("/proc/self/gid_map", "/proc/sys/kernel/overflowgid"),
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
            reach: Reach::Everybody,
            origin: Origin::Caller,
            unit: None,
        })
    }

    /// A running process.
    pub fn process(pid: u32) -> Result<Subject, Failure> {
        let status = status(Some(pid))?;
        let root = PathBuf::from(format!("/proc/{pid}/root/"));
        fs::symlink_metadata(&root).map_err(|source| Failure::Process { pid, source })?;
        Ok(Subject {
            uid: status.uid,
            groups: status.groups,
            capabilities: status.effective,
            capabilities_after_execution: status.after_execution,
            reach: reach(pid),
            origin: Origin::Process(pid),
            unit: fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .ok()
                .and_then(|groups| unit(&groups)),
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
            Some(Doubt::SecurityModule {
                name: "AppArmor",
                profile: Some(profile),
            }) if profile == "docker-default" => surroundings.notes.push(Note::DockerProfile),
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
        self.mounts.get_or_init(|| read_mounts(&self.table))
    }

    /// The mount that holds a file, by its number where the kernel gives one.
    fn mount(&self, id: Option<u64>, path: &Path) -> Rc<Mount> {
        let Some(id) = id else {
            let above = self.mounts().above(path);
            return above.unwrap_or_else(|| Rc::new(Mount::unknown()));
        };
        if let Some(mount) = self.mounts().with(id) {
            return mount;
        }
        // The table of a process leaves out the mount that its root lies in, unless
        // the root is the point of that mount.
        let of_caller = self
            .mounts_of_caller
            .get_or_init(|| read_mounts(Path::new("/proc/self/mountinfo")));
        match of_caller.with(id) {
            Some(mount) if self.root.is_some() => Rc::new(Mount {
                point: PathBuf::from("/"),
                ..Mount::clone(&mount)
            }),
            _ => Rc::new(Mount::unknown()),
        }
    }
}

/// Whose files the capabilities of a process count for.
fn reach(pid: u32) -> Reach {
    let namespace = |pid: &str| fs::read_link(format!("/proc/{pid}/ns/user")).ok();
    let own = namespace("self");
    if own.is_some() && own == namespace(&pid.to_string()) {
        return Reach::Everybody;
    }
    let ids = |name: &str| {
        fs::read_to_string(format!("/proc/{pid}/{name}"))
            .ok()
            .map(|map| parse_ids(&map, Side::Outside))
    };
    match (ids("uid_map"), ids("gid_map")) {
        (Some(users), Some(groups)) => Reach::Among { users, groups },
        _ => Reach::Unknown,
    }
}

fn read_mounts(table: &Path) -> Mounts {
    Mounts::parse(&fs::read(table).unwrap_or_default())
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
            Err(error) => return Err(unseen(&real, error)),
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
        let mount = self.mount(mount_id, path);
        let flags = Flags {
            immutable: flag(StatxAttributes::IMMUTABLE, "-i"),
            append_only: flag(StatxAttributes::APPEND, "-a"),
            restricted: false,
            sealed: found.stx_attributes.contains(StatxAttributes::VERITY),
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
            flags,
            uid_means: self.users.meaning_of(found.stx_uid, &mount),
            gid_means: self.groups.meaning_of(found.stx_gid, &mount),
            device: kind
                .is_device()
                .then_some((found.stx_rdev_major, found.stx_rdev_minor)),
            is_frozen: is_frozen(&real, kind, &mount),
            mount,
        })
    }

    fn target(&self, path: &Path) -> Result<PathBuf, Unseen> {
        super::target(&self.real(path))
    }

    fn is_empty(&self, directory: &Path) -> Result<bool, Unseen> {
        super::is_empty(&self.real(directory))
    }

    fn read(&self, file: &Path, from: u64, length: usize) -> Result<Vec<u8>, Unseen> {
        super::read(&self.real(file), from, length)
    }

    fn ask_kernel(&self, subject: &Subject, path: &Path, purpose: Use) -> Option<Result<(), Code>> {
        let access = access_for(purpose);
        if subject.origin == Origin::Caller {
            return super::ask_kernel(CWD, path, access);
        }
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = self.real(Path::new("/"));
        let root = rustix::fs::open(root, flags, Mode::empty()).ok()?;
        let path = path.strip_prefix("/").unwrap_or(path);
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        identity::ask_as(subject, || super::ask_kernel(root, path, access))
    }

    fn standing(&self, subject: &Subject) -> Option<PathBuf> {
        match subject.origin {
            Origin::Caller => std::env::current_dir().ok(),
            // The link is told as the caller sees it, which is right only there.
            Origin::Process(pid) if self.root.is_none() => {
                fs::read_link(format!("/proc/{pid}/cwd")).ok()
            }
            Origin::Process(_) | Origin::Account => None,
        }
    }

    fn is_swap(&self, path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let identity = |path: &Path| {
            let found = fs::symlink_metadata(path).ok()?;
            Some((found.dev(), found.ino()))
        };
        let table = fs::read("/proc/swaps").unwrap_or_default();
        let mut files = swap_files(&table).peekable();
        files.peek().is_some() && {
            let asked = identity(&self.real(path));
            asked.is_some() && files.any(|file| identity(&file) == asked)
        }
    }

    fn has_only_known_formats(&self) -> bool {
        fs::read_dir("/proc/sys/fs/binfmt_misc").is_ok_and(|formats| {
            let names: Vec<String> = formats
                .filter_map(Result::ok)
                .map(|format| format.file_name().to_string_lossy().into_owned())
                .collect();
            // Without these two it is not mounted here, and says nothing.
            !names.is_empty() && has_no_formats(names.into_iter())
        })
    }
}

/// Whether the file system refuses to change a file, although no option of the mount
/// says so. The kernel asks the file system before it looks who wants it.
fn is_frozen(path: &Path, kind: Kind, mount: &Mount) -> bool {
    let is_told = mount.is_read_only || mount.is_read_only_everywhere;
    if is_told || mount.enforcement != Enforcement::Kernel {
        return false;
    }
    matches!(kind, Kind::File | Kind::Directory)
        && super::ask_kernel(CWD, path, Access::WRITE_OK) == Some(Err(Code::EROFS))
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
