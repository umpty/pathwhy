//! The files of macOS.

use std::ffi::{CStr, OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

use rustix::fs::{FileType, StatFs};

use super::{Failure, Surroundings, access_for, unseen};
use crate::account;
use crate::acl::{AccessList, parse_extended};
use crate::judge::{Platform, Unseen, World};
use crate::node::{Enforcement, Flags, ITSELF, Kind, Mount, Node};
use crate::rule::{Code, Doubt, Use};
use crate::subject::{Capabilities, Origin, Reach, Subject};

mod flag {
    //! From `sys/stat.h` and `sys/mount.h`.
    pub(super) const UF_IMMUTABLE: u32 = 0x0000_0002;
    pub(super) const UF_APPEND: u32 = 0x0000_0004;
    pub(super) const UF_DATAVAULT: u32 = 0x0000_0080;
    pub(super) const SF_IMMUTABLE: u32 = 0x0002_0000;
    pub(super) const SF_APPEND: u32 = 0x0004_0000;
    pub(super) const SF_RESTRICTED: u32 = 0x0008_0000;
    pub(super) const MNT_RDONLY: u32 = 0x0000_0001;
    pub(super) const MNT_NOEXEC: u32 = 0x0000_0004;
    pub(super) const MNT_NOSUID: u32 = 0x0000_0008;
    pub(super) const MNT_NODEV: u32 = 0x0000_0010;
    pub(super) const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;
}

/// What the privacy protection covers in the home of a user, as far as Apple
/// names it. Everything else that belongs to one program is in the containers.
const PRIVATE: [&str; 24] = [
    "Desktop",
    "Documents",
    "Downloads",
    ".Trash",
    "Library/Application Support/AddressBook",
    "Library/Application Support/CallHistoryDB",
    "Library/Application Support/CallHistoryTransactions",
    "Library/Application Support/CloudDocs",
    "Library/Application Support/com.apple.TCC",
    "Library/Application Support/FileProvider",
    "Library/Application Support/Knowledge",
    "Library/Application Support/MobileSync",
    "Library/Biome",
    "Library/Calendars",
    "Library/CloudStorage",
    "Library/Containers",
    "Library/Cookies",
    "Library/Group Containers",
    "Library/HomeKit",
    "Library/Mail",
    "Library/Messages",
    "Library/Mobile Documents",
    "Library/Safari",
    "Pictures/Photos Library.photoslibrary",
];

pub struct System;

impl System {
    pub fn new(_: Option<u32>) -> Self {
        Self
    }

    /// The process that asks. The kernel looks beyond the groups of the process
    /// and asks the directory service, so those of the account count too.
    #[expect(clippy::unnecessary_wraps, reason = "the signature is that of Linux")]
    pub fn caller() -> Result<Subject, Failure> {
        let uid = rustix::process::geteuid().as_raw();
        let mut groups = vec![rustix::process::getegid().as_raw()];
        let more = rustix::process::getgroups().unwrap_or_default();
        groups.extend(more.into_iter().map(rustix::process::Gid::as_raw));
        groups.extend(account::groups_of_user(uid));
        Ok(subject(uid, groups, Origin::Caller))
    }

    /// A running process.
    pub fn process(pid: u32) -> Result<Subject, Failure> {
        let output = Command::new("ps")
            .args(["-o", "uid=,gid=", "-p", &pid.to_string()])
            .output()
            .map_err(|source| Failure::Process { pid, source })?;
        let text = String::from_utf8_lossy(&output.stdout);
        let mut ids = text.split_whitespace().map(str::parse);
        let (Some(Ok(uid)), Some(Ok(gid))) = (ids.next(), ids.next()) else {
            return Err(Failure::NoProcess(pid));
        };
        let mut groups = vec![gid];
        groups.extend(account::groups_of_user(uid));
        Ok(subject(uid, groups, Origin::Process(pid)))
    }

    /// macOS has none.
    pub fn capabilities_of(_: u32) -> Capabilities {
        Capabilities::NONE
    }

    pub fn surroundings(subject: &Subject) -> Surroundings {
        let mut surroundings = Surroundings::default();
        if let Origin::Process(_) = subject.origin {
            surroundings.doubts.push(Doubt::Sandbox);
        }
        surroundings
    }
}

fn subject(uid: u32, mut groups: Vec<u32>, origin: Origin) -> Subject {
    let mut seen = Vec::new();
    groups.retain(|group| {
        let is_new = !seen.contains(group);
        seen.push(*group);
        is_new
    });
    Subject {
        uid,
        groups,
        capabilities: Capabilities::NONE,
        capabilities_after_execution: Capabilities::NONE,
        reach: Reach::Everybody,
        origin,
        unit: None,
    }
}

impl World for System {
    fn platform(&self) -> Platform {
        Platform::MacOs
    }

    fn look(&self, path: &Path) -> Result<Node, Unseen> {
        let found = rustix::fs::lstat(path).map_err(|error| unseen(path, error))?;
        let mode = u32::from(found.st_mode);
        let kind = super::kind(FileType::from_raw_mode(found.st_mode));
        let has = |flag| found.st_flags & flag != 0;
        let words = |[(user, user_word), (system, system_word)]: [(u32, &'static str); 2],
                     both: &'static str| match (has(user), has(system)) {
            (true, true) => Some(both),
            (true, false) => Some(user_word),
            (false, true) => Some(system_word),
            (false, false) => None,
        };
        // Neither a link nor a pipe names the file system it is in.
        let holder = if matches!(kind, Kind::Directory | Kind::File) {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        Ok(Node {
            kind,
            mode: mode & 0o7777,
            uid: found.st_uid,
            gid: found.st_gid,
            list: list::read(path),
            flags: Flags {
                immutable: words(
                    [
                        (flag::UF_IMMUTABLE, "nouchg"),
                        (flag::SF_IMMUTABLE, "noschg"),
                    ],
                    "nouchg,noschg",
                ),
                append_only: words(
                    [(flag::UF_APPEND, "nouappnd"), (flag::SF_APPEND, "nosappnd")],
                    "nouappnd,nosappnd",
                ),
                restricted: has(flag::SF_RESTRICTED),
                sealed: false,
            },
            mount: Rc::new(mount(
                &rustix::fs::statfs(holder).map_err(|error| unseen(path, error))?,
            )),
            uid_means: ITSELF,
            gid_means: ITSELF,
            device: None,
            is_frozen: false,
        })
    }

    fn doubt_about(&self, path: &Path, node: &Node) -> Option<Doubt> {
        let is_vault =
            rustix::fs::lstat(path).is_ok_and(|found| found.st_flags & flag::UF_DATAVAULT != 0);
        let is_removable = path.starts_with("/Volumes") && node.mount.point != Path::new("/");
        (is_vault || is_removable || is_private(path)).then(|| Doubt::Privacy(path.to_owned()))
    }

    fn target(&self, path: &Path) -> Result<PathBuf, Unseen> {
        super::target(path)
    }

    fn is_empty(&self, directory: &Path) -> Result<bool, Unseen> {
        super::is_empty(directory)
    }

    fn read(&self, file: &Path, from: u64, length: usize) -> Result<Vec<u8>, Unseen> {
        super::read(file, from, length)
    }

    fn ask_kernel(&self, subject: &Subject, path: &Path, purpose: Use) -> Option<Result<(), Code>> {
        // Asked about a directory, it answers for every way to change it at once.
        let is_about_a_directory =
            matches!(purpose, Use::AddFile | Use::AddDirectory | Use::Remove);
        if is_about_a_directory || subject.origin != Origin::Caller {
            return None;
        }
        super::ask_kernel(rustix::fs::CWD, path, access_for(purpose))
    }

    fn standing(&self, subject: &Subject) -> Option<PathBuf> {
        (subject.origin == Origin::Caller)
            .then(|| std::env::current_dir().ok())
            .flatten()
    }
}

/// Whether the path is in a place that the privacy protection covers.
fn is_private(path: &Path) -> bool {
    let path = path
        .strip_prefix("/System/Volumes/Data")
        .or_else(|_| path.strip_prefix("/"))
        .unwrap_or(path);
    let mut parts = path.components();
    let first = parts.next();
    if first == Some(Component::Normal(OsStr::new("Library"))) {
        return parts
            .as_path()
            .starts_with("Application Support/com.apple.TCC");
    }
    let is_home = match first {
        Some(Component::Normal(name)) if name == "Users" => parts.next().is_some(),
        _ => false,
    };
    is_home
        && PRIVATE
            .iter()
            .any(|place| parts.as_path().starts_with(place))
}

fn mount(found: &StatFs) -> Mount {
    let text = |field: &[std::ffi::c_char]| {
        let bytes: Vec<u8> = field.iter().map(|byte| byte.cast_unsigned()).collect();
        CStr::from_bytes_until_nul(&bytes)
            .map_or_else(|_| Vec::new(), |text| text.to_bytes().to_vec())
    };
    let kind = String::from_utf8_lossy(&text(&found.f_fstypename)).into_owned();
    let has = |flag| found.f_flags & flag != 0;
    Mount {
        point: PathBuf::from(OsString::from_vec(text(&found.f_mntonname))),
        source: PathBuf::from("/"),
        is_read_only: has(flag::MNT_RDONLY),
        is_read_only_everywhere: false,
        no_exec: has(flag::MNT_NOEXEC),
        no_devices: has(flag::MNT_NODEV),
        no_setuid: has(flag::MNT_NOSUID),
        follows_no_links: false,
        maps_ids: false,
        ignores_owners: has(flag::MNT_IGNORE_OWNERSHIP),
        fuse: None,
        enforcement: match kind.as_str() {
            "apfs" | "hfs" | "devfs" | "msdos" | "exfat" | "tmpfs" | "udf" | "cd9660" | "ntfs" => {
                Enforcement::Kernel
            }
            "nfs" | "smbfs" | "afpfs" | "webdav" | "cifs" | "ftp" => Enforcement::Server,
            _ => Enforcement::Own,
        },
        kind,
    }
}

#[expect(
    unsafe_code,
    reason = "the access control list of macOS is only reachable through its C library"
)]
mod list {
    use super::{AccessList, OsStrExt, Path, parse_extended};
    use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
    use std::ptr;

    /// `ACL_TYPE_EXTENDED` in `sys/acl.h`, the only type macOS supports.
    const EXTENDED: c_uint = 0x100;

    unsafe extern "C" {
        fn acl_get_link_np(path: *const c_char, kind: c_uint) -> *mut c_void;
        fn acl_to_text(list: *mut c_void, length: *mut isize) -> *mut c_char;
        fn acl_free(object: *mut c_void) -> c_int;
    }

    /// An object that `acl_free` has to release.
    struct Owned(*mut c_void);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a function that hands over an object
            // for `acl_free`, is not null, and is released only here.
            unsafe { acl_free(self.0) };
        }
    }

    /// The list of a file that is there.
    pub(super) fn read(path: &Path) -> AccessList {
        let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
            return AccessList::Unreadable;
        };
        // SAFETY: the path is a string that ends in a null byte and outlives the
        // call.
        let list = unsafe { acl_get_link_np(path.as_ptr(), EXTENDED) };
        if list.is_null() {
            let error = std::io::Error::last_os_error();
            return match rustix::io::Errno::from_io_error(&error) {
                Some(rustix::io::Errno::NOENT) => AccessList::None,
                Some(rustix::io::Errno::NOTSUP) => AccessList::Unsupported,
                _ => AccessList::Unreadable,
            };
        }
        let list = Owned(list);
        // SAFETY: `list` is a valid list, and a null length means that the length
        // is not wanted.
        let text = unsafe { acl_to_text(list.0, ptr::null_mut()) };
        if text.is_null() {
            return AccessList::Unreadable;
        }
        let text = Owned(text.cast());
        // SAFETY: the function returned a string that ends in a null byte, which
        // lives until `text` is dropped after the parsing.
        let text = unsafe { CStr::from_ptr(text.0.cast()) };
        parse_extended(&text.to_string_lossy()).map_or(AccessList::Unreadable, AccessList::Extended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_what_the_privacy_protection_covers() {
        for (path, expected) in [
            ("/Users/ann/Desktop", true),
            ("/Users/ann/Documents/a/b", true),
            ("/System/Volumes/Data/Users/ann/Library/Mail/V10", true),
            ("/Library/Application Support/com.apple.TCC/TCC.db", true),
            ("/Users/ann/Projects/Documents", false),
            ("/Users/ann", false),
            ("/Library/Fonts", false),
            ("/tmp", false),
            ("/", false),
        ] {
            assert_eq!(is_private(Path::new(path)), expected, "{path}");
        }
    }
}
