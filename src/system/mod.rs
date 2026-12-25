//! The real files of the machine.

#[cfg(target_os = "linux")]
mod identity;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

pub mod mounts;
pub mod process;

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Access, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::judge::Unseen;
use crate::node::Kind;
use crate::rule::{Code, Doubt, Use};

#[cfg(target_os = "linux")]
pub use linux::System;
#[cfg(target_os = "macos")]
pub use macos::System;

/// What counts for every path, by the identity that is asked about.
#[derive(Debug, Default)]
pub struct Surroundings {
    pub doubts: Vec<Doubt>,
    pub notes: Vec<crate::judge::Note>,
}

/// Why the identity or the system cannot be examined.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("there is no process {0}")]
    NoProcess(u32),
    #[error(
        "cannot look into process {pid}: {source}. It takes root, and in a container also CAP_SYS_PTRACE"
    )]
    Process { pid: u32, source: io::Error },
    #[error("cannot read {}: {source}", .path.display())]
    Read { path: PathBuf, source: io::Error },
}

fn unseen(path: &Path, error: Errno) -> Unseen {
    match error {
        Errno::NAMETOOLONG if is_deep(path) => Unseen::TooDeep,
        Errno::NAMETOOLONG => Unseen::TooLong,
        Errno::NOENT => Unseen::Missing,
        Errno::ACCESS | Errno::PERM => Unseen::Hidden,
        error => Unseen::Failed(io::Error::from(error).to_string()),
    }
}

/// Whether the whole path is too long to be looked up at once, whatever its last
/// name is.
fn is_deep(path: &Path) -> bool {
    const LONGEST: usize = if cfg!(target_os = "macos") {
        1024
    } else {
        4096
    };
    const LONGEST_NAME: usize = 255;
    let name = path.file_name().map_or(0, OsStr::len);
    path.as_os_str().len() >= LONGEST && name <= LONGEST_NAME
}

fn kind(kind: FileType) -> Kind {
    match kind {
        FileType::Directory => Kind::Directory,
        FileType::Symlink => Kind::Link,
        FileType::BlockDevice => Kind::BlockDevice,
        FileType::CharacterDevice => Kind::CharacterDevice,
        FileType::Fifo => Kind::Pipe,
        FileType::Socket => Kind::Socket,
        FileType::RegularFile | FileType::Unknown => Kind::File,
    }
}

fn target(path: &Path) -> Result<PathBuf, Unseen> {
    let target = rustix::fs::readlink(path, Vec::new()).map_err(|error| unseen(path, error))?;
    Ok(OsString::from_vec(target.into_bytes()).into())
}

/// Opens for reading without a trace where the system allows that, and never
/// waits for the other end of a pipe that took the place of the file.
fn open(path: &Path, more: OFlags) -> Result<File, Unseen> {
    let flags =
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY;
    #[cfg(target_os = "linux")]
    if let Ok(file) = rustix::fs::open(path, flags | more | OFlags::NOATIME, Mode::empty()) {
        return Ok(file.into());
    }
    let file =
        rustix::fs::open(path, flags | more, Mode::empty()).map_err(|error| unseen(path, error))?;
    Ok(file.into())
}

fn is_empty(path: &Path) -> Result<bool, Unseen> {
    let directory = open(path, OFlags::DIRECTORY)?;
    for entry in Dir::read_from(&directory).map_err(|error| unseen(path, error))? {
        let entry = entry.map_err(|error| unseen(path, error))?;
        if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The text of a file that somebody else may have put there: only a regular file,
/// and only up to a size that no list of accounts has.
pub(crate) fn read_foreign(path: &Path) -> Option<String> {
    const LONGEST: u64 = 16 * 1024 * 1024;
    let file = open(path, OFlags::empty()).ok()?;
    let found = file.metadata().ok()?;
    if !found.is_file() || found.len() > LONGEST {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(LONGEST).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn read(path: &Path, from: u64, length: usize) -> Result<Vec<u8>, Unseen> {
    let mut file = open(path, OFlags::empty())?;
    let failed = |error: io::Error| Unseen::Failed(error.to_string());
    file.seek(io::SeekFrom::Start(from)).map_err(failed)?;
    let mut bytes = Vec::new();
    file.take(length as u64)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    Ok(bytes)
}

/// The answer of the kernel to `access`, for the identity that files are opened
/// with. The path starts at the open directory.
fn ask_kernel(root: impl AsFd, path: &Path, access: Access) -> Option<Result<(), Code>> {
    match rustix::fs::accessat(root, path, access, AtFlags::EACCESS) {
        Ok(()) => Some(Ok(())),
        Err(Errno::ACCESS) => Some(Err(Code::EACCES)),
        Err(Errno::PERM) => Some(Err(Code::EPERM)),
        Err(Errno::ROFS) => Some(Err(Code::EROFS)),
        Err(_) => None,
    }
}

fn access_for(purpose: Use) -> Access {
    match purpose {
        Use::Enter | Use::Execute => Access::EXEC_OK,
        Use::Read => Access::READ_OK,
        Use::Write => Access::WRITE_OK,
        Use::AddFile | Use::AddDirectory | Use::Remove => Access::WRITE_OK | Access::EXEC_OK,
    }
}
