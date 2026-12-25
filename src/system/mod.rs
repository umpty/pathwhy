//! The real files of the machine.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

pub mod mounts;
pub mod process;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Access, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::judge::Unseen;
use crate::node::Kind;
use crate::rule::{Doubt, Use};
use crate::script::BEGINNING;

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

fn unseen(error: Errno) -> Unseen {
    match error {
        Errno::NOENT => Unseen::Missing,
        Errno::NAMETOOLONG => Unseen::TooLong,
        Errno::ACCESS | Errno::PERM => Unseen::Hidden,
        error => Unseen::Failed(io::Error::from(error).to_string()),
    }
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
    let target = rustix::fs::readlink(path, Vec::new()).map_err(unseen)?;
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
    let file = rustix::fs::open(path, flags | more, Mode::empty()).map_err(unseen)?;
    Ok(file.into())
}

fn is_empty(path: &Path) -> Result<bool, Unseen> {
    let directory = open(path, OFlags::DIRECTORY)?;
    for entry in Dir::read_from(&directory).map_err(unseen)? {
        let entry = entry.map_err(unseen)?;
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

fn beginning(path: &Path) -> Result<Vec<u8>, Unseen> {
    let file = open(path, OFlags::empty())?;
    let mut beginning = Vec::new();
    file.take(BEGINNING as u64)
        .read_to_end(&mut beginning)
        .map_err(|error| Unseen::Failed(error.to_string()))?;
    Ok(beginning)
}

/// Asks the kernel with the identity that files are opened with.
fn kernel_allows(path: &Path, access: Access) -> Option<bool> {
    match rustix::fs::accessat(rustix::fs::CWD, path, access, AtFlags::EACCESS) {
        Ok(()) => Some(true),
        Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => Some(false),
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
