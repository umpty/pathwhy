//! Runs the program the way a user does, on files of the user who runs the tests.

mod access;
mod output;
mod usage;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

/// A directory of its own, under the path that the kernel knows it by.
pub(crate) struct Place {
    directory: tempfile::TempDir,
    pub(crate) path: PathBuf,
}

impl Place {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().expect("there is space");
        let path = directory.path().canonicalize().expect("it was just made");
        Self { directory, path }
    }

    pub(crate) fn file(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, "").expect("there is space");
        set_mode(&path, mode);
        path
    }

    pub(crate) fn directory(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.path.join(name);
        fs::create_dir(&path).expect("there is space");
        set_mode(&path, mode);
        path
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // A closed directory could not be removed.
        let _ = Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(self.directory.path())
            .stderr(Stdio::null())
            .status();
    }
}

pub(crate) fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("the file is ours");
}

pub(crate) fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pathwhy"))
}

pub(crate) fn run<I: AsRef<OsStr>>(arguments: impl IntoIterator<Item = I>) -> Output {
    command()
        .args(arguments)
        .output()
        .expect("the program runs")
}

pub(crate) fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("the output is text")
}

/// The object that the program writes about one path.
pub(crate) fn json(action: &str, path: &Path, options: &[&str]) -> Value {
    let output = command()
        .args([action, "--json"])
        .args(options)
        .arg(path)
        .output()
        .expect("the program runs");
    serde_json::from_slice(&output.stdout).expect("the output is one object")
}

pub(crate) fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}
