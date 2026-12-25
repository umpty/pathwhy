//! Lists and flags of macOS.

use std::path::Path;
use std::process::Command;

use crate::random::Random;

/// The kernel refuses a script as the interpreter of a script, and the C library
/// then gives the file to a shell.
pub(crate) const NESTS_SCRIPTS: bool = false;

/// The name of a program next to the trees. As an interpreter it reads the script,
/// and alone it does nothing.
pub(crate) const SAMPLE: &str = "sample";

/// Made here, because macOS stops the copy of a program of its own.
pub(crate) fn make_sample(directory: &Path) {
    const SOURCE: &str = "#include <fcntl.h>\n\
        int main(int count, char **names) {\n\
        return count > 1 && open(names[1], O_RDONLY) < 0;\n}\n";
    let source = directory.join("sample.c");
    std::fs::write(&source, SOURCE).expect("there is space");
    let status = Command::new("cc")
        .arg("-o")
        .arg(directory.join(SAMPLE))
        .arg(&source)
        .status()
        .expect("there is a C compiler");
    assert!(status.success(), "the sample does not compile");
}

pub(crate) const CAN_MOUNT: bool = false;

/// `root`, `daemon`, `_lp` and `_www`, which every macOS has.
pub(crate) fn users() -> Vec<u32> {
    vec![0, 1, 26, 70]
}

/// `wheel`, `daemon`, `everyone`, `staff`, `_lp` and `_www`.
pub(crate) fn groups() -> Vec<u32> {
    vec![0, 1, 12, 20, 26, 70]
}

#[derive(Debug, Clone, Default)]
pub(crate) struct List(Vec<String>);

impl List {
    pub(crate) fn random(random: &mut Random, is_directory: bool) -> Self {
        const HOLDERS: [&str; 8] = [
            "user:daemon",
            "user:_lp",
            "user:_www",
            "user:root",
            "group:everyone",
            "group:_www",
            "group:staff",
            "group:daemon",
        ];
        const FOR_FILES: [&str; 6] = ["read", "write", "execute", "append", "delete", "readattr"];
        const FOR_DIRECTORIES: [&str; 7] = [
            "list",
            "add_file",
            "search",
            "add_subdirectory",
            "delete",
            "delete_child",
            "only_inherit,file_inherit",
        ];
        let words: &[&str] = if is_directory {
            &FOR_DIRECTORIES
        } else {
            &FOR_FILES
        };
        let entry = |random: &mut Random| {
            let verb = random.pick(&["allow", "allow", "deny"]);
            let rights: Vec<&str> = words.iter().copied().filter(|_| random.one_in(3)).collect();
            let rights = if rights.is_empty() || rights == ["only_inherit,file_inherit"] {
                "delete".to_owned()
            } else {
                rights.join(",")
            };
            format!("{} {verb} {rights}", random.pick(&HOLDERS))
        };
        Self((0..=random.below(3)).map(|_| entry(random)).collect())
    }

    /// Whether the group bits of the mode are its mask, which is so on Linux only.
    pub(crate) const HAS_MASK: bool = false;

    /// In this order, which is not always the one that `chmod +a` would give.
    pub(crate) fn apply(&self, path: &Path, _: u32) {
        for (place, entry) in self.0.iter().enumerate() {
            run("chmod", &["+a#", &place.to_string(), entry], path);
        }
    }
}

pub(crate) fn clear_list(path: &Path) {
    run("chmod", &["-N"], path);
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Flags(Option<&'static str>);

impl Flags {
    pub(crate) fn random(random: &mut Random) -> Self {
        Self(Some(random.pick(&["uchg", "uappnd", "schg", "sappnd"])))
    }
}

pub(crate) fn set_flags(path: &Path, flags: Flags) {
    run("chflags", &["-h", flags.0.unwrap_or("0")], path);
}

#[derive(Debug, Clone)]
pub(crate) struct Options;

impl Options {
    pub(crate) fn random(_: &mut Random) -> Self {
        Self
    }
}

pub(crate) fn make_pipe(path: &Path) {
    run("mkfifo", &[], path);
}

/// Another name for `/dev/null`.
pub(crate) fn make_null(path: &Path) {
    let status = Command::new("mknod")
        .arg(path)
        .args(["c", "3", "2"])
        .status()
        .expect("every macOS has it");
    assert!(status.success(), "mknod {}", path.display());
}

pub(crate) fn mount(_: &Path) {}

pub(crate) fn restrict(_: &Path, _: &Options) {}

pub(crate) fn free(_: &Path) {}

pub(crate) fn unmount(_: &Path) {}

fn run(program: &str, arguments: &[&str], path: &Path) {
    let status = Command::new(program)
        .args(arguments)
        .arg(path)
        .status()
        .expect("every macOS has it");
    assert!(
        status.success(),
        "{program} {arguments:?} {}",
        path.display()
    );
}
