//! A tree of files with random permissions, and what is done to it.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, chown, lchown, symlink};
use std::path::{Path, PathBuf};

use crate::random::Random;
use crate::system;
use crate::worker::{Task, Worker};

/// The name of the program that is tested, next to the trees.
pub(crate) const PROGRAM: &str = "pathwhy";
const DIRECTORIES: usize = 9;
const FILES: usize = 9;
const LINKS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Directory,
    Program,
    /// Run by this interpreter.
    Script(PathBuf),
    Link(PathBuf),
    Pipe,
    Null,
}

#[derive(Debug, Clone)]
struct Item {
    path: PathBuf,
    kind: Kind,
    mode: u32,
    uid: u32,
    gid: u32,
    list: system::List,
    has_list: bool,
    flags: system::Flags,
}

pub(crate) struct Tree {
    root: PathBuf,
    items: Vec<Item>,
    mounts: Vec<(PathBuf, system::Options)>,
}

/// Lets every user reach what is made in the directory.
pub(crate) fn open_to_everybody(directory: &Path) {
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).expect("root may do that");
}

impl Tree {
    pub(crate) fn make(root: &Path, random: &mut Random) -> Self {
        let mut directories = vec![root.to_owned()];
        let mut items = vec![Item {
            path: root.to_owned(),
            kind: Kind::Directory,
            mode: 0o755,
            uid: 0,
            gid: 0,
            list: system::List::default(),
            has_list: false,
            flags: system::Flags::default(),
        }];
        for number in 0..DIRECTORIES {
            let path = random.pick(&directories).join(format!("d{number}"));
            directories.push(path.clone());
            items.push(Item::random(path, Kind::Directory, random));
        }
        for number in 0..FILES {
            let path = random.pick(&directories).join(format!("f{number}"));
            let kind = match random.below(12) {
                0 => Kind::Pipe,
                1 => Kind::Null,
                2 | 3 => Kind::Script("/bin/sh".into()),
                4 => {
                    let programs: Vec<&Item> = items
                        .iter()
                        .filter(|item| system::NESTS_SCRIPTS || item.kind == Kind::Program)
                        .collect();
                    match programs[..] {
                        [] => Kind::Program,
                        _ => Kind::Script(programs[random.below(programs.len())].path.clone()),
                    }
                }
                _ => Kind::Program,
            };
            items.push(Item::random(path, kind, random));
        }
        for number in 0..LINKS {
            let path = random.pick(&directories).join(format!("l{number}"));
            let target = items[random.below(items.len())].path.clone();
            let target = match random.below(6) {
                0 => PathBuf::from("gone"),
                1 => "../".into(),
                2 | 3 => relative(&path, &target),
                _ => target,
            };
            items.push(Item::random(path, Kind::Link(target), random));
        }
        let mut mounts = Vec::new();
        while system::CAN_MOUNT && random.one_in(2) && mounts.len() < 3 {
            let path = random.pick(&directories);
            if path != root && !mounts.iter().any(|(known, _)| *known == path) {
                mounts.push((path, system::Options::random(random)));
            }
        }
        // One that is mounted later on a directory above would hide it.
        mounts.sort_by_key(|(path, _)| path.components().count());
        let tree = Self {
            root: root.to_owned(),
            items,
            mounts,
        };
        for item in &tree.items {
            item.make(&tree.sample());
        }
        tree.mount();
        // Directories last, so that nothing stops the rest from being made.
        for item in tree.items.iter().rev() {
            item.protect();
        }
        tree.restrict();
        tree
    }

    fn mount(&self) {
        for (path, _) in &self.mounts {
            system::mount(path);
        }
    }

    fn restrict(&self) {
        for (path, options) in &self.mounts {
            system::restrict(path, options);
        }
    }

    fn free(&self) {
        for (path, _) in &self.mounts {
            system::free(path);
        }
    }

    /// The program that is copied into the trees.
    fn sample(&self) -> PathBuf {
        self.root.with_file_name(system::SAMPLE)
    }

    pub(crate) fn program(&self) -> PathBuf {
        self.root.with_file_name(PROGRAM)
    }

    pub(crate) fn paths(&self) -> Vec<PathBuf> {
        self.items
            .iter()
            .filter(|item| !matches!(item.kind, Kind::Link(_)))
            .map(|item| item.path.clone())
            .collect()
    }

    /// Whether the entries of the list do not count, because the group bits of the
    /// mode are all zero.
    pub(crate) fn has_empty_mask(&self, path: &Path) -> bool {
        system::List::HAS_MASK
            && self
                .items
                .iter()
                .any(|item| path.starts_with(&item.path) && item.has_list && item.mode & 0o070 == 0)
    }

    /// A path to something in the tree, often on a detour.
    pub(crate) fn random_path(&self, random: &mut Random, is_new: bool) -> PathBuf {
        let mut path = self.items[random.below(self.items.len())].path.clone();
        let links: Vec<&Item> = self
            .items
            .iter()
            .filter(|item| matches!(item.kind, Kind::Link(_)))
            .collect();
        if random.one_in(4) {
            path.clone_from(&links[random.below(links.len())].path);
        }
        if random.one_in(6) {
            let name = path.file_name().map_or_default(ToOwned::to_owned);
            path.push("..");
            path.push(name);
        }
        if is_new && !random.one_in(6) {
            path.push("new");
        } else if random.one_in(8) {
            let more = random.pick(&["gone", "f1", "d1", ".", "..", "l1/f1"]);
            path.push(more);
        }
        if random.one_in(8) {
            path.push("");
        }
        if cfg!(target_os = "macos") && (walks_through_a_file(&path) || ends_in_two_links(&path)) {
            return self.random_path(random, is_new);
        }
        path
    }

    /// Lets the worker really do it, and puts everything back.
    pub(crate) fn attempt(&self, worker: &mut Worker, action: &str, path: &Path) -> String {
        let real = path.canonicalize();
        let is_directory = real.as_ref().is_ok_and(|path| path.is_dir());
        match action {
            "read" => worker.run(Task::Read, path),
            "execute" if is_directory => worker.run(Task::Enter, path),
            "execute" => worker.run(Task::Execute, path),
            "write" if is_directory => self.attempt_creation(worker, &path.join("probe"), false),
            "write" => worker.run(Task::Write, path),
            "create" => self.attempt_creation(worker, path, ends_in_slash(path)),
            "delete" => self.attempt_deletion(worker, path),
            other => panic!("unknown action {other}"),
        }
    }

    fn attempt_creation(&self, worker: &mut Worker, path: &Path, is_directory: bool) -> String {
        let task = if is_directory {
            Task::MakeDirectory
        } else {
            Task::MakeFile
        };
        let answer = worker.run(task, path);
        if answer == "done" {
            self.free();
            let made = path.canonicalize().expect("it was just made");
            let parent = self.item(made.parent().expect("it is in a directory"));
            if let Some(parent) = parent {
                system::set_flags(&parent.path, system::Flags::default());
            }
            if is_directory {
                fs::remove_dir(&made).expect("root may do that");
            } else {
                fs::remove_file(&made).expect("root may do that");
            }
            if let Some(parent) = parent {
                system::set_flags(&parent.path, parent.flags);
            }
            self.restrict();
        }
        answer
    }

    fn attempt_deletion(&self, worker: &mut Worker, path: &Path) -> String {
        // The name itself is not followed, except on macOS before a slash.
        let (parent, name) = split(path);
        let place = if cfg!(target_os = "macos") && ends_in_slash(path) {
            path.canonicalize()
        } else {
            parent.canonicalize().map(|parent| parent.join(name))
        };
        let item = place.ok().and_then(|place| self.item(&place));
        let is_directory = item.is_some_and(|item| item.kind == Kind::Directory)
            || matches!(name.as_bytes(), b"." | b"..");
        let task = if is_directory {
            Task::RemoveDirectory
        } else {
            Task::Unlink
        };
        let answer = worker.run(task, path);
        if answer == "done" {
            let Some(item) = item else {
                panic!("{} was deleted and is not in the tree", path.display());
            };
            self.free();
            let parent = item.path.parent().and_then(|parent| self.item(parent));
            if let Some(parent) = parent {
                // What is made in it would inherit from its list.
                system::set_flags(&parent.path, system::Flags::default());
                system::clear_list(&parent.path);
            }
            item.make(&self.sample());
            item.protect();
            if let Some(parent) = parent {
                parent.protect();
            }
            self.restrict();
        }
        answer
    }

    fn item(&self, path: &Path) -> Option<&Item> {
        self.items.iter().find(|item| item.path == path)
    }

    /// Gives every file the permissions it had at first.
    pub(crate) fn restore(&self) {
        self.free();
        for item in self.items.iter().rev() {
            item.protect();
        }
        self.restrict();
    }

    pub(crate) fn remove(self) {
        self.free();
        for item in &self.items {
            system::set_flags(&item.path, system::Flags::default());
        }
        for (path, _) in self.mounts.iter().rev() {
            system::unmount(path);
        }
        fs::remove_dir_all(&self.root).expect("root may do that");
    }
}

/// Whether a slash follows something that is no directory. Whether macOS refuses
/// that depends on what its name cache holds at the moment.
fn walks_through_a_file(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    let slashes = (1..bytes.len()).filter(|place| bytes[*place] == b'/');
    slashes
        .map(|end| Path::new(OsStr::from_bytes(&bytes[..end])))
        .any(|before| before.metadata().is_ok_and(|found| !found.is_dir()))
}

/// Whether a slash follows a link to a link. macOS 26 and 27 differ there.
fn ends_in_two_links(path: &Path) -> bool {
    let (parent, name) = split(path);
    let target = parent.join(name).read_link();
    ends_in_slash(path) && target.is_ok_and(|target| parent.join(target).is_symlink())
}

fn ends_in_slash(path: &Path) -> bool {
    path.as_os_str().as_bytes().ends_with(b"/")
}

/// The directory and the last name, exactly as written.
fn split(path: &Path) -> (PathBuf, &OsStr) {
    let bytes = path.as_os_str().as_bytes();
    let bytes = bytes.strip_suffix(b"/").unwrap_or(bytes);
    let start = bytes
        .iter()
        .rposition(|byte| *byte == b'/')
        .map_or(0, |slash| slash + 1);
    let (parent, name) = bytes.split_at(start);
    (OsStr::from_bytes(parent).into(), OsStr::from_bytes(name))
}

/// The way from the directory of `from` to `to`.
fn relative(from: &Path, to: &Path) -> PathBuf {
    let start = from.parent().expect("it is in a directory");
    let shared = start
        .components()
        .zip(to.components())
        .take_while(|(one, other)| one == other)
        .count();
    let up = start.components().count() - shared;
    let mut path: PathBuf = std::iter::repeat_n("..", up).collect();
    path.extend(to.components().skip(shared));
    if path.as_os_str().is_empty() {
        path.push(".");
    }
    path
}

impl Item {
    fn random(path: PathBuf, kind: Kind, random: &mut Random) -> Self {
        let users = system::users();
        let groups = system::groups();
        let mut mode = random.perm() << 6 | random.perm() << 3 | random.perm();
        if kind == Kind::Directory && random.one_in(4) {
            mode |= 0o1000;
            if random.one_in(2) {
                mode |= 0o777;
            }
        }
        let has_list = random.one_in(2) && matches!(kind, Kind::Directory | Kind::Program);
        let list = if has_list {
            system::List::random(random, kind == Kind::Directory)
        } else {
            system::List::default()
        };
        let has_flags = random.one_in(10) && matches!(kind, Kind::Directory | Kind::Program);
        Self {
            path,
            kind,
            mode,
            uid: random.pick(&users),
            gid: random.pick(&groups),
            list,
            has_list,
            flags: if has_flags {
                system::Flags::random(random)
            } else {
                system::Flags::default()
            },
        }
    }

    fn make(&self, program: &Path) {
        let path = &self.path;
        match &self.kind {
            Kind::Directory => fs::create_dir(path).expect("root may do that"),
            Kind::Program => {
                fs::copy(program, path).expect("root may do that");
            }
            Kind::Script(interpreter) => {
                let mut file = File::create(path).expect("root may do that");
                writeln!(file, "#!{}\nexit 0", interpreter.display()).expect("there is space");
            }
            Kind::Link(target) => symlink(target, path).expect("root may do that"),
            Kind::Pipe => system::make_pipe(path),
            Kind::Null => system::make_null(path),
        }
    }

    fn protect(&self) {
        let path = &self.path;
        if let Kind::Link(_) = self.kind {
            lchown(path, Some(self.uid), Some(self.gid)).expect("root may do that");
            return;
        }
        system::set_flags(path, system::Flags::default());
        if matches!(self.kind, Kind::Directory | Kind::Program | Kind::Script(_)) {
            system::clear_list(path);
        }
        chown(path, Some(self.uid), Some(self.gid)).expect("root may do that");
        fs::set_permissions(path, fs::Permissions::from_mode(self.mode)).expect("root may do that");
        self.list.apply(path, self.mode);
        system::set_flags(path, self.flags);
    }
}
