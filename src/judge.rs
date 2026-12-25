//! Walks a path the way the kernel does and applies its rules on the way.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::node::{Enforcement, Kind, Mount, Node};
use crate::perm::Perm;
use crate::rule::{Answer, Basis, Code, Doubt, Rule, Use};
use crate::rules::{linux, macos};
use crate::script;
use crate::subject::{Capability, Origin, Subject};

/// What somebody wants to do with a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Read a file, or list a directory.
    Read,
    /// Write to a file that exists, or make entries in a directory.
    Write,
    /// Execute a file, or enter a directory.
    Execute,
    /// Make a file, or a directory when the path ends in a slash.
    Create,
    /// Remove a file, a link or an empty directory.
    Delete,
}

impl Action {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
            Self::Create => "create",
            Self::Delete => "delete",
        }
    }
}

/// Whose rules apply, with the settings of the system that change them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux {
        /// `fs.protected_symlinks`.
        protects_links: bool,
        /// `fs.protected_regular` and `fs.protected_fifos`.
        protects_files: u8,
        protects_pipes: u8,
    },
    MacOs,
}

impl Platform {
    /// How many links one path may pass.
    const fn most_links(self) -> usize {
        match self {
            Self::Linux { .. } => 40,
            Self::MacOs => 32,
        }
    }

    /// How many times the interpreter of a script may be a script, and one.
    const fn most_interpreters(self) -> usize {
        match self {
            Self::Linux { .. } => 5,
            Self::MacOs => 1,
        }
    }

    /// The length a path stays under.
    const fn longest_path(self) -> usize {
        match self {
            Self::Linux { .. } => 4096,
            Self::MacOs => 1024,
        }
    }
}

/// Why there is nothing to see at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unseen {
    Missing,
    TooLong,
    /// The caller may not look.
    Hidden,
    /// Only the user who mounted it may look.
    Private(Rc<Mount>),
    Failed(String),
}

/// The files that the walk looks at. Paths are absolute and hold no link and no
/// `..`, so none of these follows a link.
pub trait World {
    fn platform(&self) -> Platform;
    fn look(&self, path: &Path) -> Result<Node, Unseen>;
    /// Where a link points to.
    fn target(&self, path: &Path) -> Result<PathBuf, Unseen>;
    fn is_empty(&self, directory: &Path) -> Result<bool, Unseen>;
    /// The first bytes of a file, enough for the line that names an interpreter.
    fn beginning(&self, file: &Path) -> Result<Vec<u8>, Unseen>;
    /// What the kernel answers when the caller asks for itself, where that is a
    /// full answer to the question.
    fn kernel_allows(&self, path: &Path, purpose: Use) -> Option<bool>;
    /// Where the paths start, when that is not the root of the caller.
    fn root(&self) -> Option<&Path> {
        None
    }
    /// What else has a say about the file that is asked about.
    fn doubt_about(&self, _path: &Path, _node: &Node) -> Option<Doubt> {
        None
    }
}

/// One check on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub path: PathBuf,
    pub node: Node,
    pub purpose: Use,
    pub answer: Answer,
}

/// A rule that refuses, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocker {
    pub path: PathBuf,
    /// What is there, unless nothing is.
    pub node: Option<Node>,
    pub rule: Rule,
    pub code: Code,
}

/// Something that does not change the answer and is good to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// The file is a script that this program runs.
    Interpreter { script: PathBuf, program: PathBuf },
    /// `fs.protected_regular` or `fs.protected_fifos` refuses to open the file in
    /// a way that would make it when it is missing.
    ProtectedFile {
        path: PathBuf,
        setting: &'static str,
    },
    /// The kernel was asked and says yes, which settles what was in doubt.
    KernelAgrees,
    /// A program with an `AppArmor` profile can be refused more.
    Profiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied,
    /// No rule refuses, and something could not be judged.
    Unknown,
}

impl Verdict {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Unknown => "unknown",
        }
    }
}

/// The answer to one question.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Judgement {
    pub steps: Vec<Step>,
    /// Every rule that refuses, in the order the kernel meets them. The first one
    /// decides. The later ones would refuse next.
    pub blockers: Vec<Blocker>,
    pub doubts: Vec<Doubt>,
    pub notes: Vec<Note>,
    /// What is to be deleted, when it is there.
    pub entry: Option<(PathBuf, Node)>,
}

impl Judgement {
    pub fn verdict(&self) -> Verdict {
        if !self.blockers.is_empty() {
            Verdict::Denied
        } else if self.doubts.is_empty() {
            Verdict::Allowed
        } else {
            Verdict::Unknown
        }
    }
}

/// Answers whether the subject may do this with an absolute path. `doubts` are
/// those about the whole system.
pub fn judge(
    world: &impl World,
    subject: &Subject,
    action: Action,
    path: &Path,
    doubts: &[Doubt],
) -> Judgement {
    let mut walk = Walk {
        world,
        subject,
        platform: world.platform(),
        judgement: Judgement::default(),
        links: 0,
        went_behind: false,
    };
    let asked = walk.run(action, path);
    let mut judgement = walk.judgement;
    if judgement.blockers.is_empty() {
        if let Some((path, node, _)) = &asked {
            judgement.doubts.extend(world.doubt_about(path, node));
        }
        judgement.doubts.extend_from_slice(doubts);
        if subject.origin == Origin::Caller
            && let Some((place, node, purpose)) = asked
        {
            compare_with_kernel(world, &mut judgement, place, node, purpose);
        }
    }
    judgement
}

/// Lets the kernel answer for the caller. It knows what cannot be judged from
/// outside, though not which rule decides.
fn compare_with_kernel(
    world: &impl World,
    judgement: &mut Judgement,
    path: PathBuf,
    node: Node,
    purpose: Use,
) {
    match world.kernel_allows(&path, purpose) {
        Some(true) if !matches!(purpose, Use::AddFile | Use::AddDirectory | Use::Remove) => {
            let before = judgement.doubts.len();
            judgement.doubts.retain(|doubt| !is_settled(doubt));
            if judgement.doubts.len() < before {
                judgement.notes.push(Note::KernelAgrees);
            }
        }
        Some(false) => judgement.blockers.push(Blocker {
            path,
            node: Some(node),
            rule: Rule::Unexplained,
            code: Code::EACCES,
        }),
        Some(true) | None => {}
    }
}

/// Whether the answer of the kernel to `access` covers this. `AppArmor` and the
/// privacy protection of macOS decide only when a file is opened.
fn is_settled(doubt: &Doubt) -> bool {
    match doubt {
        Doubt::SecurityModule { name, .. } => *name != "AppArmor",
        Doubt::FileSystem(mount) => mount.enforcement == Enforcement::Server,
        Doubt::UserNamespace(_) | Doubt::AccessList(_) => true,
        _ => false,
    }
}

type Place = (PathBuf, Node);

/// What the last name of a path is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// It is the file that is asked about.
    File,
    /// It is the directory that holds that file.
    Parent,
}

struct Walk<'a, W> {
    world: &'a W,
    subject: &'a Subject,
    platform: Platform,
    judgement: Judgement,
    links: usize,
    /// Whether the name to make or remove was a link with a slash after it.
    went_behind: bool,
}

impl<W: World> Walk<'_, W> {
    /// Returns the last check, for the kernel to repeat.
    fn run(&mut self, action: Action, path: &Path) -> Option<(PathBuf, Node, Use)> {
        if path.as_os_str().len() >= self.platform.longest_path() {
            self.block(path, None, Rule::TooLong, Code::ENAMETOOLONG);
            return None;
        }
        match action {
            Action::Read => {
                let (path, node) = self.resolve(path, Ending::File)?;
                self.read(&path, &node);
                Some((path, node, Use::Read))
            }
            Action::Write => {
                let found = self.resolve(path, Ending::File);
                // The names of new files come after every link, so for a directory
                // none is the last. What cannot be seen may be one.
                let may_be_directory = match &found {
                    Some((_, node)) => node.is_directory(),
                    None => !self.judgement.doubts.is_empty(),
                };
                if may_be_directory {
                    self.judgement
                        .blockers
                        .retain(|blocker| !matches!(blocker.rule, Rule::ProtectedLink { .. }));
                }
                let (path, node) = found?;
                if node.is_directory() {
                    self.permit(&path, &node, Use::Enter);
                    self.add(&path, &node, Use::AddFile);
                    Some((path, node, Use::AddFile))
                } else {
                    self.write(&path, &node);
                    self.note_protection(&path, &node);
                    Some((path, node, Use::Write))
                }
            }
            Action::Execute => {
                let given = path;
                let (path, node) = self.resolve(given, Ending::File)?;
                if node.is_directory() {
                    self.permit(&path, &node, Use::Enter);
                    Some((path, node, Use::Enter))
                } else {
                    self.execute(given, &path, &node, self.platform.most_interpreters());
                    Some((path, node, Use::Execute))
                }
            }
            Action::Create => self.create(path),
            Action::Delete => self.delete(path),
        }
    }

    fn block(&mut self, path: &Path, node: Option<&Node>, rule: Rule, code: Code) {
        let blocker = Blocker {
            path: path.to_owned(),
            node: node.cloned(),
            rule,
            code,
        };
        if !self.judgement.blockers.contains(&blocker) {
            self.judgement.blockers.push(blocker);
        }
    }

    fn doubt(&mut self, doubt: Doubt) {
        if !self.judgement.doubts.contains(&doubt) {
            self.judgement.doubts.push(doubt);
        }
    }

    /// Finds the file a path leads to, through every link on the way. Nothing when
    /// the walk cannot go on, and then the reason is in the judgement.
    fn resolve(&mut self, path: &Path, ending: Ending) -> Option<Place> {
        let root = PathBuf::from("/");
        let mut node = self.look(&root)?;
        let mut current = root;
        let mut names = names_of(path);
        let mut must_be_directory = ends_in_slash(path);
        while let Some(name) = names.pop_front() {
            if !node.is_directory() {
                self.block(
                    &current,
                    Some(&node),
                    Rule::NotDirectory(node.kind),
                    Code::ENOTDIR,
                );
                return None;
            }
            self.permit(&current, &node, Use::Enter);
            if name == "." {
                continue;
            }
            if name == ".." {
                if current.pop() {
                    node = self.look(&current)?;
                }
                continue;
            }
            let next = current.join(&name);
            let found = self.look(&next)?;
            if found.kind != Kind::Link {
                (current, node) = (next, found);
                continue;
            }
            self.links += 1;
            if self.links > self.platform.most_links() {
                self.block(&next, Some(&found), Rule::TooManyLinks, Code::ELOOP);
                return None;
            }
            if names.is_empty() && ending == Ending::File {
                self.follow(&next, &found, &node);
            }
            let target = self.target(&next, &found)?;
            must_be_directory |= names.is_empty() && ends_in_slash(&target);
            for name in names_of(&target).into_iter().rev() {
                names.push_front(name);
            }
            if target.is_absolute() {
                current = PathBuf::from("/");
                node = self.look(&current)?;
            }
        }
        if (must_be_directory || ending == Ending::Parent) && !node.is_directory() {
            self.block(
                &current,
                Some(&node),
                Rule::NotDirectory(node.kind),
                Code::ENOTDIR,
            );
            return None;
        }
        Some((current, node))
    }

    /// Where a link points to. The links of `/proc` are not made of text: the
    /// kernel jumps to a file that differs per process.
    fn target(&mut self, path: &Path, node: &Node) -> Option<PathBuf> {
        if node.mount.kind == "proc" {
            self.doubt(Doubt::KernelLink(path.to_owned()));
            return None;
        }
        match self.world.target(path) {
            Ok(target) if target.as_os_str().is_empty() => {
                self.block(path, Some(node), Rule::Missing, Code::ENOENT);
                None
            }
            Ok(target) => Some(target),
            Err(unseen) => {
                self.unseen(path, unseen);
                None
            }
        }
    }

    fn look(&mut self, path: &Path) -> Option<Node> {
        self.world
            .look(path)
            .map_err(|unseen| self.unseen(path, unseen))
            .ok()
    }

    fn unseen(&mut self, path: &Path, unseen: Unseen) {
        match unseen {
            Unseen::Missing => self.block(path, None, Rule::Missing, Code::ENOENT),
            Unseen::TooLong => self.block(path, None, Rule::TooLong, Code::ENAMETOOLONG),
            Unseen::Hidden => self.doubt(Doubt::Hidden(path.to_owned())),
            Unseen::Private(mount) => {
                if !self.is_private(path, None, &mount) {
                    self.doubt(Doubt::Hidden(path.to_owned()));
                }
            }
            Unseen::Failed(message) => self.doubt(Doubt::Failed {
                path: path.to_owned(),
                message,
            }),
        }
    }

    /// Blocks when somebody else mounted this for nobody but themselves.
    fn is_private(&mut self, path: &Path, node: Option<&Node>, mount: &Rc<Mount>) -> bool {
        let Some(fuse) = mount.fuse else { return false };
        let is_private = !fuse.allows_others && fuse.uid != self.subject.uid;
        let is_known = self.judgement.blockers.iter().any(
            |blocker| matches!(&blocker.rule, Rule::Private { mount: known, .. } if known == mount),
        );
        if is_private && !is_known {
            let rule = Rule::Private {
                owner: fuse.uid,
                mount: Rc::clone(mount),
            };
            self.block(path, node, rule, Code::EACCES);
        }
        is_private
    }

    /// `may_follow_link` of Linux.
    fn follow(&mut self, path: &Path, link: &Node, directory: &Node) {
        const STICKY_AND_OPEN: u32 = 0o1002;
        let Platform::Linux {
            protects_links: true,
            ..
        } = self.platform
        else {
            return;
        };
        if link.uid != self.subject.uid
            && directory.mode & STICKY_AND_OPEN == STICKY_AND_OPEN
            && link.uid != directory.uid
        {
            let rule = Rule::ProtectedLink { owner: link.uid };
            self.block(path, Some(link), rule, Code::EACCES);
        }
    }

    /// Checks one use of one file, and goes on as if it were allowed.
    fn permit(&mut self, path: &Path, node: &Node, purpose: Use) {
        if self.is_private(path, Some(node), &node.mount) {
            return;
        }
        let answer = if node.mount.enforcement != Enforcement::Kernel {
            Answer::Unsure(Doubt::FileSystem(Rc::clone(&node.mount)))
        } else if self.platform == Platform::MacOs {
            macos::check(path, node, self.subject, purpose)
        } else {
            linux::check(path, node, self.subject, purpose)
        };
        self.record(path, node, purpose, answer);
    }

    fn record(&mut self, path: &Path, node: &Node, purpose: Use, answer: Answer) {
        let step = Step {
            path: path.to_owned(),
            node: node.clone(),
            purpose,
            answer,
        };
        if self.judgement.steps.contains(&step) {
            return;
        }
        match &step.answer {
            Answer::Allowed(_) => {}
            Answer::Denied(rule) => {
                let code = match (rule, self.platform) {
                    (Rule::Sticky { .. }, Platform::Linux { .. }) => Code::EPERM,
                    _ => Code::EACCES,
                };
                self.block(path, Some(node), rule.clone(), code);
            }
            Answer::Unsure(doubt) => self.doubt(doubt.clone()),
        }
        self.judgement.steps.push(step);
    }

    /// Refuses a use that a file system mounted without devices does not have.
    fn refuse_device(&mut self, path: &Path, node: &Node) {
        if node.kind.is_device() && node.mount.no_devices {
            let rule = Rule::NoDevices(Rc::clone(&node.mount));
            self.block(path, Some(node), rule, Code::EACCES);
        }
    }

    fn read(&mut self, path: &Path, node: &Node) {
        self.refuse_device(path, node);
        self.permit(path, node, Use::Read);
        if node.kind == Kind::Socket {
            self.block(path, Some(node), Rule::NotOpened, Code::ENXIO);
        }
    }

    fn write(&mut self, path: &Path, node: &Node) {
        self.refuse_device(path, node);
        let is_linux = self.platform != Platform::MacOs;
        let read_only = |this: &mut Self| {
            if node.kind.is_stored() {
                this.refuse_read_only(path, node);
            }
        };
        if is_linux && !node.mount.is_read_only_everywhere {
            // The kernel looks at the mount after the file, and at the file
            // system before it.
            self.refuse_immutable(path, node);
            self.permit(path, node, Use::Write);
            self.refuse_append_only(path, node);
            read_only(self);
        } else {
            read_only(self);
            if is_linux || node.kind.is_stored() {
                self.refuse_immutable(path, node);
                self.refuse_append_only(path, node);
            }
            self.permit(path, node, Use::Write);
        }
    }

    /// `may_create_in_sticky` of Linux, which counts only for a program that would
    /// make the file if it were missing.
    fn note_protection(&mut self, path: &Path, node: &Node) {
        let Platform::Linux {
            protects_files,
            protects_pipes,
            ..
        } = self.platform
        else {
            return;
        };
        let (level, setting) = match node.kind {
            Kind::File => (protects_files, "fs.protected_regular"),
            Kind::Pipe => (protects_pipes, "fs.protected_fifos"),
            _ => return,
        };
        let Some(Ok(directory)) = path.parent().map(|parent| self.world.look(parent)) else {
            return;
        };
        let is_open = directory.others_have().contains(Perm::W)
            || level > 1 && directory.group_has().contains(Perm::W);
        if level > 0
            && is_open
            && directory.is_sticky()
            && node.uid != directory.uid
            && node.uid != self.subject.uid
        {
            self.judgement.notes.push(Note::ProtectedFile {
                path: path.to_owned(),
                setting,
            });
        }
    }

    fn refuse_read_only(&mut self, path: &Path, node: &Node) {
        if node.mount.is_read_only || node.mount.is_read_only_everywhere {
            let rule = Rule::ReadOnly(Rc::clone(&node.mount));
            self.block(path, Some(node), rule, Code::EROFS);
        }
    }

    fn refuse_immutable(&mut self, path: &Path, node: &Node) {
        if let Some(cleared_by) = node.flags.immutable {
            let rule = Rule::Immutable { cleared_by };
            self.block(path, Some(node), rule, Code::EPERM);
        }
        if node.flags.restricted {
            self.doubt(Doubt::Integrity(path.to_owned()));
        }
    }

    fn refuse_append_only(&mut self, path: &Path, node: &Node) {
        if let Some(cleared_by) = node.flags.append_only {
            let rule = Rule::AppendOnly { cleared_by };
            self.block(path, Some(node), rule, Code::EPERM);
        }
    }

    fn execute(&mut self, given: &Path, path: &Path, node: &Node, depth: usize) {
        if node.kind != Kind::File {
            let rule = Rule::NotExecutable(node.kind);
            self.block(path, Some(node), rule, Code::EACCES);
            return;
        }
        if node.mount.no_exec {
            let rule = Rule::NoExec(Rc::clone(&node.mount));
            self.block(path, Some(node), rule, Code::EACCES);
        }
        self.permit(path, node, Use::Execute);
        self.interpret(given, path, node, depth);
    }

    /// Goes on with the interpreter when the file is a script. The interpreter is
    /// executed, and it opens the script by the path it was `given`, unless it is a
    /// script itself.
    fn interpret(&mut self, given: &Path, path: &Path, node: &Node, depth: usize) {
        let Ok(beginning) = self.world.beginning(path) else {
            self.doubt(Doubt::MaybeScript(path.to_owned()));
            return;
        };
        let Some(program) = script::interpreter(&beginning) else {
            return;
        };
        self.judgement.notes.push(Note::Interpreter {
            script: path.to_owned(),
            program: program.clone(),
        });
        if depth == 0 {
            let code = match self.platform {
                Platform::Linux { .. } => Code::ELOOP,
                Platform::MacOs => Code::ENOEXEC,
            };
            self.block(path, Some(node), Rule::TooManyScripts, code);
            return;
        }
        let Some((found, program_node)) = self.resolve(&program, Ending::File) else {
            return;
        };
        self.execute(&program, &found, &program_node, depth - 1);
        let is_script = self
            .judgement
            .notes
            .iter()
            .any(|known| matches!(known, Note::Interpreter { script, .. } if *script == found));
        if !is_script {
            self.reopen(given);
        }
    }

    /// The program that was executed reads a file, with what is left of the
    /// capabilities.
    fn reopen(&mut self, path: &Path) {
        let mut program = self.subject.clone();
        program.capabilities = program.capabilities_after_execution;
        let mut walk = Walk {
            subject: &program,
            judgement: std::mem::take(&mut self.judgement),
            world: self.world,
            platform: self.platform,
            links: 0,
            went_behind: false,
        };
        walk.run(Action::Read, path);
        self.judgement = walk.judgement;
    }

    fn add(&mut self, path: &Path, directory: &Node, purpose: Use) {
        self.refuse_read_only(path, directory);
        self.refuse_immutable(path, directory);
        self.permit(path, directory, purpose);
    }

    fn create(&mut self, path: &Path) -> Option<(PathBuf, Node, Use)> {
        let (parent, name) = split(path);
        let Some(name) = name else {
            let (path, node) = self.resolve(path, Ending::Parent)?;
            self.block(&path, Some(&node), Rule::Exists(node.kind), Code::EEXIST);
            return None;
        };
        let (parent, directory) = self.resolve(&parent, Ending::Parent)?;
        self.permit(&parent, &directory, Use::Enter);
        let entry = parent.join(name);
        match self.world.look(&entry) {
            Ok(node) if node.kind == Kind::Link && self.is_behind(path) => {
                let target = self.behind(&entry, &node)?;
                return self.create(&target);
            }
            Ok(node) => {
                self.block(&entry, Some(&node), Rule::Exists(node.kind), Code::EEXIST);
                return None;
            }
            Err(Unseen::Missing) => {}
            Err(unseen) => {
                self.unseen(&entry, unseen);
                return None;
            }
        }
        let purpose = if ends_in_slash(path) {
            Use::AddDirectory
        } else {
            Use::AddFile
        };
        self.add(&parent, &directory, purpose);
        Some((parent, directory, purpose))
    }

    fn delete(&mut self, path: &Path) -> Option<(PathBuf, Node, Use)> {
        let (parent, name) = split(path);
        let Some(name) = name else {
            let code = match (self.platform, path.as_os_str().as_bytes()) {
                (_, path) if path.iter().all(|byte| *byte == b'/') => Code::EBUSY,
                (_, path) if path.trim_suffix(b"/").ends_with(b"/..") => Code::ENOTEMPTY,
                _ => Code::EINVAL,
            };
            let (path, node) = self.resolve(path, Ending::Parent)?;
            self.block(&path, Some(&node), Rule::NoName, code);
            return None;
        };
        let (parent, directory) = self.resolve(&parent, Ending::Parent)?;
        self.permit(&parent, &directory, Use::Enter);
        let entry = parent.join(name);
        let is_linux = self.platform != Platform::MacOs;
        if is_linux {
            // The kernel asks this before it looks for the name.
            self.refuse_read_only(&parent, &directory);
        }
        let node = self.look(&entry)?;
        if node.kind == Kind::Link && self.is_behind(path) {
            let target = self.behind(&entry, &node)?;
            return self.delete(&target);
        }
        if ends_in_slash(path) && !node.is_directory() {
            self.block(
                &entry,
                Some(&node),
                Rule::NotDirectory(node.kind),
                Code::ENOTDIR,
            );
            return None;
        }
        self.judgement.entry = Some((entry.clone(), node.clone()));
        if is_linux {
            self.refuse_immutable(&parent, &directory);
            self.permit(&parent, &directory, Use::Remove);
            self.refuse_append_only(&parent, &directory);
            self.stick(&entry, &node, &directory);
        }
        if !is_linux {
            self.refuse_read_only(&parent, &directory);
        }
        self.refuse_append_only(&entry, &node);
        self.refuse_immutable(&entry, &node);
        if !is_linux {
            self.refuse_immutable(&parent, &directory);
            self.refuse_append_only(&parent, &directory);
            self.remove((&entry, &node), (&parent, &directory));
        }
        if node.mount.point == entry {
            self.block(&entry, Some(&node), Rule::MountPoint, Code::EBUSY);
        } else if node.is_directory() {
            match self.world.is_empty(&entry) {
                Ok(true) => {}
                Ok(false) => {
                    self.block(&entry, Some(&node), Rule::NotEmpty, Code::ENOTEMPTY);
                }
                Err(unseen) => self.unseen(&entry, unseen),
            }
        }
        Some((parent, directory, Use::Remove))
    }

    /// On macOS a slash after a link names what it leads to, also when that is to be
    /// made or removed.
    fn is_behind(&self, path: &Path) -> bool {
        self.platform == Platform::MacOs && ends_in_slash(path)
    }

    /// macOS 26 stops at a link to another link there, and macOS 27 goes on.
    fn behind(&mut self, path: &Path, link: &Node) -> Option<PathBuf> {
        if std::mem::replace(&mut self.went_behind, true) {
            self.doubt(Doubt::LinkToLink(path.to_owned()));
            return None;
        }
        let mut target = path.parent()?.join(self.target(path, link)?);
        target.push("");
        Some(target)
    }

    /// `check_sticky` of Linux.
    fn stick(&mut self, path: &Path, entry: &Node, directory: &Node) {
        if !directory.is_sticky()
            || directory.mount.enforcement != Enforcement::Kernel
            || [entry.uid, directory.uid].contains(&self.subject.uid)
        {
            return;
        }
        let answer = match linux::counts(Capability::Fowner, entry, self.subject) {
            Some(true) => Answer::Allowed(Basis::Capability(Capability::Fowner)),
            Some(false) => Answer::Denied(Rule::Sticky {
                owner: entry.uid,
                directory_owner: directory.uid,
            }),
            None => Answer::Unsure(Doubt::UserNamespace(path.to_owned())),
        };
        self.record(path, entry, Use::Remove, answer);
    }

    /// The same question on macOS, where the lists of both files count.
    fn remove(&mut self, entry: (&Path, &Node), directory: (&Path, &Node)) {
        if directory.1.mount.enforcement != Enforcement::Kernel {
            self.permit(directory.0, directory.1, Use::Remove);
            return;
        }
        let ((path, node), answer) = match macos::check_removal(entry, directory, self.subject) {
            macos::Removal::Entry(answer) => (entry, answer),
            macos::Removal::Directory(answer) => (directory, answer),
        };
        self.record(path, node, Use::Remove, answer);
    }
}

fn names_of(path: &Path) -> VecDeque<OsString> {
    path.as_os_str()
        .as_bytes()
        .split(|byte| *byte == b'/')
        .filter(|name| !name.is_empty())
        .map(|name| OsString::from_vec(name.to_vec()))
        .collect()
}

fn ends_in_slash(path: &Path) -> bool {
    path.as_os_str().as_bytes().ends_with(b"/")
}

/// The path of the directory, and the last name when it is one that can be made
/// or removed.
fn split(path: &Path) -> (PathBuf, Option<&OsStr>) {
    let bytes = path.as_os_str().as_bytes();
    let end = bytes
        .iter()
        .rposition(|byte| *byte != b'/')
        .map_or(0, |last| last + 1);
    let start = bytes[..end]
        .iter()
        .rposition(|byte| *byte == b'/')
        .map_or(0, |slash| slash + 1);
    let name = &bytes[start..end];
    let is_name = !matches!(name, b"" | b"." | b"..");
    (
        PathBuf::from(OsStr::from_bytes(&bytes[..start])),
        is_name.then(|| OsStr::from_bytes(name)),
    )
}

#[cfg(test)]
mod tests;
