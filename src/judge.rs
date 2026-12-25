//! Walks a path the way the kernel does and applies its rules on the way.

mod contents;
mod names;
mod walk;

use std::path::{Path, PathBuf};
use std::rc::Rc;

use walk::Walk;

use crate::node::{Enforcement, Mount, Node};
use crate::rule::{Answer, Code, Doubt, Rule, Use};
use crate::subject::{Origin, Subject};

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

#[cfg(test)]
mod tests;
