//! The way along a path, and the rules that count on it.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::{Action, Blocker, Judgement, Platform, Step, Unseen, World};
use crate::node::{Enforcement, Kind, Mount, Node};
use crate::rule::{Answer, Code, Doubt, Rule, Use};
use crate::rules::{linux, macos};
use crate::subject::Subject;

pub(super) type Place = (PathBuf, Node);

/// What the last name of a path is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ending {
    /// It is the file that is asked about.
    File,
    /// It is the directory that holds that file.
    Parent,
}

pub(super) struct Walk<'a, W> {
    pub(super) world: &'a W,
    pub(super) subject: &'a Subject,
    pub(super) platform: Platform,
    pub(super) judgement: Judgement,
    pub(super) links: usize,
    /// Whether the name to make or remove was a link with a slash after it.
    pub(super) went_behind: bool,
}

impl<W: World> Walk<'_, W> {
    /// Returns the last check, for the kernel to repeat.
    pub(super) fn run(&mut self, action: Action, path: &Path) -> Option<(PathBuf, Node, Use)> {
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

    pub(super) fn block(&mut self, path: &Path, node: Option<&Node>, rule: Rule, code: Code) {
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

    pub(super) fn doubt(&mut self, doubt: Doubt) {
        if !self.judgement.doubts.contains(&doubt) {
            self.judgement.doubts.push(doubt);
        }
    }

    /// Finds the file a path leads to, through every link on the way. Nothing when
    /// the walk cannot go on, and then the reason is in the judgement.
    pub(super) fn resolve(&mut self, path: &Path, ending: Ending) -> Option<Place> {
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
    pub(super) fn target(&mut self, path: &Path, node: &Node) -> Option<PathBuf> {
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

    pub(super) fn look(&mut self, path: &Path) -> Option<Node> {
        self.world
            .look(path)
            .map_err(|unseen| self.unseen(path, unseen))
            .ok()
    }

    pub(super) fn unseen(&mut self, path: &Path, unseen: Unseen) {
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
    pub(super) fn is_private(
        &mut self,
        path: &Path,
        node: Option<&Node>,
        mount: &Rc<Mount>,
    ) -> bool {
        let Some(fuse) = mount.fuse else { return false };
        let is_same =
            fuse.uid == self.subject.uid && self.subject.groups.first() == Some(&fuse.gid);
        let is_private = !fuse.allows_others && !is_same;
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
    pub(super) fn follow(&mut self, path: &Path, link: &Node, directory: &Node) {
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
    pub(super) fn permit(&mut self, path: &Path, node: &Node, purpose: Use) {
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

    pub(super) fn record(&mut self, path: &Path, node: &Node, purpose: Use, answer: Answer) {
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
}

fn names_of(path: &Path) -> VecDeque<OsString> {
    path.as_os_str()
        .as_bytes()
        .split(|byte| *byte == b'/')
        .filter(|name| !name.is_empty())
        .map(|name| OsString::from_vec(name.to_vec()))
        .collect()
}

pub(super) fn ends_in_slash(path: &Path) -> bool {
    path.as_os_str().as_bytes().ends_with(b"/")
}

/// The path of the directory, and the last name when it is one that can be made
/// or removed.
pub(super) fn split(path: &Path) -> (PathBuf, Option<&OsStr>) {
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
