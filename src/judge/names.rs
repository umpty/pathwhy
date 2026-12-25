//! Making and removing names in a directory.

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::walk::{Ending, Walk, ends_in_slash, split};
use super::{Platform, Unseen, World};
use crate::node::{Enforcement, Kind, Meaning, Node};
use crate::rule::{Answer, Basis, Code, Doubt, Rule, Use};
use crate::rules::{linux, macos};
use crate::subject::{Capability, Reach};

impl<W: World> Walk<'_, W> {
    pub(super) fn add(&mut self, path: &Path, directory: &Node, purpose: Use) {
        self.refuse_read_only(path, directory);
        self.refuse_immutable(path, directory);
        self.refuse_frozen(path, directory);
        self.permit(path, directory, purpose);
        if directory.mount.maps_ids {
            // The new file needs an owner that the mount has a number for.
            self.doubt(Doubt::MappedMount(Rc::clone(&directory.mount)));
        }
    }

    pub(super) fn create(&mut self, path: &Path) -> Option<(PathBuf, Node, Use)> {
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
                self.unseen_in(&directory, &entry, unseen);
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

    pub(super) fn delete(&mut self, path: &Path) -> Option<(PathBuf, Node, Use)> {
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
        let node = match self.world.look(&entry) {
            Ok(node) => node,
            Err(unseen) => {
                self.unseen_in(&directory, &entry, unseen);
                return None;
            }
        };
        if node.uid_means.contains(&Meaning::Unmapped)
            || node.gid_means.contains(&Meaning::Unmapped)
        {
            self.doubt(Doubt::Owner(entry.clone()));
        }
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
            self.refuse_frozen(&parent, &directory);
            self.permit(&parent, &directory, Use::Remove);
            self.refuse_append_only(&parent, &directory);
            self.stick(&entry, &node, &directory);
        }
        if !is_linux {
            self.refuse_read_only(&parent, &directory);
        }
        self.refuse_append_only(&entry, &node);
        self.refuse_immutable(&entry, &node);
        if node.kind == Kind::File && self.world.is_swap(&entry) {
            self.block(&entry, Some(&node), Rule::Swap, Code::EPERM);
        }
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
    pub(super) fn is_behind(&self, path: &Path) -> bool {
        self.platform == Platform::MacOs && ends_in_slash(path)
    }

    /// macOS 26 stops at a link to another link there, and macOS 27 goes on.
    pub(super) fn behind(&mut self, path: &Path, link: &Node) -> Option<PathBuf> {
        if std::mem::replace(&mut self.went_behind, true) {
            self.doubt(Doubt::LinkToLink(path.to_owned()));
            return None;
        }
        let mut target = path.parent()?.join(self.target(path, link)?);
        target.push("");
        Some(target)
    }

    /// `check_sticky` of Linux.
    pub(super) fn stick(&mut self, path: &Path, entry: &Node, directory: &Node) {
        if !directory.is_sticky() || directory.mount.enforcement != Enforcement::Kernel {
            return;
        }
        let owns = [entry, directory].map(|node| node.is_owned_by(self.subject.uid));
        if owns.contains(&Some(true)) {
            return;
        }
        let answer = match linux::counts(Capability::Fowner, entry, self.subject) {
            Some(true) => Answer::Allowed(Basis::Capability(Capability::Fowner)),
            Some(false) if !owns.contains(&None) => Answer::Denied(Rule::Sticky {
                owner: entry.uid,
                directory_owner: directory.uid,
            }),
            _ if self.subject.reach == Reach::Unknown => {
                Answer::Unsure(Doubt::UserNamespace(path.to_owned()))
            }
            _ => Answer::Unsure(Doubt::Owner(path.to_owned())),
        };
        self.record(path, entry, Use::Remove, answer);
    }

    /// The same question on macOS, where the lists of both files count.
    pub(super) fn remove(&mut self, entry: (&Path, &Node), directory: (&Path, &Node)) {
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
