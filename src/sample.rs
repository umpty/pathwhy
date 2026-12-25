//! A made up machine for tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::acl::AccessList;
use crate::fix::{Change, Remedy, remedies};
use crate::judge::{Action, Judgement, Platform, Unseen, World, judge};
use crate::node::{Flags, Kind, Mount, Node};
use crate::perm::Perm;
use crate::rule::{Class, Use};
use crate::subject::{Capabilities, Origin, Subject};
use crate::words::Names;

pub(crate) const LINUX: Platform = Platform::Linux {
    protects_links: true,
    protects_files: 1,
    protects_pipes: 1,
};

pub(crate) const ANN: u32 = 1001;
pub(crate) const BOB: u32 = 1002;
pub(crate) const DEV: u32 = 50;
pub(crate) const OPS: u32 = 60;

pub(crate) struct Machine {
    pub(crate) platform: Platform,
    nodes: BTreeMap<PathBuf, Node>,
    targets: BTreeMap<PathBuf, PathBuf>,
    beginnings: BTreeMap<PathBuf, Vec<u8>>,
    unseen: BTreeMap<PathBuf, Unseen>,
    pub(crate) kernel: Option<bool>,
    pub(crate) root: Option<PathBuf>,
}

pub(crate) fn node(kind: Kind, mode: u32, uid: u32, gid: u32) -> Node {
    Node {
        kind,
        mode,
        uid,
        gid,
        list: AccessList::None,
        flags: Flags::default(),
        mount: Rc::default(),
        may_be_unmapped: false,
    }
}

/// Somebody with these groups and no capability.
pub(crate) fn user(uid: u32, groups: &[u32]) -> Subject {
    Subject {
        uid,
        groups: groups.to_vec(),
        capabilities: Capabilities::NONE,
        capabilities_after_execution: Capabilities::NONE,
        is_in_other_namespace: false,
        origin: Origin::Account,
    }
}

pub(crate) fn root() -> Subject {
    Subject {
        capabilities: Capabilities::ALL,
        capabilities_after_execution: Capabilities::ALL,
        ..user(0, &[0])
    }
}

impl Machine {
    /// With `/` and `/srv`, which everybody can enter.
    pub(crate) fn new(platform: Platform) -> Self {
        let mut machine = Self {
            platform,
            nodes: BTreeMap::new(),
            targets: BTreeMap::new(),
            beginnings: BTreeMap::new(),
            unseen: BTreeMap::new(),
            kernel: None,
            root: None,
        };
        machine.directory("/", 0o755, 0, 0);
        machine.directory("/srv", 0o755, 0, 0);
        machine
    }

    pub(crate) fn directory(&mut self, path: &str, mode: u32, uid: u32, gid: u32) -> &mut Node {
        self.add(path, node(Kind::Directory, mode, uid, gid))
    }

    pub(crate) fn file(&mut self, path: &str, mode: u32, uid: u32, gid: u32) -> &mut Node {
        self.add(path, node(Kind::File, mode, uid, gid))
    }

    pub(crate) fn script(&mut self, path: &str, program: &str, mode: u32) {
        self.file(path, mode, 0, 0);
        let line = format!("#!{program}\n").into_bytes();
        self.beginnings.insert(path.into(), line);
    }

    pub(crate) fn link(&mut self, path: &str, target: &str, uid: u32) -> &mut Node {
        self.targets.insert(path.into(), target.into());
        self.add(path, node(Kind::Link, 0o777, uid, 0))
    }

    pub(crate) fn add(&mut self, path: &str, node: Node) -> &mut Node {
        self.nodes.entry(path.into()).insert_entry(node).into_mut()
    }

    pub(crate) fn hide(&mut self, path: &str, unseen: Unseen) {
        self.unseen.insert(path.into(), unseen);
    }

    /// Mounts something here, with everything that is below already.
    pub(crate) fn mount(&mut self, point: &str, change: impl FnOnce(&mut Mount)) {
        let mut mount = Mount {
            point: point.into(),
            ..Mount::default()
        };
        change(&mut mount);
        let mount = Rc::new(mount);
        for (path, node) in &mut self.nodes {
            if path.starts_with(point) {
                node.mount = Rc::clone(&mount);
            }
        }
    }

    pub(crate) fn judge(&self, subject: &Subject, action: Action, path: &str) -> Judgement {
        judge(self, subject, action, Path::new(path), &[])
    }

    pub(crate) fn remedies(&self, subject: &Subject, action: Action, path: &str) -> Vec<Remedy> {
        let judgement = self.judge(subject, action, path);
        remedies(&judgement, subject, self.platform, self.root.is_some())
    }

    /// Does what the command of the change would do.
    pub(crate) fn apply(&mut self, change: &Change) {
        match change {
            Change::Mode {
                path, class, add, ..
            } => {
                let shift = match class {
                    Class::Owner => 6,
                    Class::Group => 3,
                    Class::Others => 0,
                };
                self.at(path).mode |= add.bits() << shift;
            }
            Change::Entries { path, entries, .. } => {
                let node = self.at(path);
                crate::rules::linux::tests::set_entries(node, entries);
            }
            Change::Ace {
                path,
                uid,
                words,
                is_first,
                ..
            } => {
                let node = self.at(path);
                crate::rules::macos::tests::add_entry(node, *uid, words, *is_first);
            }
            Change::Flag { path, is_back, .. } => {
                if !is_back {
                    self.at(path).flags = Flags::default();
                }
            }
            Change::Remount { mount, is_back, .. } => {
                let point = mount.point.to_str().expect("it is made of text").to_owned();
                let mut changed = Mount::clone(mount);
                changed.is_read_only = *is_back;
                changed.is_read_only_everywhere = false;
                self.mount(&point, |mount| *mount = changed);
            }
        }
    }

    fn at(&mut self, path: &Path) -> &mut Node {
        self.nodes
            .get_mut(path)
            .expect("the change is about a file")
    }
}

impl World for Machine {
    fn platform(&self) -> Platform {
        self.platform
    }

    fn look(&self, path: &Path) -> Result<Node, Unseen> {
        match self.unseen.get(path) {
            Some(unseen) => Err(unseen.clone()),
            None => self.nodes.get(path).cloned().ok_or(Unseen::Missing),
        }
    }

    fn target(&self, path: &Path) -> Result<PathBuf, Unseen> {
        self.targets.get(path).cloned().ok_or(Unseen::Missing)
    }

    fn is_empty(&self, directory: &Path) -> Result<bool, Unseen> {
        let mut inside = self.nodes.keys();
        Ok(!inside.any(|path| path.parent() == Some(directory)))
    }

    fn beginning(&self, file: &Path) -> Result<Vec<u8>, Unseen> {
        Ok(self.beginnings.get(file).cloned().unwrap_or_default())
    }

    fn kernel_allows(&self, _: &Path, _: Use) -> Option<bool> {
        self.kernel
    }

    fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }
}

impl Names for Machine {
    fn user(&self, uid: u32) -> Option<String> {
        let name = match uid {
            0 => "root",
            ANN => "ann",
            BOB => "bob",
            _ => return None,
        };
        Some(name.to_owned())
    }

    fn group(&self, gid: u32) -> Option<String> {
        let name = match gid {
            0 => "wheel",
            DEV => "dev",
            OPS => "ops",
            _ => return None,
        };
        Some(name.to_owned())
    }
}

/// Everything on one line for a comparison: the name of the rule and its path.
pub(crate) fn blockers(judgement: &Judgement) -> Vec<(&'static str, &str)> {
    judgement
        .blockers
        .iter()
        .map(|blocker| {
            let path = blocker.path.to_str().expect("it is made of text");
            (blocker.rule.name(), path)
        })
        .collect()
}

pub(crate) const RW: Perm = Perm::from_bits(6);
