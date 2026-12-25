//! A made up machine for tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::acl::AccessList;
use crate::fix::{Change, Holder, Remedy, remedies};
use crate::judge::{Action, Judgement, Platform, Question, Unseen, World, judge};
use crate::node::{Flags, ITSELF, Kind, Mount, Node};
use crate::perm::Perm;
use crate::program::tests as program;
use crate::rule::{Code, Use};
use crate::subject::{Capabilities, Origin, Reach, Subject};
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
    contents: BTreeMap<PathBuf, Vec<u8>>,
    unseen: BTreeMap<PathBuf, Unseen>,
    /// The files whose contents the caller cannot read.
    closed: Vec<PathBuf>,
    /// What the kernel answers to every question.
    pub(crate) kernel: Option<Result<(), Code>>,
    pub(crate) standing: Option<PathBuf>,
    pub(crate) has_only_known_formats: bool,
    /// The file that the kernel swaps to.
    pub(crate) swap: Option<PathBuf>,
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
        uid_means: ITSELF,
        gid_means: ITSELF,
        device: None,
        is_frozen: false,
    }
}

/// Somebody with these groups and no capability.
pub(crate) fn user(uid: u32, groups: &[u32]) -> Subject {
    Subject {
        uid,
        groups: groups.to_vec(),
        capabilities: Capabilities::NONE,
        capabilities_after_execution: Capabilities::NONE,
        reach: Reach::Everybody,
        origin: Origin::Account,
        unit: None,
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
            contents: BTreeMap::new(),
            standing: None,
            has_only_known_formats: false,
            swap: None,
            unseen: BTreeMap::new(),
            closed: Vec::new(),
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
        self.fill(path, format!("#!{program}\n").as_bytes());
    }

    /// Gives a file contents. Without any it is a program that needs no loader.
    pub(crate) fn fill(&mut self, path: &str, contents: &[u8]) {
        self.contents.insert(path.into(), contents.to_vec());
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

    pub(crate) fn close(&mut self, path: &str) {
        self.closed.push(path.into());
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
        let question = Question {
            action,
            path: Path::new(path),
            given: Path::new(path),
        };
        judge(self, subject, question, &[])
    }

    pub(crate) fn remedies(&self, subject: &Subject, action: Action, path: &str) -> Vec<Remedy> {
        let judgement = self.judge(subject, action, path);
        remedies(self, &judgement, subject)
    }

    /// Does what the command of the change would do.
    pub(crate) fn apply(&mut self, change: &Change) {
        match change {
            Change::Mode {
                path, holder, add, ..
            } => {
                let shift = match holder {
                    Holder::Owner | Holder::AnyExecute => 6,
                    Holder::Group(_) => 3,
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
                place,
                ..
            } => {
                let node = self.at(path);
                crate::rules::macos::tests::add_entry(node, *uid, words, *place);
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

    fn read(&self, file: &Path, from: u64, length: usize) -> Result<Vec<u8>, Unseen> {
        if self.closed.iter().any(|path| path == file) {
            return Err(Unseen::Hidden);
        }
        let contents = match (self.contents.get(file), self.platform) {
            (Some(contents), _) => contents.clone(),
            (None, Platform::Linux { .. }) => program::without_loader(),
            (None, Platform::MacOs) => b"\xcf\xfa\xed\xfe".to_vec(),
        };
        let from = usize::try_from(from).map_or(contents.len(), |from| from.min(contents.len()));
        let to = from.saturating_add(length).min(contents.len());
        Ok(contents[from..to].to_vec())
    }

    fn ask_kernel(&self, _: &Subject, _: &Path, _: Use) -> Option<Result<(), Code>> {
        self.kernel
    }

    fn standing(&self, _: &Subject) -> Option<PathBuf> {
        self.standing.clone()
    }

    fn is_swap(&self, path: &Path) -> bool {
        self.swap.as_deref() == Some(path)
    }

    fn has_only_known_formats(&self) -> bool {
        self.has_only_known_formats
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

    fn home(&self, uid: u32) -> Option<PathBuf> {
        self.user(uid).map(|name| Path::new("/home").join(name))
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
