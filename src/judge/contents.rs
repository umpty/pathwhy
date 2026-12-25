//! Reading, writing and executing what is there.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::walk::{Ending, Walk};
use super::{Action, Note, Platform, Question, Unseen, World};
use crate::node::{ITSELF, Kind, Node};
use crate::perm::Perm;
use crate::program::{self, Program};
use crate::rule::{Code, Doubt, Rule, Use};

impl<W: World> Walk<'_, W> {
    /// Refuses a use that a file system mounted without devices does not have.
    pub(super) fn refuse_device(&mut self, path: &Path, node: &Node) {
        if node.kind.is_device() && node.mount.no_devices {
            let rule = Rule::NoDevices(Rc::clone(&node.mount));
            self.block(path, Some(node), rule, Code::EACCES);
        }
        if node
            .device
            .is_some_and(|device| !is_for_everybody(node, device))
        {
            self.doubt(Doubt::Device(path.to_owned()));
        }
    }

    pub(super) fn read(&mut self, path: &Path, node: &Node) {
        self.refuse_device(path, node);
        self.permit(path, node, Use::Read);
        if node.kind == Kind::Socket {
            let code = match self.platform {
                Platform::Linux { .. } => Code::ENXIO,
                Platform::MacOs => Code::EOPNOTSUPP,
            };
            self.block(path, Some(node), Rule::NotOpened, code);
        }
    }

    pub(super) fn write(&mut self, path: &Path, node: &Node) {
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
            self.refuse_frozen(path, node);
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
        if node.flags.sealed {
            self.block(path, Some(node), Rule::Sealed, Code::EPERM);
        }
        if node.kind == Kind::File && self.world.is_swap(path) {
            self.block(path, Some(node), Rule::Swap, Code::ETXTBSY);
        }
    }

    /// `may_create_in_sticky` of Linux, which counts only for a program that would
    /// make the file if it were missing.
    pub(super) fn note_protection(&mut self, path: &Path, node: &Node) {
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
            && node.uid_means == ITSELF
            && directory.uid_means == ITSELF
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

    pub(super) fn refuse_read_only(&mut self, path: &Path, node: &Node) {
        if node.mount.is_read_only || node.mount.is_read_only_everywhere {
            let rule = Rule::ReadOnly(Rc::clone(&node.mount));
            self.block(path, Some(node), rule, Code::EROFS);
        }
    }

    pub(super) fn refuse_frozen(&mut self, path: &Path, node: &Node) {
        if node.is_frozen {
            self.block(path, Some(node), Rule::Frozen, Code::EROFS);
        }
    }

    pub(super) fn refuse_immutable(&mut self, path: &Path, node: &Node) {
        if let Some(cleared_by) = node.flags.immutable {
            let rule = Rule::Immutable { cleared_by };
            self.block(path, Some(node), rule, Code::EPERM);
        }
        if node.flags.restricted {
            self.doubt(Doubt::Integrity(path.to_owned()));
        }
    }

    pub(super) fn refuse_append_only(&mut self, path: &Path, node: &Node) {
        if let Some(cleared_by) = node.flags.append_only {
            let rule = Rule::AppendOnly { cleared_by };
            self.block(path, Some(node), rule, Code::EPERM);
        }
    }

    pub(super) fn execute(&mut self, given: &Path, path: &Path, node: &Node, depth: usize) {
        if self.start(path, node) {
            self.interpret(given, path, node, depth);
        }
    }

    /// Checks whether the kernel may start the file, and returns whether it is one.
    fn start(&mut self, path: &Path, node: &Node) -> bool {
        if node.kind != Kind::File {
            let rule = Rule::NotExecutable(node.kind);
            self.block(path, Some(node), rule, Code::EACCES);
            return false;
        }
        if node.mount.no_exec {
            let rule = Rule::NoExec(Rc::clone(&node.mount));
            self.block(path, Some(node), rule, Code::EACCES);
        }
        self.permit(path, node, Use::Execute);
        true
    }

    /// Goes on with what the kernel starts in place of the file: the interpreter of
    /// a script or the loader of a program.
    fn interpret(&mut self, given: &Path, path: &Path, node: &Node, depth: usize) {
        let is_linux = self.platform != Platform::MacOs;
        let read = |from, length| self.world.read(path, from, length);
        match program::recognize(is_linux, &read) {
            Err(_) => self.doubt(Doubt::MaybeScript(path.to_owned())),
            Ok(Program::Script(program)) => self.run_script(given, path, node, &program, depth),
            Ok(Program::Compiled { loader, is_native }) => {
                if let Some(loader) = loader {
                    self.load(path, loader);
                }
                if !is_native {
                    self.doubt(Doubt::Format(path.to_owned()));
                }
            }
            Ok(Program::Other) if !self.world.has_only_known_formats() => {
                self.doubt(Doubt::Format(path.to_owned()));
            }
            Ok(Program::Nothing | Program::Other) => {
                self.block(path, Some(node), Rule::NoProgram, Code::ENOEXEC);
                self.judgement.notes.push(Note::ShellRuns(path.to_owned()));
            }
        }
    }

    /// The interpreter is executed, and it opens the script by the path it was
    /// `given`, unless it is a script itself.
    fn run_script(&mut self, given: &Path, path: &Path, node: &Node, program: &Path, depth: usize) {
        self.judgement.notes.push(Note::Interpreter {
            script: path.to_owned(),
            program: program.to_owned(),
        });
        if depth == 0 {
            let code = match self.platform {
                Platform::Linux { .. } => Code::ELOOP,
                Platform::MacOs => Code::ENOEXEC,
            };
            self.block(path, Some(node), Rule::TooManyScripts, code);
            return;
        }
        let Some((found, program_node)) = self.find_program(path, program) else {
            return;
        };
        self.execute(program, &found, &program_node, depth - 1);
        let is_script = self
            .judgement
            .notes
            .iter()
            .any(|known| matches!(known, Note::Interpreter { script, .. } if *script == found));
        if !is_script {
            self.reopen(given);
        }
    }

    fn load(&mut self, path: &Path, loader: PathBuf) {
        let before = self.judgement.blockers.len();
        if let Some((found, node)) = self.find_program(path, &loader) {
            self.start(&found, &node);
        }
        if self.judgement.blockers.len() > before {
            self.judgement.notes.push(Note::Loader {
                program: path.to_owned(),
                loader,
            });
        }
    }

    /// Finds what the kernel starts for a file. It looks a relative path up where the
    /// process stands, and never in `PATH`.
    fn find_program(&mut self, file: &Path, program: &Path) -> Option<(PathBuf, Node)> {
        // The kernel counts the links of every path on its own.
        self.links = 0;
        if program.is_absolute() {
            return self.resolve(program, Ending::File);
        }
        let place = self.world.standing(self.subject);
        let place = place.map(|place| place.join(program));
        match place {
            Some(place) if self.world.look(&place) == Err(Unseen::Missing) => {
                self.block(&place, None, Rule::Missing, Code::ENOENT);
            }
            _ => self.doubt(Doubt::RelativeProgram {
                file: file.to_owned(),
                program: program.to_owned(),
            }),
        }
        None
    }

    /// The program that was executed reads a file, with what is left of the
    /// capabilities.
    fn reopen(&mut self, path: &Path) {
        let mut program = self.subject.clone();
        program.capabilities = program.capabilities_after_execution;
        let mut walk = Walk::new(self.world, &program);
        walk.judgement = std::mem::take(&mut self.judgement);
        walk.run(Question {
            action: Action::Read,
            path,
            given: path,
        });
        self.judgement = walk.judgement;
    }
}

/// Whether a control group gives the device to every process, by the default of
/// containers and by `DevicePolicy=closed` of systemd.
fn is_for_everybody(node: &Node, (major, minor): (u32, u32)) -> bool {
    /// `null`, `zero`, `full`, `random`, `urandom`, `tty` and `ptmx`.
    const COMMON: [(u32, u32); 7] = [(1, 3), (1, 5), (1, 7), (1, 8), (1, 9), (5, 0), (5, 2)];
    /// The first number of a terminal in `/dev/pts`, and of the seven that follow.
    const TERMINALS: std::ops::Range<u32> = 136..144;
    node.kind == Kind::CharacterDevice
        && (COMMON.contains(&(major, minor)) || TERMINALS.contains(&major))
}
