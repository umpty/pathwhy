//! Reading, writing and executing what is there.

use std::path::Path;
use std::rc::Rc;

use super::walk::{Ending, Walk};
use super::{Action, Note, Platform, World};
use crate::node::{Kind, Node};
use crate::perm::Perm;
use crate::rule::{Code, Doubt, Rule, Use};
use crate::script;

impl<W: World> Walk<'_, W> {
    /// Refuses a use that a file system mounted without devices does not have.
    pub(super) fn refuse_device(&mut self, path: &Path, node: &Node) {
        if node.kind.is_device() && node.mount.no_devices {
            let rule = Rule::NoDevices(Rc::clone(&node.mount));
            self.block(path, Some(node), rule, Code::EACCES);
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
    pub(super) fn interpret(&mut self, given: &Path, path: &Path, node: &Node, depth: usize) {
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
        // The kernel counts the links of every path on its own.
        self.links = 0;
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
    pub(super) fn reopen(&mut self, path: &Path) {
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
}
