//! The sentences and commands that a judgement is told in.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

mod effects;

use crate::acl::{PosixEntry, Tag, Who};
use crate::fix::{Advice, Change, Holder};
use crate::judge::{Action, Blocker, Judgement, Note, Platform, Step, Verdict};
use crate::node::{Enforcement, Kind, Mount, Node};
use crate::perm::Perm;
use crate::quote::{escape, printable, shell};
use crate::rule::{Answer, Basis, Class, Doubt, Rule, Use};
use crate::subject::{Origin, Subject};

/// The names of users and groups.
pub trait Names {
    fn user(&self, uid: u32) -> Option<String>;
    fn group(&self, gid: u32) -> Option<String>;
    /// The home of a user.
    fn home(&self, _uid: u32) -> Option<PathBuf> {
        None
    }
}

/// Everything the sentences refer to.
pub(crate) struct Words<'a, N> {
    pub(crate) names: &'a N,
    pub(crate) subject: &'a Subject,
    pub(crate) platform: Platform,
    /// Where the paths start, when that is not the root of the caller. Then the
    /// names of the accounts are others too.
    pub(crate) root: Option<&'a Path>,
}

impl<N: Names> Words<'_, N> {
    pub(crate) fn user(&self, uid: u32) -> String {
        self.names
            .user(uid)
            .map_or_else(|| format!("uid {uid}"), escape)
    }

    pub(crate) fn group(&self, gid: u32) -> String {
        self.names
            .group(gid)
            .map_or_else(|| format!("gid {gid}"), escape)
    }

    /// The number that is shown for everybody without one names nobody.
    fn owner_of(&self, node: &Node) -> String {
        let owner = node.owner().map(|uid| self.user(uid));
        owner.unwrap_or_else(|| "(who has no number here)".to_owned())
    }

    fn group_of(&self, node: &Node) -> String {
        let group = node.group().map(|gid| self.group(gid));
        group.unwrap_or_else(|| "(which has no number here)".to_owned())
    }

    fn subject(&self) -> String {
        let user = self.user(self.subject.uid);
        match self.subject.origin {
            Origin::Process(pid) => format!("process {pid} ({user})"),
            Origin::Caller | Origin::Account => user,
        }
    }

    pub(crate) fn headline(&self, verdict: Verdict, action: Action, path: &Path) -> String {
        let (who, action, path) = (self.subject(), action.name(), escape(path));
        match verdict {
            Verdict::Allowed => format!("{who} can {action} {path}"),
            Verdict::Denied => format!("{who} cannot {action} {path}"),
            Verdict::Unknown => format!("whether {who} can {action} {path}"),
        }
    }

    /// The step that says the most about an access that is allowed: the last one, or
    /// that of the program itself, before those of what the kernel starts for it.
    pub(crate) fn reason(&self, judgement: &Judgement) -> Option<String> {
        let is_allowed = |step: &&Step| matches!(step.answer, Answer::Allowed(_));
        let mut steps = judgement.steps.iter().filter(is_allowed);
        let executed = steps.clone().find(|step| step.purpose == Use::Execute);
        self.step(executed.or_else(|| steps.next_back())?)
    }

    /// One step in a sentence, unless nothing is known about it.
    pub(crate) fn step(&self, step: &Step) -> Option<String> {
        let Step {
            path,
            node,
            purpose,
            answer,
        } = step;
        match answer {
            Answer::Allowed(basis) => Some(format!(
                "{}. {}",
                self.takes(path, node, *purpose),
                self.basis(node, basis)
            )),
            Answer::Denied(rule) => Some(self.rule(path, Some(node), rule)),
            Answer::Unsure(_) => None,
        }
    }

    pub(crate) fn blocker(&self, blocker: &Blocker) -> String {
        self.rule(&blocker.path, blocker.node.as_ref(), &blocker.rule)
    }

    fn takes(&self, path: &Path, node: &Node, purpose: Use) -> String {
        let action = match purpose {
            Use::Enter => "entering",
            Use::Read if node.is_directory() => "listing",
            Use::Read => "reading",
            Use::Write => "writing to",
            Use::Execute => "executing",
            Use::AddFile => "making a file in",
            Use::AddDirectory => "making a directory in",
            Use::Remove => "removing a name from",
        };
        let bits = match (purpose, self.platform) {
            (Use::AddFile | Use::AddDirectory | Use::Remove, Platform::MacOs) => Perm::W,
            _ => purpose.perm(),
        };
        let bits: Vec<String> = bits.letters().chars().map(String::from).collect();
        format!("{action} {} takes {}", escape(path), bits.join(" and "))
    }

    fn basis(&self, node: &Node, basis: &Basis) -> String {
        let who = self.user(self.subject.uid);
        match basis {
            Basis::Mode {
                class: Class::Owner,
                has,
            } if node.uid != self.subject.uid => {
                format!("everybody counts as its owner there, who has {has}")
            }
            Basis::Mode {
                class: Class::Owner,
                has,
            } => format!("{who} is its owner, who has {has}"),
            Basis::Mode {
                class: Class::Group,
                has,
            } => format!(
                "{who} is in its group {}, which has {has}",
                self.group_of(node)
            ),
            Basis::Mode {
                class: Class::Others,
                has,
            } => format!(
                "{who} is neither its owner {} nor in its group {}, and others have {has}",
                self.owner_of(node),
                self.group_of(node)
            ),
            Basis::Entry { tag, has, left } => {
                let holder = match tag {
                    Tag::User(uid) => format!("user {}", self.user(*uid)),
                    Tag::Group(gid) => format!("group {}", self.group(*gid)),
                    _ => format!("its group {}", self.group_of(node)),
                };
                let mask = if left == has {
                    String::new()
                } else {
                    format!(", of which its mask leaves {left}")
                };
                format!("its access list gives {holder} {has}{mask}")
            }
            Basis::Groups => {
                format!("no entry of its access list for a group of {who} gives all of that")
            }
            Basis::Ace { place, ace } => {
                let holder = match ace.who {
                    Who::User(uid) => format!("user {}", self.user(uid)),
                    Who::Group(gid) => format!("group {}", self.group(gid)),
                    Who::Unknown => "an unknown account".to_owned(),
                };
                let verb = if ace.allows { "allows" } else { "denies" };
                format!("entry {place} of its access list {verb} it to {holder}")
            }
            Basis::Capability(capability) => {
                format!("{who} has {}, which overrides its mode", capability.name())
            }
            Basis::Superuser => format!("{who} is the superuser"),
        }
    }

    fn rule(&self, path: &Path, node: Option<&Node>, rule: &Rule) -> String {
        let name = escape(path);
        match rule {
            Rule::Permission { purpose, basis } => match node {
                Some(node) => format!(
                    "{}. {}",
                    self.takes(path, node, *purpose),
                    self.basis(node, basis)
                ),
                None => format!("{name} does not give that"),
            },
            Rule::NoExecuteBit => {
                format!("{name} has no execute bit, and without one nobody can execute it")
            }
            Rule::Sticky {
                owner,
                directory_owner,
            } => {
                let directory = escape(path.parent().unwrap_or(path));
                format!(
                    "{directory} is sticky, so only {} may remove {name}",
                    self.holders(*owner, *directory_owner)
                )
            }
            Rule::Immutable { .. } => {
                format!("{name} has the immutable flag, which stops everybody")
            }
            Rule::AppendOnly { .. } => {
                format!(
                    "{name} has the append-only flag, so nothing in it can be changed or removed"
                )
            }
            Rule::ReadOnly(mount) => format!("{} is mounted read-only", point(mount)),
            Rule::NoExec(mount) => format!("{} is mounted noexec", point(mount)),
            Rule::NoDevices(mount) => {
                format!("{} is mounted nodev, and {name} is a device", point(mount))
            }
            Rule::Frozen => {
                format!("{name} is in a read-only snapshot, whatever the mount says")
            }
            Rule::Swap => format!("{name} is in use as swap, and stays as it is until that ends"),
            Rule::Sealed => format!("{name} has fs-verity, so it can never be written again"),
            Rule::NoLinks(mount) => {
                format!(
                    "{} is mounted nosymfollow, and {name} is a link",
                    point(mount)
                )
            }
            Rule::HiddenBySystemd(mount) => format!(
                "systemd hides {} from the process, which sees an empty place there",
                point(mount)
            ),
            Rule::NoProgram => format!(
                "{name} is neither a program nor a script that names its interpreter after #!"
            ),
            Rule::ProtectedLink { owner } => format!(
                "{name} is a link of {} in a sticky directory that everybody can write to, and \
                 fs.protected_symlinks lets only its owner follow it",
                self.user(*owner)
            ),
            Rule::Private { owner, mount } => format!(
                "{} is a {} mount of {}, who did not allow others",
                point(mount),
                escape(&mount.kind),
                self.user(*owner)
            ),
            Rule::Missing => format!("{name} does not exist"),
            Rule::NotDirectory(kind) => format!("{name} is a {} and not a directory", kind.name()),
            Rule::TooManyLinks => format!("{name} leads through too many links"),
            Rule::TooLong => "the path or a name in it is too long".to_owned(),
            Rule::Exists(kind) => format!("{name} exists already, as a {}", kind.name()),
            Rule::NotEmpty => format!("{name} is a directory with entries"),
            Rule::MountPoint => format!("a file system is mounted on {name}"),
            Rule::NoName => "the path ends in no name that can be removed".to_owned(),
            Rule::NotExecutable(kind) => format!("{name} is a {}", kind.name()),
            Rule::TooManyScripts => {
                format!("{name} is a script, and it is the interpreter of too many others")
            }
            Rule::NotOpened => {
                format!("{name} is a socket, which is not opened. Connecting to it takes write")
            }
            Rule::Unexplained => format!(
                "the kernel refuses it at {name}, and no rule that can be judged here explains that"
            ),
        }
    }

    fn holders(&self, owner: u32, directory_owner: u32) -> String {
        let mut users = vec![owner, directory_owner, 0];
        users.dedup();
        if users[0] == 0 {
            users.truncate(1);
        }
        self.list(&users)
    }

    fn list(&self, uids: &[u32]) -> String {
        let names: Vec<String> = uids.iter().map(|uid| self.user(*uid)).collect();
        or(&names)
    }

    pub(crate) fn doubt(&self, doubt: &Doubt) -> String {
        match doubt {
            Doubt::SecurityModule { name, profile } => match profile {
                Some(profile) => format!("{name} confines the process with {}", escape(profile)),
                None => format!("{name} is enforcing a policy of its own"),
            },
            Doubt::FileSystem(mount) => {
                let kind = escape(&mount.kind);
                let who = match mount.enforcement {
                    Enforcement::Server => "its server decides",
                    Enforcement::Twice => "the program behind it can refuse more",
                    Enforcement::Own | Enforcement::Kernel | Enforcement::Unknown => {
                        "it has rules of its own"
                    }
                };
                format!("{} is of type {kind}, and {who}", point(mount))
            }
            Doubt::UserNamespace(path) => format!(
                "whether the capabilities of {} count for {} depends on a user namespace",
                self.subject(),
                escape(path)
            ),
            Doubt::Owner(path) => format!(
                "the owner or the group of {} may have no number here",
                escape(path)
            ),
            Doubt::MappedMount(mount) => format!(
                "{} is mounted with other owners than it stores, and needs a number for {}",
                point(mount),
                self.subject()
            ),
            Doubt::UnknownMount(path) => format!(
                "nothing says how the file system that holds {} is mounted",
                escape(path)
            ),
            Doubt::Device(path) => {
                format!(
                    "{} is a device, which a control group can refuse",
                    escape(path)
                )
            }
            Doubt::TooDeep(path) => format!(
                "the full path to {} is too long to look at",
                escape(path.file_name().unwrap_or_default())
            ),
            Doubt::RelativeProgram { file, program } => format!(
                "{} names {} without a path, and it is looked for where the process stands, \
                 not in PATH",
                escape(file),
                escape(program)
            ),
            Doubt::Format(path) => format!(
                "{} is neither a program for this processor nor a script with #!. A shell runs it \
                 itself, and the kernel only when it was told how",
                escape(path)
            ),
            Doubt::Hidden(path) => {
                format!("you may not look at {}. Try again as root", escape(path))
            }
            Doubt::Failed { path, message } => {
                format!("cannot look at {}: {}", escape(path), printable(message))
            }
            Doubt::MaybeScript(path) => format!(
                "you may not read {}, and if it is a script, its interpreter has a say",
                escape(path)
            ),
            Doubt::KernelLink(path) => {
                format!("{} leads somewhere else for every process", escape(path))
            }
            Doubt::LinkToLink(path) => format!(
                "with a slash at the end, versions of macOS differ about {}, a link to a link",
                escape(path)
            ),
            Doubt::AccessList(path) => {
                format!("the access list of {} cannot be read in full", escape(path))
            }
            Doubt::Privacy(path) => format!(
                "{} is under the privacy protection of macOS, which decides per program",
                escape(path)
            ),
            Doubt::Integrity(path) => format!(
                "{} is under the system integrity protection of macOS",
                escape(path)
            ),
            Doubt::Sandbox => "a process on macOS can have a sandbox".to_owned(),
        }
    }

    pub(crate) fn advice(&self, advice: &Advice) -> String {
        match advice {
            Advice::RunAs { path, uids } => {
                format!("remove {} as {}", escape(path), self.list(uids))
            }
            Advice::NotAlone { path } => format!(
                "none for {} alone: macOS would forget who may not enter {}",
                self.user(self.subject.uid),
                escape(path)
            ),
            Advice::OpenBelow { path, mount } => format!(
                "open what is below {} to {}: {} does not have to look at the access list of {}",
                point(mount),
                self.user(self.subject.uid),
                escape(&mount.kind),
                escape(path)
            ),
            Advice::NoList { path } => format!(
                "none for {who} alone: {path} takes no access list. Give it to a group of {who}",
                who = self.user(self.subject.uid),
                path = escape(path)
            ),
            Advice::MountOptions(mount) => format!(
                "mount {} with other options: {} stores no owner or mode",
                point(mount),
                escape(&mount.kind)
            ),
            Advice::NeverWritten(mount) => {
                format!("none: {} cannot be written", point(mount))
            }
            Advice::Snapshot(path) => format!(
                "none: {} is in a snapshot. Change the original of it",
                escape(path)
            ),
            Advice::UnitSetting(mount) => {
                let unit = match &self.subject.unit {
                    Some(unit) => escape(unit),
                    None => format!("the unit of {}", self.subject()),
                };
                format!(
                    "change {} in {unit}. Opening {} to {} does not help",
                    hiding_setting(&mount.point),
                    point(mount),
                    self.user(self.subject.uid)
                )
            }
            Advice::LetUnitWrite { path, unit } => format!(
                "add ReadWritePaths={} to {}, when it is one of its settings that forbids this",
                escape(path),
                escape(unit)
            ),
            Advice::EndSwap(path) => format!("end that first: swapoff {}", shell(path)),
            Advice::PrivateKey {
                path,
                owner,
                is_certain,
            } => format!(
                "none: {} {} a private key, and ssh refuses one that others may read. Use it as \
                 {}, or give {} another key",
                escape(path),
                if *is_certain { "is" } else { "may be" },
                self.user(*owner),
                self.user(self.subject.uid)
            ),
            Advice::Replace(path) => {
                format!("none: put a new file in the place of {}", escape(path))
            }
            Advice::MountForProcess(mount) => format!(
                "start {} with {} mounted for writing",
                self.subject(),
                point(mount)
            ),
            Advice::OpenElsewhere { path, mount } => format!(
                "open {} to {} from where {} can be written",
                escape(path),
                self.user(self.subject.uid),
                point(mount)
            ),
            Advice::ExecuteElsewhere(mount) => {
                format!("copy it out of {} and execute that", point(mount))
            }
            Advice::AllowOthers(mount) => {
                format!("mount {} again with the option allow_other", point(mount))
            }
            Advice::AvoidLink(path) => {
                format!("use the path that {} leads to", escape(path))
            }
            Advice::NewSession { groups } => {
                let groups: Vec<String> = groups.iter().map(|gid| self.group(*gid)).collect();
                let what = match self.subject.origin {
                    Origin::Process(_) => "start the process again",
                    Origin::Caller | Origin::Account => "log in again",
                };
                format!(
                    "{what}: {} joined {} after that",
                    self.user(self.subject.uid),
                    and(&groups)
                )
            }
        }
    }

    /// The command that makes a change. Nothing when the account has no name, and
    /// the command takes only names.
    pub(crate) fn command(&self, change: &Change) -> Option<Vec<OsString>> {
        let words = |words: &[&str], path: &Path| {
            let mut command: Vec<OsString> = words.iter().map(OsString::from).collect();
            command.push(match self.root {
                Some(root) => root.join(path.strip_prefix("/").unwrap_or(path)).into(),
                None => path.into(),
            });
            command
        };
        Some(match change {
            Change::Mode {
                path, holder, add, ..
            } => {
                let class = match holder {
                    Holder::Owner | Holder::AnyExecute => 'u',
                    Holder::Group(_) => 'g',
                };
                words(&["chmod", &format!("{class}+{}", add.letters())], path)
            }
            Change::Entries { path, entries, .. } => {
                let entries: Vec<String> = entries.iter().map(|entry| self.posix(*entry)).collect();
                words(&["setfacl", "-m", &entries.join(",")], path)
            }
            Change::Ace {
                path,
                uid,
                words: rights,
                place,
                is_link,
                ..
            } => {
                let entry = format!("user:{} allow {}", self.names.user(*uid)?, rights.join(","));
                let mut command = vec!["chmod"];
                if *is_link {
                    command.push("-h");
                }
                let number = place.map(|place| place.to_string());
                match &number {
                    Some(number) => command.extend(["+a#", number]),
                    None => command.push("+a"),
                }
                command.push(&entry);
                words(&command, path)
            }
            Change::Flag {
                path,
                cleared_by,
                is_back,
                platform,
            } => {
                let program = match platform {
                    Platform::Linux { .. } => "chattr",
                    Platform::MacOs => "chflags",
                };
                let flags = if *is_back {
                    set_again(cleared_by)
                } else {
                    (*cleared_by).to_owned()
                };
                words(&[program, &flags], path)
            }
            Change::Remount {
                mount,
                is_back,
                platform: Platform::MacOs,
            } => {
                let mode = if *is_back { "-r" } else { "-w" };
                words(&["mount", "-u", mode], &mount.point)
            }
            Change::Remount { mount, is_back, .. } => {
                words(&["mount", "-o", &remount(mount, *is_back)], &mount.point)
            }
        })
    }

    /// Who gains from a change besides the user who asks.
    pub(crate) fn others_who_gain(&self, change: &Change) -> Option<String> {
        match change {
            Change::Mode { holder, .. } => match holder {
                Holder::Owner => None,
                Holder::AnyExecute => {
                    Some("its owner and whoever its access list lets execute it".to_owned())
                }
                Holder::Group(gid) => Some(format!("group {}", self.group(*gid))),
            },
            Change::Flag { is_back: false, .. } | Change::Remount { is_back: false, .. } => {
                Some("everybody whom the mode lets".to_owned())
            }
            Change::Entries { .. }
            | Change::Ace { .. }
            | Change::Flag { .. }
            | Change::Remount { .. } => None,
        }
    }

    /// The name, unless `setfacl` could read it as something else.
    fn id(&self, number: u32, name: fn(&N, u32) -> Option<String>) -> String {
        let is_plain = |name: &String| {
            name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
        };
        name(self.names, number)
            .filter(|name| self.root.is_none() && is_plain(name))
            .unwrap_or_else(|| number.to_string())
    }

    fn posix(&self, entry: PosixEntry) -> String {
        let has = entry.perm;
        match entry.tag {
            Tag::User(uid) => format!("u:{}:{has}", self.id(uid, N::user)),
            Tag::Group(gid) => format!("g:{}:{has}", self.id(gid, N::group)),
            Tag::Owner => format!("u::{has}"),
            Tag::OwningGroup => format!("g::{has}"),
            Tag::Mask => format!("m::{has}"),
            Tag::Other => format!("o::{has}"),
        }
    }
}

pub(crate) fn note(note: &Note) -> String {
    match note {
        Note::Interpreter { script, program } => format!(
            "{} is a script, which {} has to read",
            escape(script),
            escape(program)
        ),
        Note::ProtectedFile { path, setting } => format!(
            "{setting} refuses to open {} with O_CREAT, as > in a shell does",
            escape(path)
        ),
        Note::KernelAgrees => {
            "the kernel was asked, and allows what could not be judged".to_owned()
        }
        Note::Profiles => "a program with an AppArmor profile can be refused more".to_owned(),
        Note::Loader { program, loader } => format!(
            "{} is a program that the kernel starts through {}",
            escape(program),
            escape(loader)
        ),
        Note::AskCreate(path) => {
            format!(
                "whether it can be made is the question: pathwhy create {}",
                shell(path)
            )
        }
        Note::OwnTemporary { point, setting } => {
            let reason = setting.map_or_else(String::new, |setting| {
                format!(", which {setting} in its unit gives it")
            });
            format!("the process has a {} of its own{reason}", escape(point))
        }
        Note::ShellRuns(path) => format!(
            "a shell runs {} itself, so a command in a terminal can still work",
            escape(path)
        ),
        Note::DockerProfile => "AppArmor confines the process with docker-default, which refuses \
             more only in /proc and /sys"
            .to_owned(),
    }
}

/// The settings of a unit that can hide this place.
fn hiding_setting(point: &Path) -> &'static str {
    let homes = ["/home", "/root", "/run/user"];
    let logs = ["/dev/kmsg", "/proc/kmsg"];
    if homes.iter().any(|home| point.starts_with(home)) {
        "ProtectHome or InaccessiblePaths"
    } else if logs.iter().any(|log| point == Path::new(log)) {
        "ProtectKernelLogs"
    } else if point.ends_with("lib/modules") {
        "ProtectKernelModules"
    } else {
        "InaccessiblePaths"
    }
}

/// The options that change only whether a mount is read only. The options that
/// hold something back are repeated, because not every `mount` keeps them.
fn remount(mount: &Mount, is_read_only: bool) -> String {
    let mut options = vec!["remount"];
    if !mount.is_read_only_everywhere {
        options.push("bind");
    }
    options.push(if is_read_only { "ro" } else { "rw" });
    for (is_set, option) in [
        (mount.no_setuid, "nosuid"),
        (mount.no_devices, "nodev"),
        (mount.no_exec, "noexec"),
    ] {
        if is_set {
            options.push(option);
        }
    }
    options.join(",")
}

/// The words of `chattr` or `chflags` that set what these clear.
fn set_again(cleared_by: &str) -> String {
    match cleared_by.strip_prefix('-') {
        Some(flag) => format!("+{flag}"),
        None => cleared_by
            .split(',')
            .map(|flag| flag.trim_start_matches("no"))
            .collect::<Vec<_>>()
            .join(","),
    }
}

fn point(mount: &Mount) -> String {
    escape(&mount.point)
}

fn or(names: &[String]) -> String {
    join(names, "or")
}

fn and(names: &[String]) -> String {
    join(names, "and")
}

fn join(names: &[String], word: &str) -> String {
    match names {
        [] => String::new(),
        [name] => name.clone(),
        [first @ .., last] => format!("{} {word} {last}", first.join(", ")),
    }
}

/// The kind of file in the JSON output.
pub(crate) const fn kind(node: &Node) -> &'static str {
    match node.kind {
        Kind::BlockDevice => "block-device",
        Kind::CharacterDevice => "character-device",
        kind => kind.name(),
    }
}

#[cfg(test)]
mod tests;
