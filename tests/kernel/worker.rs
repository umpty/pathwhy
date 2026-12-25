//! A process that lives as one user and tries what it is told.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};

use rustix::fs::{Access, AtFlags, CWD, OFlags};
use rustix::io::Errno;

/// Whom a worker acts as, and how the program is told.
#[derive(Debug, Clone)]
pub(crate) struct Identity {
    pub(crate) name: String,
    pub(crate) uid: u32,
    /// The options that name this identity. None when only `--pid` can.
    pub(crate) options: Vec<String>,
    /// How the worker becomes it, for [`serve`] or as a command to run it with.
    become_it: Vec<String>,
    surroundings: Surroundings,
}

/// What a process sees that others do not.
#[derive(Debug, Clone, Default)]
pub(crate) struct Surroundings {
    /// Lines for a shell in new mounts.
    pub(crate) enter: Option<String>,
    pub(crate) root: Option<PathBuf>,
    /// The users and groups it has numbers for: inside, outside and how many.
    pub(crate) users: Option<&'static str>,
    /// The settings of the unit of systemd that it runs in.
    pub(crate) unit: Vec<String>,
    /// The arguments of `docker run` for a container that it runs in.
    pub(crate) container: Vec<String>,
}

#[cfg(target_os = "linux")]
pub(crate) fn identities() -> Vec<Identity> {
    const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
    const CAP_DAC_OVERRIDE: u64 = 1 << 1;
    const CAP_FOWNER: u64 = 1 << 3;
    let user = |uid: u32, groups: &[u32]| {
        let mut options = vec!["--user".to_owned(), uid.to_string()];
        for group in groups {
            options.extend(["--group".to_owned(), group.to_string()]);
        }
        let groups: Vec<String> = groups.iter().map(ToString::to_string).collect();
        Identity {
            name: format!("uid {uid}"),
            uid,
            options,
            become_it: vec![uid.to_string(), groups.join(","), "0".to_owned()],
            surroundings: Surroundings::default(),
        }
    };
    let with = |uid: u32, group: u32, capabilities: u64, name: &str| Identity {
        name: name.to_owned(),
        uid,
        options: Vec::new(),
        become_it: vec![uid.to_string(), group.to_string(), capabilities.to_string()],
        surroundings: Surroundings::default(),
    };
    let root = Identity {
        name: "root".to_owned(),
        uid: 0,
        options: vec!["--user".to_owned(), "0".to_owned()],
        become_it: vec!["0".to_owned(), "0".to_owned(), u64::MAX.to_string()],
        surroundings: Surroundings::default(),
    };
    vec![
        user(61001, &[62001]),
        user(61002, &[62002, 62001]),
        user(61003, &[62003, 62001, 62002]),
        user(61004, &[62004]),
        root,
        with(0, 0, 0, "root without capabilities"),
        with(61005, 62004, CAP_DAC_READ_SEARCH, "a reader of everything"),
        with(61005, 62004, CAP_DAC_OVERRIDE, "a writer of everything"),
        with(61005, 62004, CAP_FOWNER, "an owner of everything"),
    ]
}

#[cfg(target_os = "macos")]
pub(crate) fn identities() -> Vec<Identity> {
    [("_www", 70), ("_lp", 26), ("daemon", 1), ("root", 0)]
        .into_iter()
        .map(|(name, uid)| Identity {
            name: name.to_owned(),
            uid,
            options: vec!["--user".to_owned(), name.to_owned()],
            become_it: ["sudo", "-n", "-u", name, "--"].map(str::to_owned).to_vec(),
            surroundings: Surroundings::default(),
        })
        .collect()
}

#[cfg(target_os = "linux")]
impl Identity {
    /// Somebody in surroundings of their own.
    pub(crate) fn of(uid: u32, gid: u32, capabilities: u64, surroundings: Surroundings) -> Self {
        Self {
            name: format!("uid {uid}"),
            uid,
            options: ["--user", &uid.to_string(), "--group", &gid.to_string()]
                .map(str::to_owned)
                .to_vec(),
            become_it: vec![uid.to_string(), gid.to_string(), capabilities.to_string()],
            surroundings,
        }
    }

    /// The same in a container with this name.
    pub(crate) fn command_in(&self, name: &str, programs: &Path, program: &str) -> Command {
        let mut command = Command::new("docker");
        command
            .args(["exec", name])
            .arg(programs.join("worker"))
            .arg("--as")
            .args(&self.become_it)
            .arg(programs.join(program));
        command
    }

    /// A command that runs a program as this identity with everything that the
    /// process with this number sees.
    pub(crate) fn command_beside(&self, pid: &str, programs: &Path, program: &str) -> Command {
        let mut command = Command::new("nsenter");
        command.args(["--target", pid, "--mount", "--root", "--wd=/"]);
        if self.surroundings.users.is_some() {
            command.args(["--user", "--setuid=0", "--setgid=0"]);
        }
        command
            .arg(programs.join("worker"))
            .arg("--as")
            .args(&self.become_it)
            .arg(programs.join(program));
        command
    }
}

impl Identity {
    /// A command that runs this program with the identity.
    pub(crate) fn command(&self, program: &Path) -> Command {
        if cfg!(target_os = "macos") {
            let mut command = Command::new(&self.become_it[0]);
            command.args(&self.become_it[1..]).arg(program);
            command
        } else {
            let own = std::env::current_exe().expect("this program has a path");
            let mut command = Command::new(own);
            command.arg("--as").args(&self.become_it).arg(program);
            command
        }
    }
}

impl Identity {
    /// A command that starts a worker, in its surroundings when it has some.
    fn start(&self, program: &Path) -> Command {
        let Surroundings {
            enter,
            root,
            users,
            unit,
            container,
        } = &self.surroundings;
        let mut lines = String::new();
        let mut command = if !unit.is_empty() {
            let mut command = Command::new("systemd-run");
            command.args(["--pipe", "--quiet", "--collect"]);
            for setting in unit {
                command.args(["--property", setting]);
            }
            command.arg(program);
            command
        } else if !container.is_empty() {
            let mut command = Command::new("docker");
            command.arg("run").args(container).arg(program);
            command
        } else if enter.is_some() || users.is_some() {
            let mut command = Command::new("unshare");
            if let Some(enter) = enter {
                command.args(["--mount", "--propagation", "private"]);
                lines.push_str(enter);
                lines.push('\n');
            }
            if users.is_some() {
                command.args(["--user", "--keep-caps"]);
                lines.push_str("echo ready; read go\n");
            }
            lines.push_str("exec \"$@\"");
            command.args(["sh", "-ec", &lines, "sh"]).arg(program);
            command
        } else {
            Command::new(program)
        };
        command.arg("--worker").args(&self.become_it).args(root);
        command
    }
}

/// Becomes somebody and then another program, which the arguments name.
pub(crate) fn become_and_run() -> ExitCode {
    use std::os::unix::process::CommandExt;
    const OWN_ARGUMENTS: usize = 5;
    become_somebody();
    let mut arguments = std::env::args_os().skip(OWN_ARGUMENTS);
    let program = arguments.next().expect("the program is named");
    let error = Command::new(program).args(arguments).exec();
    panic!("the program does not start: {error}");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Task {
    Read,
    Write,
    Enter,
    Execute,
    /// Changes nothing, though the kernel refuses it like any other change.
    Resize,
    MakeFile,
    MakeDirectory,
    Unlink,
    RemoveDirectory,
    AskRead,
    AskWrite,
    AskExecute,
}

const TASKS: [Task; 12] = [
    Task::Read,
    Task::Write,
    Task::Enter,
    Task::Execute,
    Task::Resize,
    Task::MakeFile,
    Task::MakeDirectory,
    Task::Unlink,
    Task::RemoveDirectory,
    Task::AskRead,
    Task::AskWrite,
    Task::AskExecute,
];

pub(crate) struct Worker {
    pub(crate) identity: Identity,
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    pid: u32,
}

impl Worker {
    /// Starts `program`, a copy of this one that every user can reach.
    pub(crate) fn start(identity: Identity, program: &Path) -> Self {
        let mut command = if cfg!(target_os = "macos") {
            let mut command = Command::new(&identity.become_it[0]);
            command
                .args(&identity.become_it[1..])
                .arg(program)
                .arg("--worker");
            command
        } else {
            identity.start(program)
        };
        let mut child = command
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the worker starts");
        let mut input = child.stdin.take().expect("it is a pipe");
        let mut output = BufReader::new(child.stdout.take().expect("it is a pipe"));
        let mut line = String::new();
        if let Some(users) = identity.surroundings.users {
            output.read_line(&mut line).expect("the shell is ready");
            line.clear();
            let map = users.replace(' ', "\n").replace(':', " ");
            for name in ["uid_map", "gid_map"] {
                std::fs::write(format!("/proc/{}/{name}", child.id()), format!("{map}\n"))
                    .expect("root maps users");
            }
            writeln!(input, "go").expect("the shell waits");
        }
        output
            .read_line(&mut line)
            .expect("the worker says its number");
        let pid = line.trim().parse().expect("the worker says its number");
        Self {
            identity,
            child,
            input,
            output,
            pid,
        }
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// The name of the error, or `done`.
    pub(crate) fn run(&mut self, task: Task, path: &Path) -> String {
        let place = TASKS
            .iter()
            .position(|known| *known == task)
            .expect("every task is in the list");
        // From one, because a zero ends the request.
        let mut request = vec![u8::try_from(place + 1).expect("there are few tasks")];
        request.extend(path.as_os_str().as_bytes());
        request.push(0);
        self.input
            .write_all(&request)
            .expect("the worker is running");
        let mut line = String::new();
        self.output
            .read_line(&mut line)
            .expect("the worker is running");
        line.trim().to_owned()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The life of a worker: become somebody, then do every task on stdin.
pub(crate) fn serve() {
    become_somebody();
    let mut out = io::stdout().lock();
    let mut input = io::stdin().lock();
    writeln!(out, "{}", std::process::id()).expect("somebody reads");
    out.flush().expect("somebody reads");
    loop {
        let mut request = Vec::new();
        input.read_until(0, &mut request).expect("somebody writes");
        let Some((task, path)) = request.split_first() else {
            return;
        };
        let path = path.strip_suffix(&[0]).unwrap_or(path);
        let path = PathBuf::from(OsString::from_vec(path.to_vec()));
        let answer = match perform(TASKS[usize::from(*task) - 1], &path) {
            Ok(()) => "done".to_owned(),
            Err(error) => name(&error),
        };
        writeln!(out, "{answer}").expect("somebody reads");
        out.flush().expect("somebody reads");
    }
}

#[cfg(target_os = "macos")]
fn become_somebody() {}

#[cfg(target_os = "linux")]
fn become_somebody() {
    use rustix::process::{Gid, Uid};
    use rustix::thread;
    let mut arguments = std::env::args().skip(2);
    let mut next = || arguments.next().expect("a worker takes three arguments");
    let uid: u32 = next().parse().expect("the user is a number");
    let groups: Vec<Gid> = next()
        .split(',')
        .map(|group| Gid::from_raw(group.parse().expect("a group is a number")))
        .collect();
    let capabilities: u64 = next().parse().expect("the capabilities are a number");
    let id = Uid::from_raw(uid);
    if std::env::args().nth(1).as_deref() == Some("--worker")
        && let Some(root) = arguments.next()
    {
        rustix::process::chroot(root).expect("root changes the root");
        rustix::process::chdir("/").expect("it is there");
    }
    thread::set_thread_groups(&groups).expect("root sets groups");
    thread::set_thread_res_gid(groups[0], groups[0], groups[0]).expect("root sets a group");
    if uid != 0 && capabilities != 0 {
        thread::set_keep_capabilities(true).expect("root keeps capabilities");
    }
    thread::set_thread_res_uid(id, id, id).expect("root sets a user");
    if capabilities != u64::MAX {
        let wanted = thread::CapabilitySet::from_bits_retain(capabilities);
        let sets = thread::CapabilitySets {
            effective: wanted,
            permitted: wanted,
            inheritable: thread::CapabilitySet::empty(),
        };
        thread::set_capabilities(None, sets).expect("capabilities can be dropped");
    }
}

fn perform(task: Task, path: &Path) -> io::Result<()> {
    let ask =
        |access| rustix::fs::accessat(CWD, path, access, AtFlags::EACCESS).map_err(io::Error::from);
    match task {
        Task::Read => OpenOptions::new()
            .read(true)
            .custom_flags(nonblocking())
            .open(path)
            .map(drop),
        Task::Write => match OpenOptions::new()
            .write(true)
            .custom_flags(nonblocking())
            .open(path)
        {
            // Nobody reads from the pipe, which is asked after the permissions.
            Err(error) if error.raw_os_error() == Some(Errno::NXIO.raw_os_error()) => Ok(()),
            result => result.map(drop),
        },
        Task::Resize => {
            let file = OpenOptions::new().write(true).open(path)?;
            file.set_len(file.metadata()?.len())
        }
        Task::Enter => {
            rustix::process::chdir(path)?;
            rustix::process::chdir("/").map_err(io::Error::from)
        }
        Task::Execute => {
            let status = Command::new(path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            // A shell that may not read its script says so with a status.
            if status.success() {
                Ok(())
            } else {
                Err(Errno::ACCESS.into())
            }
        }
        Task::MakeFile => OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map(drop),
        Task::MakeDirectory => std::fs::create_dir(path),
        Task::Unlink => std::fs::remove_file(path),
        Task::RemoveDirectory => std::fs::remove_dir(path),
        Task::AskRead => ask(Access::READ_OK),
        Task::AskWrite => ask(Access::WRITE_OK),
        Task::AskExecute => ask(Access::EXEC_OK),
    }
}

/// `O_NONBLOCK`, so that a pipe without another end does not stop the worker.
fn nonblocking() -> i32 {
    i32::try_from(OFlags::NONBLOCK.bits()).expect("it is a small number")
}

fn name(error: &io::Error) -> String {
    let names = [
        (Errno::ACCESS, "EACCES"),
        (Errno::PERM, "EPERM"),
        (Errno::ROFS, "EROFS"),
        (Errno::NOENT, "ENOENT"),
        (Errno::NOTDIR, "ENOTDIR"),
        (Errno::LOOP, "ELOOP"),
        (Errno::EXIST, "EEXIST"),
        (Errno::NOTEMPTY, "ENOTEMPTY"),
        (Errno::BUSY, "EBUSY"),
        (Errno::INVAL, "EINVAL"),
        (Errno::NAMETOOLONG, "ENAMETOOLONG"),
        (Errno::ISDIR, "EISDIR"),
        (Errno::NXIO, "ENXIO"),
        (Errno::NOEXEC, "ENOEXEC"),
        (Errno::OVERFLOW, "EOVERFLOW"),
        (Errno::TXTBSY, "ETXTBSY"),
        (Errno::OPNOTSUPP, "EOPNOTSUPP"),
    ];
    names
        .iter()
        .find(|(known, _)| error.raw_os_error() == Some(known.raw_os_error()))
        .map_or_else(|| error.to_string(), |(_, name)| (*name).to_owned())
}
