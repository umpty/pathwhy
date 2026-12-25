//! Places that random trees do not lead to: a root, mounts or users of its own.
//!
//! Each one is made by hand, and the same rule holds: what the program allows has
//! to work, and what it denies has to fail with the error it names.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::say;
use crate::tree::PROGRAM;
use crate::worker::{Identity, Surroundings, Task, Worker};

/// Whether an answer is due, or `unknown` is one too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    Answer,
    AnswerOrUnknown,
}

use Due::{Answer, AnswerOrUnknown};

type Question = (&'static str, Task, &'static str, Due);

struct Place {
    name: &'static str,
    /// Run by root, with the directory of the place in `$P` and that of the
    /// programs in `$B`.
    prepare: &'static str,
    /// Run in new mounts that only the process sees.
    enter: &'static str,
    /// The root of the process, under the directory of the place.
    root: Option<&'static str>,
    /// The users that it has numbers for: inside, outside and how many.
    users: Option<&'static str>,
    /// The settings of a unit of systemd that the process runs in.
    unit: &'static [&'static str],
    /// The arguments of `docker run` for a container that the process runs in.
    container: &'static [&'static str],
    /// A condition for a shell. Without it the place is left out, unless every place
    /// is wanted.
    needs: &'static str,
    /// What the answers have to say, each at least once.
    tells: &'static [&'static str],
    who: &'static [(u32, u32, u64)],
    /// The paths start at the root of the process, or else in the place.
    questions: &'static [Question],
}

const PLAIN: Place = Place {
    name: "",
    prepare: "",
    enter: "",
    root: None,
    users: None,
    unit: &[],
    container: &[],
    needs: "true",
    tells: &[],
    who: &[(61001, 62001, 0), (0, 0, u64::MAX)],
    questions: &[],
};

const PLACES: &[Place] = &[
    Place {
        name: "a root inside a mount that its table leaves out",
        prepare: "mkdir $P/m; mount -t tmpfs none $P/m; J=$P/m/jail; mkdir $J $J/usr $J/proc \
            $J/programs $J/etc $J/dev; ln -s usr/lib $J/lib; ln -s usr/lib64 $J/lib64; \
            ln -s usr/bin $J/bin; echo x > $J/open; chmod 666 $J/open; mkdir -m 777 $J/box; \
            cp $B/sample $J/run; chmod 755 $J $J/run; mount --bind /usr $J/usr; mknod -m 666 $J/dev/null c 1 3; \
            mount -t proc none $J/proc; mount --bind $B $J/programs; chmod 755 $P/m; \
            mount -o remount,ro,noexec $P/m",
        root: Some("m/jail"),
        questions: &[
            ("read", Task::Read, "/open", Answer),
            ("write", Task::Write, "/open", Answer),
            ("create", Task::MakeFile, "/box/new", Answer),
            ("execute", Task::Execute, "/run", Answer),
            ("execute", Task::Execute, "/usr/bin/true", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a read-only snapshot of btrfs",
        prepare: "truncate -s 200M $P/image; mkfs.btrfs -q $P/image; mkdir $P/m; \
            mount -o loop $P/image $P/m; btrfs -q subvolume create $P/m/live; \
            echo x > $P/m/live/f; mkdir -m 777 $P/m/live/d; echo x > $P/m/live/d/f; \
            chown -R 61001 $P/m/live; chmod 666 $P/m/live/f; \
            btrfs -q subvolume snapshot -r $P/m/live $P/m/kept; chmod 755 $P/m",
        questions: &[
            ("read", Task::Read, "m/kept/f", Answer),
            ("write", Task::Write, "m/kept/f", Answer),
            ("create", Task::MakeFile, "m/kept/d/new", Answer),
            ("delete", Task::Unlink, "m/kept/d/f", Answer),
            ("write", Task::Write, "m/live/f", Answer),
            ("create", Task::MakeFile, "m/live/d/new", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "users without a number, where nobody has one",
        prepare: "cd $P; for mode in 600 004 040 060 666; do echo x > f$mode; chown 61005:62005 f$mode; \
            chmod $mode f$mode; done; mkdir -m 1777 tmp; echo x > tmp/theirs; \
            chown 61005:62005 tmp/theirs; chown 61006 tmp; ln -s ../f666 tmp/link; \
            chown -h 61005 tmp/link; echo x > mine; chown 165534:165534 mine; chmod 600 mine",
        users: Some("0:100000:1000 65534:165534:1"),
        who: &[(65534, 65534, 0), (0, 0, u64::MAX), (7, 7, 0)],
        questions: &[
            ("read", Task::Read, "f600", AnswerOrUnknown),
            ("read", Task::Read, "f004", AnswerOrUnknown),
            ("read", Task::Read, "f040", AnswerOrUnknown),
            ("write", Task::Write, "f060", AnswerOrUnknown),
            ("write", Task::Write, "f666", AnswerOrUnknown),
            ("delete", Task::Unlink, "tmp/theirs", AnswerOrUnknown),
            ("read", Task::Read, "tmp/link", AnswerOrUnknown),
            ("read", Task::Read, "mine", AnswerOrUnknown),
        ],
        ..PLAIN
    },
    Place {
        name: "users without a number, and nobody has none",
        prepare: "cd $P; for mode in 600 004 666; do echo x > f$mode; chown 61005:62005 f$mode; \
            chmod $mode f$mode; done",
        users: Some("0:100000:1000"),
        who: &[(0, 0, u64::MAX), (7, 7, 0)],
        questions: &[
            ("read", Task::Read, "f600", Answer),
            ("read", Task::Read, "f004", Answer),
            ("write", Task::Write, "f666", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a mount that maps users",
        prepare: "mkdir $P/from $P/to; cd $P/from; echo x > other; chown 300000:300000 other; \
            chmod 666 other; echo x > private; chown 300000:300000 private; chmod 604 private; \
            echo x > mine; chown 200500:200500 mine; chmod 600 mine; mkdir -m 777 box; \
            chown 200500 box; chmod 755 $P/from; \
            mount --bind -o X-mount.idmap=b:200000:61000:1000 $P/from $P/to",
        who: &[
            (61500, 61500, 0),
            (61001, 62001, 0),
            (65534, 65534, 0),
            (0, 0, u64::MAX),
        ],
        questions: &[
            ("read", Task::Read, "to/mine", Answer),
            ("write", Task::Write, "to/mine", Answer),
            ("read", Task::Read, "to/other", AnswerOrUnknown),
            ("write", Task::Write, "to/other", AnswerOrUnknown),
            ("read", Task::Read, "to/private", AnswerOrUnknown),
            ("create", Task::MakeFile, "to/box/new", AnswerOrUnknown),
            ("delete", Task::Unlink, "to/box/gone", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a mount that follows no links",
        prepare: "mkdir -p $P/m/d; echo x > $P/m/d/f; ln -s d/f $P/m/link; ln -s d $P/m/way; \
            ln -s $P/m/d/f $P/in; mount --bind $P/m $P/m; \
            mount -o remount,bind,nosymfollow $P/m",
        questions: &[
            ("read", Task::Read, "m/d/f", Answer),
            ("read", Task::Read, "m/link", Answer),
            ("read", Task::Read, "m/way/f", Answer),
            ("read", Task::Read, "in", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a file deeper than a path is long",
        prepare: "cd $P; n=$(printf %0200d 0); long=$n; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do \
            long=$long/$n; done; mkdir -p $long; ln -s $long a; cd -P a; mkdir -p $long; \
            ln -s $long b; cd -P b; echo x > f; mkdir -m 777 d",
        questions: &[
            ("read", Task::Read, "a/b/f", AnswerOrUnknown),
            ("write", Task::Write, "a/b/f", AnswerOrUnknown),
            ("create", Task::MakeFile, "a/b/d/new", AnswerOrUnknown),
        ],
        ..PLAIN
    },
    Place {
        name: "files that no kernel runs",
        prepare: "cd $P; : > empty; echo '#!' > bare; echo '#!  ' > blank; \
            printf '#!python3\\nprint(1)\\n' > relative; echo 'exit 0' > text; \
            cp $B/loader-gone $B/loader-closed .; cp $B/sample good; chmod 755 *",
        questions: &[
            ("execute", Task::Execute, "good", Answer),
            ("execute", Task::Execute, "empty", Answer),
            ("execute", Task::Execute, "bare", Answer),
            ("execute", Task::Execute, "blank", Answer),
            ("execute", Task::Execute, "relative", AnswerOrUnknown),
            ("execute", Task::Execute, "text", AnswerOrUnknown),
            ("execute", Task::Execute, "loader-gone", Answer),
            ("execute", Task::Execute, "loader-closed", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a device that a control group can refuse",
        prepare: "mknod -m 666 $P/fuse c 10 229; mknod -m 666 $P/null c 1 3; mknod -m 600 $P/closed c 10 229",
        questions: &[
            ("read", Task::Read, "null", Answer),
            ("read", Task::Read, "fuse", AnswerOrUnknown),
            ("write", Task::Write, "fuse", AnswerOrUnknown),
        ],
        ..PLAIN
    },
    Place {
        name: "a home that systemd hides",
        prepare: "mkdir -p $P/run/systemd/inaccessible/dir $P/home/ann; echo x > $P/home/ann/f; \
            chmod 0 $P/run/systemd/inaccessible/dir",
        enter: "mount --bind $P/run/systemd/inaccessible/dir $P/home",
        questions: &[
            ("read", Task::Read, "home/ann/f", Answer),
            ("write", Task::Write, "home/ann/f", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "mounts of its own",
        prepare: "mkdir -m 777 $P/data; echo x > $P/data/f; chmod 666 $P/data/f; mkdir $P/tmp; \
            echo x > $P/tmp/f",
        enter: "mount --bind $P/data $P/data; mount -o remount,bind,ro $P/data; \
            mount -t tmpfs none $P/tmp",
        questions: &[
            ("read", Task::Read, "data/f", Answer),
            ("write", Task::Write, "data/f", Answer),
            ("create", Task::MakeFile, "data/new", Answer),
            ("read", Task::Read, "tmp/f", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a unit that systemd shields",
        prepare: "mkdir -p /home/pathwhy $P/hidden $P/kept; chmod 777 $P/kept; \
            for f in /home/pathwhy/f /tmp/pathwhy-outside $P/hidden/f $P/kept/f; do \
            echo x > $f; chmod 666 $f; done",
        needs: "test -d /run/systemd/system",
        unit: &[
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "InaccessiblePaths=$P/hidden",
            "ReadOnlyPaths=$P/kept",
            "BindPaths=$B",
        ],
        tells: &[
            "change ProtectHome or InaccessiblePaths in run-",
            "change InaccessiblePaths in run-",
            "add ReadWritePaths=",
            "which PrivateTmp in its unit gives it",
        ],
        questions: &[
            ("read", Task::Read, "/home/pathwhy/f", Answer),
            ("read", Task::Read, "/tmp/pathwhy-outside", Answer),
            ("read", Task::Read, "hidden/f", Answer),
            ("read", Task::Read, "kept/f", Answer),
            ("write", Task::Write, "kept/f", Answer),
            ("create", Task::MakeFile, "kept/new", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a unit with an empty home",
        prepare: "mkdir -p /home/pathwhy; echo x > /home/pathwhy/f; chmod 644 /home/pathwhy/f",
        needs: "test -d /run/systemd/system",
        unit: &["ProtectHome=tmpfs", "BindPaths=$B"],
        tells: &["which ProtectHome=tmpfs in its unit gives it"],
        questions: &[
            ("read", Task::Read, "/home/pathwhy/f", Answer),
            ("read", Task::Read, "/home", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a unit whose control group refuses devices",
        prepare: "mknod -m 666 $P/fuse c 10 229; mknod -m 666 $P/null c 1 3",
        needs: "test -d /run/systemd/system",
        unit: &["DevicePolicy=closed"],
        tells: &["which a control group can refuse"],
        questions: &[
            ("read", Task::Read, "null", Answer),
            ("read", Task::Read, "fuse", AnswerOrUnknown),
            ("write", Task::Write, "fuse", AnswerOrUnknown),
        ],
        ..PLAIN
    },
    Place {
        name: "a container of Docker",
        prepare: "echo x > $P/f; chmod 644 $P/f; mkdir -m 777 $P/box; mknod -m 666 $P/fuse c 10 229",
        needs: "command -v docker && test -S /var/run/docker.sock",
        container: &[
            "--rm",
            "--interactive",
            "--pid=host",
            "--name=pathwhy-place",
            "--volume=$B:$B",
            "--workdir=/",
            "ubuntu:24.04",
        ],
        tells: &["confines the process with docker-default"],
        questions: &[
            ("read", Task::Read, "/etc/passwd", Answer),
            ("write", Task::Write, "/etc/passwd", Answer),
            ("read", Task::Read, "/etc/shadow", Answer),
            ("execute", Task::Execute, "/usr/bin/true", Answer),
            ("read", Task::Read, "f", Answer),
            ("create", Task::MakeFile, "box/new", Answer),
            ("read", Task::Read, "fuse", AnswerOrUnknown),
            (
                "write",
                Task::Write,
                "/proc/sys/kernel/hostname",
                AnswerOrUnknown,
            ),
        ],
        ..PLAIN
    },
    Place {
        name: "disks that mergerfs puts together",
        prepare: "mkdir -p $P/closed/films $P/listed/songs $P/open/box $P/pool; cd $P; \
            for f in closed/films/f listed/songs/f open/f open/box/f; do echo x > $f; \
            chmod 666 $f; done; echo x > open/private; chmod 600 open/private; \
            chmod 777 open/box closed/films; setfacl -m u:61001:--- listed/songs/f; \
            echo x > open/lent; chmod 600 open/lent; setfacl -m u:61001:rw- open/lent; \
            mergerfs -o allow_other,minfreespace=0 $P/open:$P/closed:$P/listed $P/pool; chmod 700 closed",
        questions: &[
            ("read", Task::Read, "pool/films/f", AnswerOrUnknown),
            ("write", Task::Write, "pool/films/f", AnswerOrUnknown),
            ("create", Task::MakeFile, "pool/films/new", AnswerOrUnknown),
            ("delete", Task::Unlink, "pool/films/f", AnswerOrUnknown),
            ("read", Task::Read, "pool/songs/f", AnswerOrUnknown),
            ("read", Task::Read, "pool/lent", AnswerOrUnknown),
            ("read", Task::Read, "pool/f", AnswerOrUnknown),
            ("read", Task::Read, "pool/private", AnswerOrUnknown),
            ("create", Task::MakeFile, "pool/box/new", AnswerOrUnknown),
        ],
        ..PLAIN
    },
    Place {
        name: "a directory that bindfs shows again",
        prepare: "mkdir -p $P/from/box $P/to $P/mine; cd $P/from; for f in f lent kept box/f; do \
            echo x > $f; chmod 604 $f; done; chmod 777 box; chmod 600 lent; \
            setfacl -m u:61001:rw- lent; setfacl -m u:61001:--- kept; \
            bindfs $P/from $P/to; bindfs --mirror=61001 $P/from $P/mine",
        questions: &[
            ("read", Task::Read, "to/f", AnswerOrUnknown),
            ("read", Task::Read, "to/lent", AnswerOrUnknown),
            ("read", Task::Read, "to/kept", AnswerOrUnknown),
            ("write", Task::Write, "to/f", AnswerOrUnknown),
            ("delete", Task::Unlink, "to/box/f", AnswerOrUnknown),
            ("read", Task::Read, "mine/lent", AnswerOrUnknown),
            ("write", Task::Write, "mine/f", AnswerOrUnknown),
        ],
        ..PLAIN
    },
    Place {
        name: "a file with fs-verity",
        prepare: "truncate -s 20M $P/image; mkfs.ext4 -q -O verity $P/image; mkdir $P/m; \
            mount -o loop $P/image $P/m; chmod 755 $P/m; echo x > $P/m/f; \
            fsverity enable $P/m/f; chmod 666 $P/m/f",
        needs: "command -v fsverity && test -e /sys/fs/ext4/features/verity",
        questions: &[
            ("read", Task::Read, "m/f", Answer),
            ("write", Task::Write, "m/f", Answer),
            ("delete", Task::Unlink, "m/f", Answer),
        ],
        ..PLAIN
    },
    Place {
        name: "a file in use as swap",
        prepare: "dd if=/dev/zero of=$P/swap bs=1M count=2 status=none; chmod 600 $P/swap; \
            mkswap -q $P/swap; chmod 666 $P/swap; swapon $P/swap 2> /dev/null; chmod 777 $P",
        // Never on a machine that is shared.
        needs: "false",
        questions: &[
            ("read", Task::Read, "swap", Answer),
            ("write", Task::Resize, "swap", Answer),
            ("delete", Task::Unlink, "swap", Answer),
        ],
        ..PLAIN
    },
];

/// Returns how many answers were wrong.
pub(crate) fn compare(base: &Path, worker: &Path, wants_all: bool) -> u64 {
    prepare_programs(base);
    let mut wrong = 0;
    for (number, place) in PLACES.iter().enumerate() {
        let is_possible = Command::new("sh")
            .args(["-c", place.needs])
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !is_possible && !wants_all {
            say(&format!("LEFT OUT, not possible here: {}", place.name));
            continue;
        }
        wrong += compare_place(base, worker, place, &base.join(format!("p{number}")));
    }
    wrong
}

fn compare_place(base: &Path, program: &Path, place: &Place, directory: &Path) -> u64 {
    fs::create_dir(directory).expect("root may do that");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).expect("root may do that");
    let script = |lines: &str| {
        let (place, programs) = (directory.display(), base.display());
        format!("set -e; P={place}; B={programs}; {lines}")
    };
    let named = |text: &str| {
        text.replace("$P", &directory.display().to_string())
            .replace("$B", &base.display().to_string())
    };
    let status = Command::new("sh")
        .args(["-c", &script(place.prepare)])
        .status()
        .expect("there is a shell");
    assert!(status.success(), "{} cannot be made", place.name);
    let mut wrong = 0;
    let mut judged = 0;
    let mut told = String::new();
    for &(uid, gid, capabilities) in place.who {
        let surroundings = Surroundings {
            enter: (!place.enter.is_empty()).then(|| script(place.enter)),
            root: place.root.map(|root| directory.join(root)),
            users: place.users,
            unit: place.unit.iter().map(|setting| named(setting)).collect(),
            container: place.container.iter().map(|word| named(word)).collect(),
        };
        let identity = Identity::of(uid, gid, capabilities, surroundings);
        let mut worker = Worker::start(identity.clone(), program);
        for &(action, task, path, due) in place.questions {
            let path = match place.root {
                Some(_) => PathBuf::from(path),
                None => directory.join(path),
            };
            let real = attempt(&mut worker, task, &path);
            for (asker, mut command, options) in askers(base, place, &identity, &worker) {
                let answer = ask(command.arg(action).args(options).arg("--json").arg(&path));
                told.push_str(&answer.to_string());
                let verdict = answer["verdict"].as_str().unwrap_or("nothing");
                let is_right = match verdict {
                    "allowed" => real == "done",
                    "denied" => {
                        let first = &answer["blockers"][0];
                        let told = answer["unjudged"].as_array().map_or(&[][..], Vec::as_slice);
                        // A file system with rules of its own, such as /proc, is asked
                        // before its mount, and can refuse with another error.
                        let may_refuse_first = first["rule"] == "read-only-mount"
                            && told.iter().any(|doubt| doubt["what"] == "file-system");
                        // The kernel may know better only where a doubt was told.
                        if may_refuse_first || first["rule"] == "unexplained" {
                            !told.is_empty() && real != "done"
                        } else {
                            first["error"] == real.as_str()
                        }
                    }
                    "unknown" => {
                        let may_hide = asker == "itself" && place.container.is_empty();
                        due == AnswerOrUnknown || may_hide
                    }
                    _ => false,
                };
                judged += u64::from(verdict != "unknown");
                if !is_right {
                    wrong += 1;
                    say(&format!(
                        "WRONG in {}: {} by {asker} {action} {}\n  kernel: {real}\n  answer: {verdict} {} {}",
                        place.name,
                        identity.name,
                        path.display()
                            .to_string()
                            .chars()
                            .take(200)
                            .collect::<String>(),
                        answer["blockers"],
                        answer["unjudged"],
                    ));
                }
            }
        }
        drop(worker);
        if !place.container.is_empty() {
            let _ = Command::new("docker")
                .args(["rm", "--force", "pathwhy-place"])
                .output();
        }
    }
    for text in place.tells {
        if !told.contains(text) {
            wrong += 1;
            say(&format!("WRONG in {}: nothing says {text:?}", place.name));
        }
    }
    say(&format!("{judged} answers in {}", place.name));
    let _ = Command::new("sh")
        .args(["-c", &script("swapoff $P/swap 2> /dev/null")])
        .status();
    let mounts = format!(
        "grep -o ' {}[^ ]*' /proc/self/mountinfo | sort -r | while read -r m; do umount -l \"$m\"; done",
        directory.display()
    );
    let _ = Command::new("sh").args(["-c", &mounts]).status();
    let _ = Command::new("rm").arg("-rf").arg(directory).status();
    wrong
}

/// The ways to ask about a process that make sense for a place.
fn askers(
    base: &Path,
    place: &Place,
    identity: &Identity,
    worker: &Worker,
) -> Vec<(&'static str, Command, Vec<String>)> {
    let pid = worker.pid().to_string();
    let program = || Command::new(base.join(PROGRAM));
    let about = vec!["--pid".to_owned(), pid.clone()];
    let mut askers = vec![("root about the process", program(), about)];
    let is_like_everybody = place.enter.is_empty()
        && place.root.is_none()
        && place.users.is_none()
        && place.unit.is_empty()
        && place.container.is_empty();
    if is_like_everybody {
        let options = identity.options.clone();
        askers.push(("root about the user", program(), options));
    }
    let inside = if place.root.is_some() {
        PathBuf::from("/programs")
    } else {
        base.to_owned()
    };
    // Nobody can be put into the control group of a unit.
    if place.unit.is_empty() {
        let command = if place.container.is_empty() {
            identity.command_beside(&pid, &inside, PROGRAM)
        } else {
            identity.command_in("pathwhy-place", &inside, PROGRAM)
        };
        askers.push(("itself", command, Vec::new()));
    }
    askers
}

fn ask(command: &mut Command) -> Value {
    let output = command.output().expect("the program runs");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        say(&format!(
            "  no answer: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
        Value::Null
    })
}

/// Tries it, and puts back what it made or removed, through the root and the
/// mounts of the process.
fn attempt(worker: &mut Worker, task: Task, path: &Path) -> String {
    let outside = PathBuf::from(format!("/proc/{}/root{}", worker.pid(), path.display()));
    let kept = PathBuf::from(format!("/dev/shm/pathwhy-{}", worker.pid()));
    let copy = |from: &Path, to: &Path| {
        let _ = Command::new("cp").arg("-a").arg(from).arg(to).output();
    };
    if task == Task::Unlink {
        copy(&outside, &kept);
    }
    let answer = worker.run(task, path);
    if answer == "done" && task == Task::MakeFile {
        fs::remove_file(&outside).expect("root may do that");
    } else if answer == "done" && task == Task::Unlink {
        copy(&kept, &outside);
    }
    let _ = fs::remove_file(&kept);
    answer
}

/// Copies of the sample whose loader is missing, and is no program.
fn prepare_programs(base: &Path) {
    const LONGEST: usize = 27;
    let sample = fs::read(base.join("sample")).expect("it was just made");
    let start = sample
        .windows(4)
        .position(|bytes| bytes == b"/lib")
        .expect("it names a loader");
    let length = sample[start..]
        .iter()
        .position(|byte| *byte == 0)
        .expect("the name ends");
    for (name, loader) in [
        ("loader-gone", "/dev/shm/pw-gone"),
        ("loader-closed", "/dev/shm/pw-closed"),
    ] {
        assert!(
            length <= LONGEST && loader.len() < length,
            "the loader has room"
        );
        let mut changed = sample.clone();
        changed[start..start + length].fill(0);
        changed[start..start + loader.len()].copy_from_slice(loader.as_bytes());
        fs::write(base.join(name), changed).expect("there is space");
    }
    fs::write("/dev/shm/pw-closed", "").expect("there is space");
}
