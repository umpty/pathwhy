use super::*;
use crate::acl::AccessList;
use crate::node::{Enforcement, Fuse, Kind, Meaning};
use crate::program::tests::{for_another, with_loader};
use crate::sample::{ANN, BOB, DEV, LINUX, Machine, OPS, blockers, node, root, user};
use crate::subject::{Capabilities, Reach};

fn bob() -> Subject {
    user(BOB, &[OPS])
}

#[test]
fn every_directory_on_the_way_counts() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/a", 0o750, ANN, DEV);
    machine.directory("/srv/a/b", 0o755, ANN, DEV);
    machine.file("/srv/a/b/f", 0o600, ANN, DEV);
    let judgement = machine.judge(&bob(), Action::Read, "/srv/a/b/f");
    assert_eq!(judgement.verdict(), Verdict::Denied);
    assert_eq!(
        blockers(&judgement),
        [("mode", "/srv/a"), ("mode", "/srv/a/b/f")]
    );
    let steps: Vec<&Path> = judgement
        .steps
        .iter()
        .map(|step| step.path.as_path())
        .collect();
    let expected = ["/", "/srv", "/srv/a", "/srv/a/b", "/srv/a/b/f"].map(Path::new);
    assert_eq!(steps, expected);
    let ann = machine.judge(&user(ANN, &[]), Action::Read, "/srv/a/b/f");
    assert_eq!(ann.verdict(), Verdict::Allowed);
}

#[test]
fn a_directory_is_listed_filled_and_entered() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/box", 0o713, ANN, DEV);
    for (action, path, allowed) in [
        (Action::Read, "/srv/box", false),
        (Action::Write, "/srv/box", true),
        (Action::Execute, "/srv/box/.", true),
        (Action::Create, "/srv/box/new", true),
        (Action::Create, "/srv/box/new/", true),
        (Action::Create, "/srv/new", false),
    ] {
        let judgement = machine.judge(&bob(), action, path);
        let expected = if allowed {
            Verdict::Allowed
        } else {
            Verdict::Denied
        };
        assert_eq!(judgement.verdict(), expected, "{action:?} {path}");
    }
}

#[test]
fn links_are_followed_like_the_kernel_does() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/a", 0o755, ANN, DEV);
    machine.directory("/srv/closed", 0o700, ANN, DEV);
    machine.file("/srv/closed/f", 0o644, ANN, DEV);
    machine.file("/srv/f", 0o644, ANN, DEV);
    machine.link("/srv/a/up", "../f", ANN);
    machine.link("/srv/a/in", "/srv/closed/f", ANN);
    machine.link("/srv/a/slash", "../f/", ANN);
    machine.link("/srv/a/empty", "", ANN);
    machine.link("/srv/a/loop", "loop", ANN);
    machine.link("/srv/a/gone", "nothing", ANN);
    let ask = |path| {
        let judgement = machine.judge(&bob(), Action::Read, path);
        judgement.blockers.first().map(|blocker| blocker.code)
    };
    assert_eq!(ask("/srv/a/up"), None);
    assert_eq!(ask("/srv/a/in"), Some(Code::EACCES));
    assert_eq!(ask("/srv/a/slash"), Some(Code::ENOTDIR));
    assert_eq!(ask("/srv/a/empty"), Some(Code::ENOENT));
    assert_eq!(ask("/srv/a/loop"), Some(Code::ELOOP));
    assert_eq!(ask("/srv/a/gone"), Some(Code::ENOENT));
    assert_eq!(ask("/srv/f/"), Some(Code::ENOTDIR));
    assert_eq!(ask("/srv/f/more"), Some(Code::ENOTDIR));
    assert_eq!(ask("/../../srv/./a/../f"), None);
    let long = format!("/{}", "x".repeat(5000));
    assert_eq!(ask(&long), Some(Code::ENAMETOOLONG));
}

#[test]
fn only_the_owner_follows_a_link_in_an_open_sticky_directory() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/tmp", 0o1777, 0, 0);
    machine.directory("/srv/box", 0o777, 0, 0);
    machine.file("/srv/f", 0o666, 0, 0);
    machine.link("/tmp/f", "/srv/f", ANN);
    machine.link("/tmp/box", "/srv/box", ANN);
    let ask = |subject: &Subject, action, path| {
        blockers(&machine.judge(subject, action, path))
            .first()
            .map(|(rule, _)| *rule)
    };
    let protected = Some("protected-symlink");
    assert_eq!(ask(&bob(), Action::Read, "/tmp/f"), protected);
    assert_eq!(ask(&root(), Action::Read, "/tmp/f"), protected);
    assert_eq!(ask(&user(ANN, &[]), Action::Read, "/tmp/f"), None);
    assert_eq!(ask(&bob(), Action::Execute, "/tmp/box"), protected);
    assert_eq!(ask(&bob(), Action::Execute, "/tmp/box/."), None);
    assert_eq!(ask(&bob(), Action::Write, "/tmp/box"), None);
    machine.hide("/srv/box", Unseen::Hidden);
    let judgement = machine.judge(&bob(), Action::Write, "/tmp/box");
    assert_eq!(judgement.verdict(), Verdict::Unknown);
    machine.platform = Platform::MacOs;
    let judgement = machine.judge(&bob(), Action::Read, "/tmp/f");
    assert_eq!(judgement.verdict(), Verdict::Allowed);
}

#[test]
fn deleting_is_a_question_about_the_directory() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/tmp", 0o1777, 0, 0);
    machine.file("/tmp/ann", 0o666, ANN, DEV);
    machine.file("/tmp/bob", 0, BOB, OPS);
    machine.directory("/tmp/full", 0o777, BOB, OPS);
    machine.file("/tmp/full/f", 0o666, 0, 0);
    machine.link("/tmp/link", "/gone", BOB);
    machine.file("/srv/f", 0o666, BOB, OPS);
    machine.directory("/tmp/disk", 0o777, BOB, OPS);
    machine.mount("/tmp/disk", |_| {});
    for (path, expected) in [
        ("/tmp/ann", Some(Code::EPERM)),
        ("/tmp/bob", None),
        ("/tmp/bob/", Some(Code::ENOTDIR)),
        ("/tmp/full", Some(Code::ENOTEMPTY)),
        ("/tmp/link", None),
        ("/tmp/disk", Some(Code::EBUSY)),
        ("/tmp/gone", Some(Code::ENOENT)),
        ("/srv/f", Some(Code::EACCES)),
        ("/tmp/.", Some(Code::EINVAL)),
        ("/tmp/..", Some(Code::ENOTEMPTY)),
        ("/", Some(Code::EBUSY)),
    ] {
        let judgement = machine.judge(&bob(), Action::Delete, path);
        let code = judgement.blockers.first().map(|blocker| blocker.code);
        assert_eq!(code, expected, "{path}");
    }
    let by_root = machine.judge(&root(), Action::Delete, "/tmp/ann");
    assert_eq!(by_root.verdict(), Verdict::Allowed);
    let elsewhere = Subject {
        reach: Reach::Unknown,
        ..root()
    };
    machine.file("/tmp/other", 0o666, ANN, DEV);
    machine.directory("/tmp", 0o1777, 1003, 0);
    let judgement = machine.judge(&elsewhere, Action::Delete, "/tmp/other");
    assert_eq!(judgement.verdict(), Verdict::Unknown);
}

#[test]
fn a_name_is_made_only_where_there_is_none() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/box", 0o777, ANN, DEV);
    machine.link("/srv/box/link", "/gone", ANN);
    for (path, expected) in [
        ("/srv/box/link", Some(Code::EEXIST)),
        ("/srv/box", Some(Code::EEXIST)),
        ("/srv/box/..", Some(Code::EEXIST)),
        ("/", Some(Code::EEXIST)),
        ("/srv/gone/new", Some(Code::ENOENT)),
        ("/srv/box/new", None),
    ] {
        let judgement = machine.judge(&bob(), Action::Create, path);
        let code = judgement.blockers.first().map(|blocker| blocker.code);
        assert_eq!(code, expected, "{path}");
    }
}

#[test]
fn flags_stop_root_too() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/d", 0o755, 0, 0);
    machine.file("/srv/d/fixed", 0o644, 0, 0).flags.immutable = Some("-i");
    machine.file("/srv/d/log", 0o644, 0, 0).flags.append_only = Some("-a");
    let ask = |machine: &Machine, action, path| {
        blockers(&machine.judge(&root(), action, path))
            .first()
            .map(|(rule, _)| *rule)
    };
    let write = Action::Write;
    assert_eq!(ask(&machine, write, "/srv/d/fixed"), Some("immutable"));
    assert_eq!(ask(&machine, write, "/srv/d/log"), Some("append-only"));
    assert_eq!(ask(&machine, Action::Read, "/srv/d/fixed"), None);
    let delete = Action::Delete;
    assert_eq!(ask(&machine, delete, "/srv/d/fixed"), Some("immutable"));
    assert_eq!(ask(&machine, delete, "/srv/d/log"), Some("append-only"));
    machine.directory("/srv/d", 0o755, 0, 0).flags.append_only = Some("-a");
    assert_eq!(ask(&machine, Action::Create, "/srv/d/new"), None);
    assert_eq!(ask(&machine, delete, "/srv/d/fixed"), Some("append-only"));
    machine.platform = Platform::MacOs;
    assert_eq!(ask(&machine, delete, "/srv/d/fixed"), Some("immutable"));
}

#[test]
fn the_mount_has_a_say() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/m", 0o777, 0, 0);
    machine.file("/srv/m/f", 0o777, 0, 0);
    machine.add("/srv/m/pipe", node(Kind::Pipe, 0o666, 0, 0));
    machine.add("/srv/m/null", node(Kind::CharacterDevice, 0o666, 0, 0));
    machine.mount("/srv/m", |mount| {
        mount.is_read_only = true;
        mount.no_exec = true;
        mount.no_devices = true;
    });
    let ask = |action, path| {
        blockers(&machine.judge(&bob(), action, path))
            .first()
            .map(|(rule, _)| *rule)
    };
    assert_eq!(ask(Action::Write, "/srv/m/f"), Some("read-only-mount"));
    assert_eq!(ask(Action::Create, "/srv/m/g"), Some("read-only-mount"));
    assert_eq!(ask(Action::Delete, "/srv/m/f"), Some("read-only-mount"));
    assert_eq!(ask(Action::Write, "/srv/m/pipe"), None);
    assert_eq!(ask(Action::Execute, "/srv/m/f"), Some("noexec-mount"));
    assert_eq!(ask(Action::Execute, "/srv/m"), None);
    assert_eq!(ask(Action::Read, "/srv/m/null"), Some("nodev-mount"));
    assert_eq!(ask(Action::Write, "/srv/m/null"), Some("nodev-mount"));
}

#[test]
fn a_file_system_that_is_read_only_goes_before_the_mode() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/m", 0o755, 0, 0);
    machine.file("/srv/m/f", 0o600, 0, 0);
    let codes = |machine: &Machine| -> Vec<Code> {
        let judgement = machine.judge(&bob(), Action::Write, "/srv/m/f");
        judgement
            .blockers
            .iter()
            .map(|blocker| blocker.code)
            .collect()
    };
    machine.mount("/srv/m", |mount| mount.is_read_only = true);
    assert_eq!(codes(&machine), [Code::EACCES, Code::EROFS]);
    machine.mount("/srv/m", |mount| mount.is_read_only_everywhere = true);
    assert_eq!(codes(&machine), [Code::EROFS, Code::EACCES]);
}

#[test]
fn a_private_mount_stops_root() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/box", 0o755, ANN, DEV);
    machine.file("/srv/box/f", 0o644, ANN, DEV);
    let own = |mount: &mut Mount| {
        mount.kind = "fuse.sshfs".to_owned();
        mount.enforcement = Enforcement::Own;
        mount.fuse = Some(Fuse {
            uid: ANN,
            gid: DEV,
            allows_others: false,
        });
    };
    machine.mount("/srv/box", own);
    let judgement = machine.judge(&root(), Action::Read, "/srv/box/f");
    assert_eq!(blockers(&judgement), [("private-mount", "/srv/box")]);
    let by_ann = machine.judge(&user(ANN, &[DEV]), Action::Read, "/srv/box/f");
    assert_eq!(by_ann.verdict(), Verdict::Unknown);
    let in_other_group = machine.judge(&user(ANN, &[OPS, DEV]), Action::Read, "/srv/box/f");
    assert_eq!(in_other_group.verdict(), Verdict::Denied);
    let mut mount = Mount::default();
    own(&mut mount);
    machine.hide("/srv/box", Unseen::Private(Rc::new(mount)));
    let judgement = machine.judge(&root(), Action::Read, "/srv/box/f");
    assert_eq!(blockers(&judgement), [("private-mount", "/srv/box")]);
    let by_ann = machine.judge(&user(ANN, &[DEV]), Action::Read, "/srv/box/f");
    assert_eq!(by_ann.doubts, [Doubt::Hidden("/srv/box".into())]);
}

#[test]
fn what_cannot_be_judged_is_said() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/nfs", 0o700, 0, 0);
    machine.file("/srv/nfs/f", 0o600, 0, 0);
    machine.mount("/srv/nfs", |mount| mount.enforcement = Enforcement::Server);
    let judgement = machine.judge(&bob(), Action::Read, "/srv/nfs/f");
    assert_eq!(judgement.verdict(), Verdict::Unknown);
    assert!(matches!(judgement.doubts[..], [Doubt::FileSystem(_)]));
    machine.file("/srv/hidden", 0o644, 0, 0);
    for (unseen, name) in [
        (Unseen::Hidden, "hidden"),
        (Unseen::Failed("broken".to_owned()), "failed"),
    ] {
        machine.hide("/srv/hidden", unseen);
        let judgement = machine.judge(&bob(), Action::Read, "/srv/hidden/f");
        assert_eq!(judgement.verdict(), Verdict::Unknown);
        assert_eq!(judgement.doubts[0].name(), name);
    }
    machine.hide("/srv/hidden", Unseen::TooLong);
    let judgement = machine.judge(&bob(), Action::Create, "/srv/hidden");
    assert_eq!(blockers(&judgement), [("name-too-long", "/srv/hidden")]);
}

#[test]
fn a_link_of_the_kernel_is_not_followed() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/proc", 0o555, 0, 0);
    machine.link("/proc/self", "812", 0);
    machine.mount("/proc", |mount| mount.kind = "proc".to_owned());
    let judgement = machine.judge(&bob(), Action::Read, "/proc/self/maps");
    assert_eq!(judgement.verdict(), Verdict::Unknown);
    assert_eq!(judgement.doubts, [Doubt::KernelLink("/proc/self".into())]);
}

#[test]
fn a_refusal_before_a_doubt_is_certain() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/closed", 0o700, ANN, DEV);
    machine.hide("/srv/closed/f", Unseen::Hidden);
    let judgement = machine.judge(&bob(), Action::Read, "/srv/closed/f");
    assert_eq!(judgement.verdict(), Verdict::Denied);
}

#[test]
fn a_script_takes_its_interpreter_along() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/bin", 0o755, 0, 0);
    machine.file("/bin/sh", 0o755, 0, 0);
    machine.directory("/srv/venv", 0o700, ANN, DEV);
    machine.file("/srv/venv/python", 0o755, ANN, DEV);
    machine.script("/srv/good", "/bin/sh", 0o755);
    machine.script("/srv/unreadable", "/bin/sh", 0o711);
    machine.script("/srv/closed", "/srv/venv/python", 0o755);
    machine.script("/srv/nested", "/srv/good", 0o711);
    machine.script("/srv/gone", "/bin/zsh", 0o755);
    machine.script("/srv/endless", "/srv/endless", 0o755);
    let ask = |subject: &Subject, path| {
        let judgement = machine.judge(subject, Action::Execute, path);
        judgement
            .blockers
            .first()
            .map(|blocker| (blocker.path.display().to_string(), blocker.code))
    };
    let refused = |path: &str, code| Some((path.to_owned(), code));
    assert_eq!(ask(&bob(), "/srv/good"), None);
    assert_eq!(ask(&bob(), "/srv/nested"), None);
    assert_eq!(
        ask(&bob(), "/srv/unreadable"),
        refused("/srv/unreadable", Code::EACCES)
    );
    assert_eq!(
        ask(&bob(), "/srv/closed"),
        refused("/srv/venv", Code::EACCES)
    );
    assert_eq!(ask(&bob(), "/srv/gone"), refused("/bin/zsh", Code::ENOENT));
    assert_eq!(
        ask(&bob(), "/srv/endless"),
        refused("/srv/endless", Code::ELOOP)
    );
    // The capability is gone in the program that is executed.
    let reader = Subject {
        capabilities: Capabilities::from_bits(1 << 2),
        ..bob()
    };
    assert_eq!(
        ask(&reader, "/srv/unreadable"),
        refused("/srv/unreadable", Code::EACCES)
    );
    assert_eq!(ask(&root(), "/srv/unreadable"), None);
    machine.platform = Platform::MacOs;
    let judgement = machine.judge(&bob(), Action::Execute, "/srv/nested");
    assert_eq!(blockers(&judgement)[0], ("too-many-scripts", "/srv/good"));
    let judgement = machine.judge(&bob(), Action::Execute, "/srv/good");
    assert_eq!(judgement.verdict(), Verdict::Allowed);
}

#[test]
fn only_files_are_executed_and_only_sockets_not_opened() {
    let mut machine = Machine::new(LINUX);
    machine.add("/srv/pipe", node(Kind::Pipe, 0o777, 0, 0));
    machine.add("/srv/socket", node(Kind::Socket, 0o777, 0, 0));
    let executed = machine.judge(&bob(), Action::Execute, "/srv/pipe");
    assert_eq!(blockers(&executed), [("not-executable", "/srv/pipe")]);
    let read = machine.judge(&bob(), Action::Read, "/srv/socket");
    assert_eq!(blockers(&read), [("socket", "/srv/socket")]);
    let written = machine.judge(&bob(), Action::Write, "/srv/socket");
    assert_eq!(written.verdict(), Verdict::Allowed);
}

#[test]
fn tells_about_files_that_a_shell_cannot_write_to() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/tmp", 0o1777, 0, 0);
    machine.file("/tmp/f", 0o666, ANN, DEV);
    machine.add("/tmp/pipe", node(Kind::Pipe, 0o666, ANN, DEV));
    machine.file("/srv/f", 0o666, ANN, DEV);
    let settings = |machine: &Machine, subject: &Subject, path| -> Vec<&'static str> {
        let judgement = machine.judge(subject, Action::Write, path);
        let settings = judgement.notes.iter().map(|note| match note {
            Note::ProtectedFile { setting, .. } => *setting,
            other => panic!("unexpected {other:?}"),
        });
        settings.collect()
    };
    assert_eq!(
        settings(&machine, &root(), "/tmp/f"),
        ["fs.protected_regular"]
    );
    assert_eq!(
        settings(&machine, &bob(), "/tmp/pipe"),
        ["fs.protected_fifos"]
    );
    assert_eq!(
        settings(&machine, &user(ANN, &[]), "/tmp/f"),
        Vec::<&str>::new()
    );
    assert_eq!(settings(&machine, &bob(), "/srv/f"), Vec::<&str>::new());
    machine.directory("/tmp", 0o1770, 0, 0);
    assert_eq!(settings(&machine, &root(), "/tmp/f"), Vec::<&str>::new());
}

fn caller() -> Subject {
    Subject {
        origin: Origin::Caller,
        ..bob()
    }
}

#[test]
fn the_kernel_settles_doubts_about_the_caller() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o644, 0, 0);
    machine.directory("/srv/open", 0o777, 0, 0);
    let module = |name| Doubt::SecurityModule {
        name,
        profile: None,
    };
    let ask = |machine: &Machine, action, path: &str, doubt| {
        let question = Question {
            action,
            path: Path::new(path),
            given: Path::new(path),
        };
        judge(machine, &caller(), question, &[doubt])
    };
    machine.kernel = Some(Ok(()));
    let settled = ask(&machine, Action::Read, "/srv/f", module("SELinux"));
    assert_eq!(settled.verdict(), Verdict::Allowed);
    assert_eq!(settled.notes, [Note::KernelAgrees]);
    let open = ask(&machine, Action::Read, "/srv/f", module("AppArmor"));
    assert_eq!(open.verdict(), Verdict::Unknown);
    let create = ask(&machine, Action::Create, "/srv/open/new", module("SELinux"));
    assert_eq!(create.verdict(), Verdict::Unknown);
    machine.kernel = Some(Err(Code::EACCES));
    let refused = ask(&machine, Action::Read, "/srv/f", module("SELinux"));
    assert_eq!(blockers(&refused), [("unexplained", "/srv/f")]);
    machine.kernel = None;
    let unasked = ask(&machine, Action::Read, "/srv/f", module("SELinux"));
    assert_eq!(unasked.verdict(), Verdict::Unknown);
}

#[test]
fn macos_checks_new_directories_and_deletions_by_their_own_rights() {
    use crate::acl::{AccessList, Ace, Right, Who};
    let mut machine = Machine::new(Platform::MacOs);
    let entry = |allows, right| Ace {
        who: Who::User(BOB),
        allows,
        rights: vec![right],
        only_inherited: false,
        is_inherited: false,
    };
    machine.directory("/srv/d", 0o755, ANN, DEV).list = AccessList::Extended(vec![
        entry(true, Right::Append),
        entry(false, Right::DeleteChild),
    ]);
    machine.file("/srv/d/f", 0o644, ANN, DEV);
    machine.file("/srv/d/given", 0o644, ANN, DEV).list =
        AccessList::Extended(vec![entry(true, Right::Delete)]);
    let verdict = |action, path| machine.judge(&bob(), action, path).verdict();
    assert_eq!(verdict(Action::Create, "/srv/d/new/"), Verdict::Allowed);
    assert_eq!(verdict(Action::Create, "/srv/d/new"), Verdict::Denied);
    assert_eq!(verdict(Action::Delete, "/srv/d/f"), Verdict::Denied);
    assert_eq!(verdict(Action::Delete, "/srv/d/given"), Verdict::Allowed);
    machine.mount("/srv/d", |mount| mount.enforcement = Enforcement::Server);
    let judgement = machine.judge(&bob(), Action::Delete, "/srv/d/f");
    assert_eq!(judgement.verdict(), Verdict::Unknown);
}

#[test]
fn macos_makes_and_deletes_what_is_behind_a_link_with_a_slash() {
    let mut machine = Machine::new(Platform::MacOs);
    machine.directory("/srv/box", 0o777, 0, 0);
    machine.directory("/srv/box/empty", 0o755, 0, 0);
    machine.link("/srv/link", "box/empty", ANN);
    machine.link("/srv/loop", "loop", ANN);
    machine.link("/srv/new", "/srv/box/new", ANN);
    let judgement = machine.judge(&bob(), Action::Delete, "/srv/link/");
    assert_eq!(judgement.verdict(), Verdict::Allowed);
    let judgement = machine.judge(&bob(), Action::Create, "/srv/new/");
    assert_eq!(judgement.verdict(), Verdict::Allowed);
    let judgement = machine.judge(&bob(), Action::Create, "/srv/link/");
    assert_eq!(blockers(&judgement), [("exists", "/srv/box/empty")]);
    let judgement = machine.judge(&bob(), Action::Delete, "/srv/loop/");
    assert_eq!(judgement.doubts, [Doubt::LinkToLink("/srv/loop".into())]);
    machine.platform = LINUX;
    let judgement = machine.judge(&bob(), Action::Delete, "/srv/link/");
    assert_eq!(blockers(&judgement), [("not-a-directory", "/srv/link")]);
}

#[test]
fn five_scripts_run_one_another_on_linux_and_six_do_not() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/bin", 0o755, 0, 0);
    machine.file("/bin/sh", 0o755, 0, 0);
    machine.script("/srv/1", "/bin/sh", 0o755);
    for number in 2..=6 {
        let program = format!("/srv/{}", number - 1);
        machine.script(&format!("/srv/{number}"), &program, 0o755);
    }
    let judgement = machine.judge(&bob(), Action::Execute, "/srv/5");
    assert_eq!(judgement.verdict(), Verdict::Allowed);
    let judgement = machine.judge(&bob(), Action::Execute, "/srv/6");
    assert_eq!(blockers(&judgement), [("too-many-scripts", "/srv/1")]);
    assert_eq!(judgement.blockers[0].code, Code::ELOOP);
}

fn verdict_of(machine: &Machine, subject: &Subject, action: Action, path: &str) -> Verdict {
    machine.judge(subject, action, path).verdict()
}

/// The owner of a directory may follow every link in it and remove everything.
#[test]
fn the_owner_of_an_open_sticky_directory_is_trusted_there() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/box", 0o1777, ANN, DEV);
    machine.file("/srv/f", 0o666, 0, 0);
    machine.link("/srv/box/ann", "/srv/f", ANN);
    machine.link("/srv/box/bob", "/srv/f", BOB);
    machine.file("/srv/box/theirs", 0o644, BOB, OPS);
    let ask = |subject, action, path| verdict_of(&machine, subject, action, path);
    let stranger = user(1003, &[]);
    let read = Action::Read;
    assert_eq!(ask(&stranger, read, "/srv/box/ann"), Verdict::Allowed);
    assert_eq!(ask(&stranger, read, "/srv/box/bob"), Verdict::Denied);
    let delete = Action::Delete;
    let ann = user(ANN, &[]);
    assert_eq!(ask(&ann, delete, "/srv/box/theirs"), Verdict::Allowed);
    assert_eq!(ask(&stranger, delete, "/srv/box/theirs"), Verdict::Denied);
}

#[test]
fn owners_without_a_number_are_not_taken_for_one_another() {
    const FOREIGN: &[Meaning] = &[Meaning::Foreign];
    const EITHER: &[Meaning] = &[Meaning::Itself, Meaning::Foreign];
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o666, 0, 0);
    machine.directory("/srv/box", 0o1777, 65534, 0).uid_means = FOREIGN;
    machine.link("/srv/box/link", "/srv/f", 65534).uid_means = FOREIGN;
    machine.file("/srv/box/f", 0o666, 65534, 0).uid_means = EITHER;
    let link = machine.judge(&bob(), Action::Read, "/srv/box/link");
    assert_eq!(link.doubts, [Doubt::Owner("/srv/box/link".into())]);
    let nobody = user(65534, &[]);
    let ask = |subject| verdict_of(&machine, subject, Action::Delete, "/srv/box/f");
    assert_eq!(ask(&nobody), Verdict::Unknown);
    assert_eq!(ask(&bob()), Verdict::Denied);
}

#[test]
fn a_mount_that_no_table_names_is_not_guessed_at() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/box", 0o777, 0, 0);
    machine.file("/srv/f", 0o777, 0, 0);
    machine.mount("/", |mount| *mount = Mount::unknown());
    for (action, path) in [
        (Action::Read, "/srv/f"),
        (Action::Write, "/srv/f"),
        (Action::Execute, "/srv/f"),
        (Action::Create, "/srv/box/new"),
        (Action::Delete, "/srv/f"),
    ] {
        let judgement = machine.judge(&root(), action, path);
        assert_eq!(
            judgement.doubts,
            [Doubt::UnknownMount("/".into())],
            "{path}"
        );
    }
    machine.kernel = Some(Ok(()));
    let judgement = machine.judge(&root(), Action::Read, "/srv/f");
    assert_eq!(judgement.verdict(), Verdict::Allowed);
    let judgement = machine.judge(&root(), Action::Create, "/srv/box/new");
    assert_eq!(judgement.verdict(), Verdict::Unknown);
}

#[test]
fn a_snapshot_is_never_written() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/box", 0o777, 0, 0).is_frozen = true;
    machine.file("/srv/box/f", 0o600, ANN, DEV).is_frozen = true;
    let ask = |action, path| {
        let judgement = machine.judge(&bob(), action, path);
        judgement.blockers.first().map(|blocker| blocker.code)
    };
    assert_eq!(ask(Action::Write, "/srv/box/f"), Some(Code::EROFS));
    assert_eq!(ask(Action::Create, "/srv/box/new"), Some(Code::EROFS));
    assert_eq!(ask(Action::Delete, "/srv/box/f"), Some(Code::EROFS));
    assert_eq!(ask(Action::Read, "/srv/box/f"), Some(Code::EACCES));
    assert_eq!(ask(Action::Read, "/srv/box"), None);
}

#[test]
fn a_mount_can_refuse_to_follow_links() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/m", 0o755, 0, 0);
    machine.directory("/srv/m/d", 0o755, 0, 0);
    machine.file("/srv/m/d/f", 0o644, 0, 0);
    machine.link("/srv/m/link", "d/f", 0);
    machine.link("/srv/m/way", "d", 0);
    machine.link("/srv/in", "m/d/f", 0);
    machine.mount("/srv/m", |mount| mount.follows_no_links = true);
    let ask = |path| blockers(&machine.judge(&root(), Action::Read, path)).len();
    assert_eq!(ask("/srv/m/link"), 1);
    assert_eq!(ask("/srv/m/way/f"), 1);
    assert_eq!(ask("/srv/m/d/f"), 0);
    assert_eq!(ask("/srv/in"), 0);
    let judgement = machine.judge(&root(), Action::Read, "/srv/m/way/f");
    assert_eq!(blockers(&judgement), [("nosymfollow-mount", "/srv/m/way")]);
    assert_eq!(judgement.blockers[0].code, Code::ELOOP);
}

#[test]
fn a_mount_with_mapped_ids_may_have_no_number_for_a_new_file() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/m", 0o777, 0, 0);
    machine.file("/srv/m/f", 0o644, ANN, DEV);
    machine.mount("/srv/m", |mount| mount.maps_ids = true);
    let ask = |action, path| verdict_of(&machine, &bob(), action, path);
    assert_eq!(ask(Action::Read, "/srv/m/f"), Verdict::Allowed);
    assert_eq!(ask(Action::Create, "/srv/m/new"), Verdict::Unknown);
    assert_eq!(ask(Action::Delete, "/srv/m/f"), Verdict::Allowed);
    machine.file("/srv/m/g", 0o644, 65534, DEV).uid_means = &[Meaning::Itself, Meaning::Unmapped];
    let judgement = machine.judge(&bob(), Action::Delete, "/srv/m/g");
    assert_eq!(judgement.doubts, [Doubt::Owner("/srv/m/g".into())]);
}

#[test]
fn a_control_group_can_refuse_all_but_the_common_devices() {
    let mut machine = Machine::new(LINUX);
    for (path, kind, device) in [
        ("/srv/null", Kind::CharacterDevice, (1, 3)),
        ("/srv/pts", Kind::CharacterDevice, (136, 7)),
        ("/srv/fuse", Kind::CharacterDevice, (10, 229)),
        ("/srv/disk", Kind::BlockDevice, (1, 3)),
    ] {
        machine.add(path, node(kind, 0o666, 0, 0)).device = Some(device);
    }
    let ask = |subject: &Subject, path| verdict_of(&machine, subject, Action::Read, path);
    assert_eq!(ask(&bob(), "/srv/null"), Verdict::Allowed);
    assert_eq!(ask(&bob(), "/srv/pts"), Verdict::Allowed);
    assert_eq!(ask(&bob(), "/srv/fuse"), Verdict::Unknown);
    assert_eq!(ask(&bob(), "/srv/disk"), Verdict::Unknown);
    machine.kernel = Some(Ok(()));
    let ask = |subject: &Subject| verdict_of(&machine, subject, Action::Write, "/srv/fuse");
    assert_eq!(ask(&bob()), Verdict::Unknown);
    assert_eq!(ask(&caller()), Verdict::Allowed);
    // The control group that refuses is that of the caller.
    machine.kernel = Some(Err(Code::EPERM));
    let ask = |subject: &Subject| verdict_of(&machine, subject, Action::Write, "/srv/fuse");
    assert_eq!(ask(&bob()), Verdict::Unknown);
    assert_eq!(ask(&caller()), Verdict::Denied);
}

#[test]
fn only_a_path_that_is_given_too_long_is_refused() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o644, 0, 0);
    let long = format!("/{}srv/f", "./".repeat(3000));
    let ask = |given: &str| {
        let question = Question {
            action: Action::Read,
            path: Path::new(&long),
            given: Path::new(given),
        };
        judge(&machine, &bob(), question, &[]).verdict()
    };
    assert_eq!(ask("f"), Verdict::Allowed);
    assert_eq!(ask(&long), Verdict::Denied);
    machine.hide("/srv/f", Unseen::TooDeep);
    let judgement = machine.judge(&bob(), Action::Read, "/srv/f");
    assert_eq!(judgement.doubts, [Doubt::TooDeep("/srv/f".into())]);
}

#[test]
fn a_program_takes_its_loader_along() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/lib", 0o755, 0, 0);
    machine.file("/lib/good.so", 0o755, 0, 0);
    machine.file("/lib/closed.so", 0o644, 0, 0);
    for name in ["good", "closed", "gone"] {
        let path = format!("/srv/{name}");
        machine.file(&path, 0o755, 0, 0);
        machine.fill(&path, &with_loader(&format!("/lib/{name}.so")));
    }
    let ask = |path| {
        let judgement = machine.judge(&bob(), Action::Execute, path);
        judgement.blockers.first().map(|blocker| blocker.code)
    };
    assert_eq!(ask("/srv/good"), None);
    assert_eq!(ask("/srv/closed"), Some(Code::EACCES));
    assert_eq!(ask("/srv/gone"), Some(Code::ENOENT));
    let judgement = machine.judge(&bob(), Action::Execute, "/srv/gone");
    assert_eq!(blockers(&judgement), [("missing", "/lib/gone.so")]);
    assert!(matches!(judgement.notes[..], [Note::Loader { .. }]));
    let judgement = machine.judge(&bob(), Action::Execute, "/srv/good");
    assert_eq!(judgement.notes, []);
}

#[test]
fn a_file_that_no_kernel_runs_is_refused() {
    let mut machine = Machine::new(LINUX);
    for (name, contents) in [
        ("empty", &b""[..]),
        ("bare", b"#!\n"),
        ("text", b"echo hi\n"),
    ] {
        let path = format!("/srv/{name}");
        machine.file(&path, 0o755, 0, 0);
        machine.fill(&path, contents);
    }
    machine.file("/srv/other", 0o755, 0, 0);
    machine.fill("/srv/other", &for_another());
    machine.directory("/lib", 0o755, 0, 0);
    machine.file("/lib/ld.so", 0o755, 0, 0);
    let ask = |machine: &Machine, name: &str| {
        let judgement = machine.judge(&bob(), Action::Execute, &format!("/srv/{name}"));
        let code = judgement.blockers.first().map(|blocker| blocker.code);
        (judgement.verdict(), code)
    };
    let refused = (Verdict::Denied, Some(Code::ENOEXEC));
    let unknown = (Verdict::Unknown, None);
    assert_eq!(ask(&machine, "empty"), refused);
    assert_eq!(ask(&machine, "bare"), refused);
    assert_eq!(ask(&machine, "text"), unknown);
    assert_eq!(ask(&machine, "other"), unknown);
    machine.has_only_known_formats = true;
    let notes = machine.judge(&bob(), Action::Execute, "/srv/text").notes;
    assert_eq!(notes, [Note::ShellRuns("/srv/text".into())]);
    assert_eq!(ask(&machine, "text"), refused);
    assert_eq!(ask(&machine, "other"), unknown);
}

#[test]
fn an_interpreter_without_a_path_is_not_looked_for_in_path() {
    let mut machine = Machine::new(LINUX);
    machine.script("/srv/script", "python3", 0o755);
    let ask = |machine: &Machine| machine.judge(&bob(), Action::Execute, "/srv/script");
    let doubt = Doubt::RelativeProgram {
        file: "/srv/script".into(),
        program: "python3".into(),
    };
    assert_eq!(ask(&machine).doubts, std::slice::from_ref(&doubt));
    machine.standing = Some("/srv".into());
    let judgement = ask(&machine);
    assert_eq!(blockers(&judgement), [("missing", "/srv/python3")]);
    machine.file("/srv/python3", 0o755, 0, 0);
    assert_eq!(ask(&machine).doubts, [doubt]);
}

#[test]
fn a_place_that_systemd_hides_is_named() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/home", 0, 0, 0);
    machine.mount("/home", |mount| {
        mount.source = "/systemd/inaccessible/dir".into();
    });
    for (subject, code) in [(bob(), Code::EACCES), (root(), Code::ENOENT)] {
        let judgement = machine.judge(&subject, Action::Read, "/home/ann/f");
        assert_eq!(blockers(&judgement)[0], ("hidden-by-systemd", "/home"));
        assert_eq!(judgement.blockers[0].code, code);
        assert_eq!(judgement.blockers.len(), 1);
    }
    let judgement = machine.judge(&root(), Action::Create, "/home/new");
    assert_eq!(judgement.verdict(), Verdict::Allowed);
}

#[test]
fn a_process_with_its_own_temporary_directory_is_told_about() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/tmp", 0o1777, 0, 0);
    let notes = |machine: &Machine| machine.judge(&bob(), Action::Read, "/tmp").notes;
    machine.mount("/tmp", |mount| {
        mount.source = "/tmp/systemd-private-1-app.service-2/tmp".into();
    });
    assert_eq!(notes(&machine), []);
    machine.root = Some("/proc/812/root".into());
    let expected = |setting| Note::OwnTemporary {
        point: "/tmp".into(),
        setting,
    };
    assert_eq!(notes(&machine), [expected(Some("PrivateTmp"))]);
    machine.mount("/tmp", |_| {});
    assert_eq!(notes(&machine), [expected(None)]);
}

#[test]
fn writing_to_a_file_that_is_missing_leads_to_another_question() {
    let machine = Machine::new(LINUX);
    let notes = |action, path| machine.judge(&root(), action, path).notes;
    let expected = [Note::AskCreate("/srv/new".into())];
    assert_eq!(notes(Action::Write, "/srv/new"), expected);
    assert_eq!(notes(Action::Read, "/srv/new"), []);
    assert_eq!(notes(Action::Write, "/gone/new"), []);
}

#[test]
fn a_file_in_use_as_swap_stays_as_it_is() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/swap", 0o600, 0, 0);
    let ask = |machine: &Machine, action| {
        let judgement = machine.judge(&root(), action, "/srv/swap");
        judgement.blockers.first().map(|blocker| blocker.code)
    };
    assert_eq!(ask(&machine, Action::Delete), None);
    machine.swap = Some("/srv/swap".into());
    assert_eq!(ask(&machine, Action::Delete), Some(Code::EPERM));
    assert_eq!(ask(&machine, Action::Write), Some(Code::ETXTBSY));
    assert_eq!(ask(&machine, Action::Read), None);
}

#[test]
fn a_file_with_verity_is_never_written_again() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o666, 0, 0).flags.sealed = true;
    let ask = |action| {
        let judgement = machine.judge(&root(), action, "/srv/f");
        judgement.blockers.first().map(|blocker| blocker.code)
    };
    assert_eq!(ask(Action::Write), Some(Code::EPERM));
    assert_eq!(ask(Action::Read), None);
    assert_eq!(ask(Action::Delete), None);
}

#[test]
fn a_program_behind_a_file_system_can_refuse_what_the_mode_allows() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/pool", 0o777, 0, 0);
    machine.file("/srv/pool/open", 0o666, 0, 0);
    machine.file("/srv/pool/closed", 0o600, 0, 0);
    machine.file("/srv/pool/listed", 0o600, 0, 0).list = AccessList::Posix(Vec::new());
    machine.mount("/srv/pool", |mount| mount.enforcement = Enforcement::Twice);
    let pool = Doubt::FileSystem(Rc::clone(
        &machine.look(Path::new("/srv/pool")).unwrap().mount,
    ));
    let ask = |machine: &Machine, action, path: &str| {
        let judgement = machine.judge(&bob(), action, &format!("/srv/pool/{path}"));
        let rule = judgement
            .blockers
            .first()
            .map(|blocker| blocker.rule.name());
        (
            judgement.verdict(),
            judgement.doubts == [pool.clone()],
            rule,
        )
    };
    let unknown = (Verdict::Unknown, true, None);
    for kernel in [None, Some(Ok(()))] {
        machine.kernel = kernel;
        assert_eq!(ask(&machine, Action::Read, "open"), unknown);
        assert_eq!(ask(&machine, Action::Create, "new"), unknown);
        assert_eq!(ask(&machine, Action::Delete, "open"), unknown);
        // Somebody else can be shown another owner.
        assert_eq!(ask(&machine, Action::Read, "closed"), unknown);
        assert_eq!(ask(&machine, Action::Read, "listed"), unknown);
    }
    machine.kernel = Some(Err(Code::EACCES));
    let denied = |rule| (Verdict::Denied, true, Some(rule));
    assert_eq!(ask(&machine, Action::Read, "closed"), denied("mode"));
    assert_eq!(ask(&machine, Action::Read, "listed"), denied("unexplained"));
}

#[test]
fn only_a_file_system_that_asks_its_server_is_settled_by_the_kernel() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/m", 0o755, 0, 0);
    machine.kernel = Some(Ok(()));
    for (kind, expected) in [
        ("nfs4", Verdict::Allowed),
        ("cifs", Verdict::Unknown),
        ("virtiofs", Verdict::Unknown),
    ] {
        machine.mount("/srv/m", |mount| {
            mount.enforcement = Enforcement::Server;
            mount.kind = kind.to_owned();
        });
        let judgement = machine.judge(&bob(), Action::Read, "/srv/m");
        assert_eq!(judgement.verdict(), expected, "{kind}");
    }
}

#[test]
fn a_home_that_a_unit_empties_is_told_about() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/home", 0o755, 0, 0);
    machine.mount("/home", |mount| mount.kind = "tmpfs".to_owned());
    machine.root = Some("/proc/812/root".into());
    let mut subject = bob();
    let notes = |subject: &Subject| machine.judge(subject, Action::Read, "/home/ann/f").notes;
    assert_eq!(notes(&subject), []);
    subject.unit = Some("app.service".to_owned());
    let expected = Note::OwnTemporary {
        point: "/home".into(),
        setting: Some("ProtectHome=tmpfs"),
    };
    assert_eq!(notes(&subject), [expected]);
}
