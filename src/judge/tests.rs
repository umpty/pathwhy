use super::*;
use crate::node::{Fuse, Kind};
use crate::sample::{ANN, BOB, DEV, LINUX, Machine, OPS, blockers, node, root, user};
use crate::subject::Capabilities;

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
        is_in_other_namespace: true,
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
        judge(machine, &caller(), action, Path::new(path), &[doubt])
    };
    machine.kernel = Some(true);
    let settled = ask(&machine, Action::Read, "/srv/f", module("SELinux"));
    assert_eq!(settled.verdict(), Verdict::Allowed);
    assert_eq!(settled.notes, [Note::KernelAgrees]);
    let open = ask(&machine, Action::Read, "/srv/f", module("AppArmor"));
    assert_eq!(open.verdict(), Verdict::Unknown);
    let create = ask(&machine, Action::Create, "/srv/open/new", module("SELinux"));
    assert_eq!(create.verdict(), Verdict::Unknown);
    machine.kernel = Some(false);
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
