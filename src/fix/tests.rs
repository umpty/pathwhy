use proptest::prelude::*;

use super::*;
use crate::judge::{Action, Verdict, World};
use crate::node::{Enforcement, Flags, Kind};
use crate::rule::Code;
use crate::sample::{ANN, BOB, DEV, LINUX, Machine, OPS, node, root, user};
use crate::words::Words;

/// The commands and the advice, as they are printed.
fn told(machine: &Machine, subject: &Subject, action: Action, path: &str) -> Vec<String> {
    let words = Words {
        names: machine,
        subject,
        platform: machine.platform,
        root: machine.root(),
    };
    machine
        .remedies(subject, action, path)
        .iter()
        .map(|remedy| match remedy {
            Remedy::Change(change) => {
                let command = words.command(change).expect("everybody here has a name");
                let command: Vec<String> = command.iter().map(crate::quote::shell).collect();
                command.join(" ")
            }
            Remedy::Advice(advice) => words.advice(advice),
        })
        .collect()
}

/// What the changes open, and what they can break.
fn opened(machine: &Machine, subject: &Subject, action: Action, path: &str) -> Vec<String> {
    let words = Words {
        names: machine,
        subject,
        platform: machine.platform,
        root: machine.root(),
    };
    let mut lines = Vec::new();
    for remedy in machine.remedies(subject, action, path) {
        if let Remedy::Change(change) = remedy {
            lines.extend(words.opens(&change));
            lines.extend(words.warning(&change));
        }
    }
    lines
}

fn bob() -> Subject {
    user(BOB, &[OPS])
}

fn entry(tag: Tag, bits: u32) -> PosixEntry {
    PosixEntry {
        tag,
        perm: Perm::from_bits(bits),
    }
}

#[test]
fn an_owner_opens_only_to_the_owner() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o077, BOB, OPS);
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/f"),
        ["chmod u+r /srv/f"]
    );
    machine.platform = Platform::MacOs;
    assert_eq!(
        told(&machine, &bob(), Action::Write, "/srv/f"),
        ["chmod u+w /srv/f"]
    );
}

#[test]
fn every_closed_place_gets_one_change() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/a", 0o750, ANN, DEV);
    machine.directory("/srv/a/box", 0o700, ANN, DEV);
    assert_eq!(
        told(&machine, &bob(), Action::Create, "/srv/a/box/new"),
        [
            "setfacl -m u:bob:--x /srv/a",
            "setfacl -m u:bob:-wx /srv/a/box"
        ]
    );
}

#[test]
fn a_new_entry_keeps_what_the_user_had() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o644, ANN, DEV);
    assert_eq!(
        told(&machine, &bob(), Action::Write, "/srv/f"),
        ["setfacl -m u:bob:rw- /srv/f"]
    );
}

#[test]
fn a_wider_mask_gives_nothing_to_others() {
    let mut machine = Machine::new(LINUX);
    let file = machine.file("/srv/f", 0o640, ANN, DEV);
    file.list = AccessList::Posix(vec![
        entry(Tag::Owner, 6),
        entry(Tag::OwningGroup, 4),
        entry(Tag::Group(DEV), 6),
        entry(Tag::Group(OPS), 5),
        entry(Tag::Mask, 4),
        entry(Tag::Other, 0),
    ]);
    assert_eq!(
        told(&machine, &user(BOB, &[]), Action::Write, "/srv/f"),
        ["setfacl -m u:bob:-w-,g:dev:r--,m::rw- /srv/f"]
    );
}

#[test]
fn names_that_setfacl_misreads_are_given_as_numbers() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o600, ANN, DEV);
    assert_eq!(
        told(&machine, &user(4242, &[]), Action::Read, "/srv/f"),
        ["setfacl -m u:4242:r-- /srv/f"]
    );
}

#[test]
fn a_file_system_without_lists_is_opened_to_a_group_at_most() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/f", 0o600, ANN, DEV).list = AccessList::Unsupported;
    assert_eq!(
        told(&machine, &user(BOB, &[DEV]), Action::Read, "/srv/f"),
        ["chmod g+r /srv/f"]
    );
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/f"),
        ["none for bob alone: /srv/f takes no access list. Give it to a group of bob"]
    );
    machine.mount("/srv", |mount| mount.kind = "vfat".to_owned());
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/f"),
        ["mount /srv with other options: vfat stores no owner or mode"]
    );
}

#[test]
fn flags_and_mounts_are_lifted_and_put_back() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/m", 0o755, 0, 0);
    machine.file("/srv/m/f", 0o600, ANN, DEV).flags.immutable = Some("-i");
    machine.mount("/srv/m", |mount| {
        mount.is_read_only = true;
        mount.no_exec = true;
        mount.no_setuid = true;
        mount.no_devices = true;
    });
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/m/f"),
        [
            "mount -o remount,bind,rw,nosuid,nodev,noexec /srv/m",
            "chattr -i /srv/m/f",
            "setfacl -m u:bob:r-- /srv/m/f",
            "chattr +i /srv/m/f",
            "mount -o remount,bind,ro,nosuid,nodev,noexec /srv/m",
        ]
    );
    assert_eq!(
        told(&machine, &bob(), Action::Write, "/srv/m/f"),
        [
            "mount -o remount,bind,rw,nosuid,nodev,noexec /srv/m",
            "chattr -i /srv/m/f",
            "setfacl -m u:bob:-w- /srv/m/f",
        ]
    );
    machine.mount("/srv/m", |mount| mount.is_read_only_everywhere = true);
    machine.file("/srv/m/log", 0o666, ANN, DEV);
    machine.mount("/srv/m", |mount| mount.is_read_only_everywhere = true);
    assert_eq!(
        told(&machine, &bob(), Action::Write, "/srv/m/log"),
        ["mount -o remount,rw /srv/m"]
    );
}

#[test]
fn a_process_with_files_of_its_own_gets_its_paths_and_numbers() {
    let mut machine = Machine::new(LINUX);
    machine.root = Some("/proc/812/root".into());
    machine.file("/srv/f", 0o600, ANN, DEV);
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/f"),
        ["setfacl -m u:1002:r-- /proc/812/root/srv/f"]
    );
    machine.mount("/srv", |mount| mount.is_read_only = true);
    assert_eq!(
        told(&machine, &bob(), Action::Write, "/srv/f"),
        [
            "start bob with /srv mounted for writing",
            "open /srv/f to bob from where /srv can be written"
        ]
    );
}

#[test]
fn nothing_is_opened_when_that_does_not_help() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/image", 0o755, 0, 0);
    machine.file("/srv/image/f", 0o600, ANN, DEV);
    machine.mount("/srv/image", |mount| {
        mount.kind = "squashfs".to_owned();
        mount.is_read_only_everywhere = true;
    });
    for action in [Action::Read, Action::Write] {
        assert_eq!(
            told(&machine, &bob(), action, "/srv/image/f"),
            ["none: /srv/image cannot be written"]
        );
    }
    machine.directory("/srv/box", 0o1777, 0, 0);
    machine.file("/srv/box/f", 0o666, ANN, DEV);
    assert_eq!(
        told(&machine, &bob(), Action::Delete, "/srv/box/f"),
        ["remove /srv/box/f as ann or root"]
    );
    machine.file("/srv/box/root", 0o666, 0, 0);
    assert_eq!(
        told(&machine, &bob(), Action::Delete, "/srv/box/root"),
        ["remove /srv/box/root as root"]
    );
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/gone"),
        Vec::<String>::new()
    );
}

#[test]
fn what_a_unit_keeps_away_is_changed_in_the_unit() {
    let mut machine = Machine::new(LINUX);
    machine.root = Some("/proc/812/root".into());
    let subject = Subject {
        unit: Some("app.service".to_owned()),
        ..bob()
    };
    machine.directory("/home", 0, 0, 0);
    machine.mount("/home", |mount| {
        mount.source = "/systemd/inaccessible/dir".into();
    });
    assert_eq!(
        told(&machine, &subject, Action::Read, "/home/ann/f"),
        [
            "change ProtectHome or InaccessiblePaths in app.service. Opening /home to bob does not help"
        ]
    );
    machine.directory("/srv/data", 0o777, 0, 0);
    machine.mount("/srv", |mount| mount.is_read_only = true);
    let ask = |machine: &Machine| told(machine, &subject, Action::Create, "/srv/data/new");
    assert_eq!(
        ask(&machine),
        [
            "add ReadWritePaths=/srv/data to app.service, when it is one of its settings that forbids this"
        ]
    );
    machine.mount("/srv", |mount| mount.is_read_only_everywhere = true);
    assert_eq!(ask(&machine), ["start bob with /srv mounted for writing"]);
}

#[test]
fn what_no_permission_opens_gets_none() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/kept", 0o600, 0, 0).is_frozen = true;
    machine.file("/srv/sealed", 0o666, 0, 0).flags.sealed = true;
    machine.file("/srv/swap", 0o666, 0, 0);
    machine.swap = Some("/srv/swap".into());
    let ask = |action, path| told(&machine, &bob(), action, path);
    let snapshot = ["none: /srv/kept is in a snapshot. Change the original of it"];
    assert_eq!(ask(Action::Read, "/srv/kept"), snapshot);
    assert_eq!(ask(Action::Write, "/srv/kept"), snapshot);
    assert_eq!(
        ask(Action::Write, "/srv/sealed"),
        ["none: put a new file in the place of /srv/sealed"]
    );
    assert_eq!(
        ask(Action::Write, "/srv/swap"),
        ["end that first: swapoff /srv/swap"]
    );
}

#[test]
fn every_change_says_how_much_it_opens() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/a", 0o750, ANN, DEV);
    machine.directory("/srv/a/box", 0o755, ANN, DEV);
    machine.file("/srv/a/box/f", 0o640, ANN, DEV);
    let ask = |machine: &Machine, action, path| opened(machine, &bob(), action, path);
    let everything = "bob can then make, rename, remove and replace everything in it";
    assert_eq!(
        ask(&machine, Action::Delete, "/srv/a/box/f"),
        ["bob can then use what is open in it", everything]
    );
    assert_eq!(
        ask(&machine, Action::Write, "/srv/a/box/f")[1],
        "bob can then change it"
    );
    machine.directory("/srv/closed", 0o700, ANN, DEV);
    assert_eq!(
        ask(&machine, Action::Create, "/srv/closed/new"),
        [everything]
    );
    machine.directory("/srv/tmp", 0o1754, ANN, DEV);
    assert_eq!(
        ask(&machine, Action::Create, "/srv/tmp/new"),
        [
            "bob can then use what is open in it and make files in it, and rename and remove \
             their own"
        ]
    );
    machine.directory("/srv/own", 0o1077, BOB, DEV);
    assert_eq!(
        ask(&machine, Action::Read, "/srv/own"),
        ["bob can then list the names in it"]
    );
    machine.file("/srv/plain", 0o600, ANN, OPS).list = AccessList::Unsupported;
    assert_eq!(
        ask(&machine, Action::Read, "/srv/plain")[0],
        "everybody in group ops can then read it"
    );
    machine.file("/srv/log", 0o666, ANN, DEV).flags.append_only = Some("-a");
    machine.mount("/srv", |mount| mount.is_read_only = true);
    assert_eq!(
        ask(&machine, Action::Write, "/srv/log"),
        [
            "whoever the permissions let can then change what is on it",
            "whoever its permissions let can then change it or remove it"
        ]
    );
    machine = Machine::new(Platform::MacOs);
    machine.directory("/srv/box", 0o755, ANN, DEV);
    machine.file("/srv/box/f", 0o600, ANN, DEV);
    for (action, path, power) in [
        (Action::Read, "/srv/box/f", "read it"),
        (Action::Write, "/srv/box/f", "change it"),
        (Action::Create, "/srv/box/new", "make files in it"),
        (Action::Create, "/srv/box/new/", "make directories in it"),
        (Action::Delete, "/srv/box/f", "remove it"),
    ] {
        let lines = ask(&machine, action, path);
        assert_eq!(lines, [format!("bob can then {power}")], "{action:?}");
    }
}

#[test]
fn a_change_that_other_programs_refuse_comes_with_a_warning() {
    let mut machine = Machine::new(LINUX);
    let list = vec![
        entry(Tag::Owner, 6),
        entry(Tag::User(1003), 2),
        entry(Tag::OwningGroup, 4),
        entry(Tag::Mask, 4),
        entry(Tag::Other, 0),
    ];
    machine.directory("/home", 0o755, 0, 0);
    machine.directory("/home/ann", 0o755, ANN, DEV);
    machine.directory("/home/ann/.ssh", 0o755, ANN, DEV);
    machine.file("/home/ann/.ssh/authorized_keys", 0o644, ANN, DEV);
    machine.directory("/home/ann/box", 0o755, ANN, DEV);
    machine.file("/home/ann/closed", 0o600, ANN, DEV);
    machine.file("/home/ann/open", 0o640, ANN, DEV);
    machine.file("/home/ann/masked", 0o640, ANN, DEV).list = AccessList::Posix(list);
    let ask = |action, path: &str| {
        let lines = opened(&machine, &bob(), action, &format!("/home/ann{path}"));
        lines.into_iter().find(|line| !line.starts_with("bob can"))
    };
    let ssh = |path| {
        format!(
            "/home/ann{path} then has write permission for its group, and sshd can refuse the keys \
             of ann"
        )
    };
    assert_eq!(ask(Action::Create, "/new"), Some(ssh("")));
    assert_eq!(ask(Action::Create, "/.ssh/new"), Some(ssh("/.ssh")));
    let keys = "/.ssh/authorized_keys";
    assert_eq!(ask(Action::Write, keys), Some(ssh(keys)));
    assert_eq!(ask(Action::Create, "/box/new"), None);
    assert_eq!(ask(Action::Read, "/open"), None);
    assert_eq!(ask(Action::Write, "/masked"), None);
    let private = ask(Action::Read, "/closed").unwrap();
    assert!(private.contains("wants it private"), "{private}");
}

#[test]
fn a_key_of_ssh_is_not_opened_to_others() {
    // Put together here, so that no scanner takes the test for a leak.
    let header = |kind: &str| format!("-----BEGIN {kind} KEY-----\n");
    let key = format!("comment\n{}x\n", header("OPENSSH PRIVATE"));
    let tls = header("RSA PRIVATE");
    let public = header("PUBLIC");
    let text = format!("it starts with {}", header("PRIVATE"));
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/.ssh", 0o700, ANN, DEV);
    for (path, contents) in [
        ("/srv/.ssh/work", key.as_str()),
        ("/srv/moved", &key),
        ("/srv/site.key", &tls),
        ("/srv/public", &public),
        ("/srv/text", &text),
    ] {
        machine.file(path, 0o600, ANN, DEV);
        machine.fill(path, contents.as_bytes());
    }
    machine.file("/srv/own", 0o077, BOB, DEV);
    machine.fill("/srv/own", key.as_bytes());
    let refusal = |path: &str| {
        format!(
            "none: {path} is a private key, and ssh refuses one that others may read. Use it as \
             ann, or give bob another key"
        )
    };
    for action in [Action::Read, Action::Write] {
        for path in ["/srv/.ssh/work", "/srv/moved"] {
            assert_eq!(told(&machine, &bob(), action, path), [refusal(path)]);
        }
        for path in ["/srv/site.key", "/srv/public", "/srv/text", "/srv/own"] {
            let told = told(&machine, &bob(), action, path);
            assert!(!told[0].starts_with("none"), "{told:?}");
        }
    }
    let warned = |machine: &Machine, action, path| opened(machine, &bob(), action, path).pop();
    assert_eq!(
        warned(&machine, Action::Read, "/srv/site.key").unwrap(),
        "/srv/site.key holds a private key, which bob can then copy, and a program that wants it \
         private can refuse it"
    );
    machine.platform = Platform::MacOs;
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/.ssh/work")[1],
        "chmod +a 'user:bob allow read' /srv/.ssh/work"
    );
    for (action, end) in [(Action::Read, "copy"), (Action::Write, "replace")] {
        assert_eq!(
            warned(&machine, action, "/srv/.ssh/work").unwrap(),
            format!("/srv/.ssh/work holds a private key, which bob can then {end}")
        );
    }
}

#[test]
fn a_key_that_cannot_be_read_is_known_by_its_name() {
    for (path, expected) in [
        ("/home/ann/.ssh/id_ed25519", true),
        ("/home/ann/.ssh/work", true),
        ("/home/ann/.ssh/id_ed25519.pub", false),
        ("/home/ann/.ssh/authorized_keys", false),
        ("/home/ann/.ssh/known_hosts.old", false),
        ("/home/ann/.ssh/config", false),
        ("/etc/ssh/ssh_host_rsa_key", true),
        ("/srv/id_rsa", true),
        ("/srv/id_rsa.pub", false),
        ("/srv/id_map.csv", false),
        ("/srv/talk.key", false),
        ("/srv/hot_key", false),
    ] {
        let path = Path::new(path);
        let is_in_ssh = path.parent().unwrap().ends_with(".ssh");
        assert_eq!(has_name_of_key(path, is_in_ssh), expected, "{path:?}");
    }
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/id_rsa", 0o600, ANN, DEV);
    machine.close("/srv/id_rsa");
    let told = told(&machine, &bob(), Action::Read, "/srv/id_rsa");
    assert!(told[0].starts_with("none: /srv/id_rsa may be a private key"));
}

#[test]
fn a_door_to_root_comes_with_a_warning() {
    let mut machine = Machine::new(LINUX);
    let ask = |machine: &Machine| opened(machine, &bob(), Action::Write, "/srv/docker.sock").pop();
    machine.add("/srv/docker.sock", node(Kind::Socket, 0o660, 0, DEV));
    assert_eq!(
        ask(&machine).unwrap(),
        "whoever may use this socket can act as root on the host"
    );
    machine.add("/srv/docker.sock", node(Kind::Socket, 0o660, ANN, DEV));
    assert_eq!(
        ask(&machine).unwrap(),
        "whoever may use this socket can act as ann"
    );
    machine.add("/srv/disk", node(Kind::BlockDevice, 0o660, 0, 0));
    machine.kernel = None;
    let lines = opened(&machine, &bob(), Action::Read, "/srv/disk");
    assert!(lines[1].contains("every file on the disk"), "{lines:?}");
}

#[test]
fn a_file_behind_a_program_is_opened_below_it() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/pool", 0o755, 0, 0);
    machine.file("/srv/pool/f", 0o640, ANN, OPS);
    machine.file("/srv/pool/w", 0o660, ANN, DEV);
    machine.mount("/srv/pool", |mount| {
        mount.enforcement = Enforcement::Twice;
        mount.kind = "fuse.mergerfs".to_owned();
    });
    machine.kernel = Some(Err(Code::EACCES));
    assert_eq!(
        told(&machine, &bob(), Action::Write, "/srv/pool/f"),
        ["chmod g+w /srv/pool/f"]
    );
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/pool/w"),
        [
            "open what is below /srv/pool to bob: fuse.mergerfs does not have to look at the access list of /srv/pool/w"
        ]
    );
}

#[test]
fn advises_where_a_command_would_open_too_much() {
    let mut machine = Machine::new(LINUX);
    machine.directory("/srv/data", 0o755, 0, 0);
    machine.file("/srv/data/run", 0o755, 0, 0);
    machine.mount("/srv/data", |mount| mount.no_exec = true);
    assert_eq!(
        told(&machine, &bob(), Action::Execute, "/srv/data/run"),
        ["copy it out of /srv/data and execute that"]
    );
    machine.directory("/tmp", 0o1777, 0, 0);
    machine.file("/srv/f", 0o600, ANN, DEV);
    machine.link("/tmp/f", "/srv/f", ANN);
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/tmp/f"),
        [
            "use the path that /tmp/f leads to",
            "setfacl -m u:bob:r-- /srv/f"
        ]
    );
}

#[test]
fn root_gets_an_execute_bit_that_opens_the_least() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/own", 0o644, 0, 0);
    machine.file("/srv/other", 0o644, ANN, DEV);
    assert_eq!(
        told(&machine, &root(), Action::Execute, "/srv/own"),
        ["chmod u+x /srv/own"]
    );
    assert_eq!(
        told(&machine, &root(), Action::Execute, "/srv/other"),
        ["setfacl -m u:root:r-x /srv/other"]
    );
    machine.platform = Platform::MacOs;
    assert_eq!(
        told(&machine, &bob(), Action::Execute, "/srv/other"),
        [
            "chmod u+x /srv/other",
            "chmod +a 'user:bob allow execute' /srv/other"
        ]
    );
    assert_eq!(
        told(&machine, &root(), Action::Execute, "/srv/other"),
        ["chmod u+x /srv/other"]
    );
}

#[test]
fn macos_gets_entries_of_its_own_kind() {
    use crate::acl::{Ace, Who};
    let mut machine = Machine::new(Platform::MacOs);
    machine.directory("/srv/d", 0o1777, ANN, DEV);
    machine.file("/srv/d/f", 0o600, ANN, DEV);
    let denied = Ace {
        who: Who::Group(OPS),
        allows: false,
        rights: vec![Right::Read, Right::Delete],
        only_inherited: false,
        is_inherited: false,
    };
    machine.file("/srv/d/g", 0o644, ANN, DEV).list = AccessList::Extended(vec![denied]);
    machine.directory("/srv/e", 0o700, ANN, DEV);
    machine.file("/srv/e/fixed", 0o600, ANN, DEV).flags = Flags {
        immutable: Some("nouchg,noschg"),
        ..Flags::default()
    };
    machine.mount("/srv/e", |mount| mount.is_read_only = true);
    for (action, path, expected) in [
        (
            Action::Read,
            "/srv/d/f",
            &["chmod +a 'user:bob allow read' /srv/d/f"][..],
        ),
        (
            Action::Delete,
            "/srv/d/f",
            &["chmod +a 'user:bob allow delete' /srv/d/f"],
        ),
        (
            Action::Read,
            "/srv/d/g",
            &["chmod '+a#' 0 'user:bob allow read' /srv/d/g"],
        ),
        (
            Action::Delete,
            "/srv/d/g",
            &["chmod '+a#' 0 'user:bob allow delete' /srv/d/g"],
        ),
        (
            Action::Create,
            "/srv/e/new/",
            &[
                "mount -u -w /srv/e",
                "chmod +a 'user:bob allow search,add_subdirectory' /srv/e",
            ],
        ),
        (
            Action::Read,
            "/srv/e/fixed",
            &[
                "mount -u -w /srv/e",
                "chmod +a 'user:bob allow search' /srv/e",
                "chflags nouchg,noschg /srv/e/fixed",
                "chmod +a 'user:bob allow read' /srv/e/fixed",
                "chflags uchg,schg /srv/e/fixed",
                "mount -u -r /srv/e",
            ],
        ),
    ] {
        assert_eq!(
            told(&machine, &bob(), action, path),
            expected,
            "{action:?} {path}"
        );
    }
}

#[test]
fn macos_gets_a_place_where_chmod_would_ask_for_one() {
    use crate::acl::{Ace, Who};
    let mut machine = Machine::new(Platform::MacOs);
    machine.directory("/srv/d", 0o1777, ANN, DEV);
    machine.link("/srv/d/link", "/gone", ANN);
    let ace = |allows| Ace {
        who: Who::User(ANN),
        allows,
        rights: vec![Right::Write],
        only_inherited: false,
        is_inherited: false,
    };
    let disordered = AccessList::Extended(vec![ace(true), ace(false)]);
    machine.file("/srv/d/f", 0o600, ANN, DEV).list = disordered;
    assert_eq!(
        told(&machine, &bob(), Action::Read, "/srv/d/f"),
        ["chmod '+a#' 2 'user:bob allow read' /srv/d/f"]
    );
    assert_eq!(
        told(&machine, &bob(), Action::Delete, "/srv/d/link"),
        ["chmod -h +a 'user:bob allow delete' /srv/d/link"]
    );
}

/// The kernel remembers that a directory is open to everybody when somebody enters
/// it and no denial was met before the entry that allows it.
#[test]
fn macos_is_not_made_to_forget_a_denial() {
    use crate::acl::{Ace, Who};
    let mut machine = Machine::new(Platform::MacOs);
    let deny = |who| Ace {
        who,
        allows: false,
        rights: vec![Right::Execute],
        only_inherited: false,
        is_inherited: false,
    };
    let told = |machine: &Machine| told(machine, &bob(), Action::Execute, "/srv/d");
    let mut list = |mode, entries| {
        machine.directory("/srv/d", mode, ANN, DEV).list = AccessList::Extended(entries);
        told(&machine)
    };
    let refused = ["none for bob alone: macOS would forget who may not enter /srv/d"];
    assert_eq!(list(0o755, vec![deny(Who::Group(OPS))]), refused);
    let allowed = |place| {
        [format!(
            "chmod '+a#' {place} 'user:bob allow search' /srv/d"
        )]
    };
    assert_eq!(list(0o754, vec![deny(Who::Group(OPS))]), allowed(0));
    let entries = vec![deny(Who::User(ANN)), deny(Who::Group(OPS))];
    assert_eq!(list(0o755, entries), allowed(1));
}

#[test]
fn macos_devices_take_no_list() {
    let mut machine = Machine::new(Platform::MacOs);
    machine.directory("/srv/dev", 0o755, 0, 0);
    let device = node(Kind::CharacterDevice, 0o600, ANN, OPS);
    machine.add("/srv/dev/disk", device);
    let told = |subject: &Subject, action| told(&machine, subject, action, "/srv/dev/disk");
    assert_eq!(told(&bob(), Action::Read), ["chmod g+r /srv/dev/disk"]);
    assert_eq!(
        told(&user(BOB, &[]), Action::Write),
        ["none for bob alone: /srv/dev/disk takes no access list. Give it to a group of bob"]
    );
    assert_eq!(
        told(&bob(), Action::Delete),
        ["chmod +a 'user:bob allow delete_child' /srv/dev"]
    );
}

#[derive(Debug, Clone)]
struct Protection {
    mode: u32,
    owner: u32,
    group: u32,
    entries: Vec<PosixEntry>,
}

fn protection() -> impl Strategy<Value = Protection> {
    let people = &[ANN, BOB, 1003];
    let groups = &[DEV, OPS, 70];
    let named = proptest::collection::vec(0..8_u32, 7);
    (
        0..0o1000_u32,
        proptest::sample::select(people),
        proptest::sample::select(groups),
        proptest::option::of((named, 0..64_u32)),
    )
        .prop_map(move |(mode, owner, group, list)| {
            let mut entries = Vec::new();
            if let Some((bits, chosen)) = list {
                let named = people
                    .map(Tag::User)
                    .into_iter()
                    .chain(groups.map(Tag::Group));
                entries.extend([
                    entry(Tag::Owner, mode >> 6),
                    entry(Tag::OwningGroup, bits[6]),
                ]);
                entries.extend(
                    named
                        .enumerate()
                        .filter(|(place, _)| chosen >> place & 1 == 1)
                        .map(|(place, tag)| entry(tag, bits[place])),
                );
                entries.extend([entry(Tag::Mask, mode >> 3), entry(Tag::Other, mode)]);
            }
            Protection {
                mode,
                owner,
                group,
                entries,
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn a_fix_is_enough_and_opens_nothing_else(
        places in proptest::collection::vec(protection(), 3),
        action in proptest::sample::select(&[
            Action::Read, Action::Write, Action::Execute, Action::Create,
        ][..]),
        groups in proptest::sample::subsequence(vec![DEV, OPS, 70], 0..3),
    ) {
        let mut machine = Machine::new(LINUX);
        let paths = ["/srv/a", "/srv/a/b", "/srv/a/b/f"];
        for (place, path) in places.iter().zip(paths) {
            let node = if path.ends_with('f') {
                machine.file(path, place.mode, place.owner, place.group)
            } else {
                machine.directory(path, place.mode, place.owner, place.group)
            };
            if !place.entries.is_empty() {
                node.list = AccessList::Posix(place.entries.clone());
            }
        }
        let had_empty_mask = places
            .iter()
            .any(|place| !place.entries.is_empty() && place.mode & 0o070 == 0);
        let subject = user(BOB, &groups);
        let path = if action == Action::Create { "/srv/a/b/new" } else { "/srv/a/b/f" };
        let others: Vec<Subject> = [ANN, 1003, 1004]
            .into_iter()
            .flat_map(|uid| [vec![], vec![DEV], vec![OPS, 70], vec![DEV, OPS, 70]]
                .map(|groups| user(uid, &groups)))
            .collect();
        let survey = |machine: &Machine| -> Vec<Verdict> {
            let mut verdicts = Vec::new();
            for other in &others {
                for path in paths {
                    for action in [Action::Read, Action::Write, Action::Execute] {
                        verdicts.push(machine.judge(other, action, path).verdict());
                    }
                }
            }
            verdicts
        };
        let before = survey(&machine);
        for remedy in machine.remedies(&subject, action, path) {
            let Remedy::Change(change) = remedy else {
                panic!("every file here can be opened, and got {remedy:?}");
            };
            machine.apply(&change);
        }
        prop_assert_eq!(machine.judge(&subject, action, path).verdict(), Verdict::Allowed);
        for (old, new) in before.iter().zip(survey(&machine)) {
            prop_assert!(*old == new || had_empty_mask && new == Verdict::Denied);
        }
    }
}
