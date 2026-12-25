use std::rc::Rc;

use super::*;
use crate::acl::Ace;
use crate::judge::World;
use crate::node::Meaning;
use crate::perm::Perm;
use crate::sample::{ANN, BOB, DEV, LINUX, Machine, OPS, RW, node, root, user};
use crate::subject::Capability;

fn mount(kind: &str) -> Rc<Mount> {
    Rc::new(Mount {
        point: "/srv/m".into(),
        kind: kind.to_owned(),
        enforcement: Enforcement::Server,
        ..Mount::default()
    })
}

/// One sentence per line.
fn told(sentences: impl IntoIterator<Item = String>) -> String {
    sentences.into_iter().collect::<Vec<_>>().join("\n")
}

#[test]
fn every_rule_has_a_sentence() {
    let machine = Machine::new(LINUX);
    let words = Words {
        names: &machine,
        subject: &user(BOB, &[OPS]),
        platform: LINUX,
        root: machine.root(),
    };
    let rules = [
        Rule::NoExecuteBit,
        Rule::Sticky {
            owner: ANN,
            directory_owner: BOB,
        },
        Rule::Sticky {
            owner: 0,
            directory_owner: 0,
        },
        Rule::Immutable { cleared_by: "-i" },
        Rule::AppendOnly { cleared_by: "-a" },
        Rule::ReadOnly(mount("ext4")),
        Rule::NoExec(mount("ext4")),
        Rule::NoDevices(mount("ext4")),
        Rule::Frozen,
        Rule::Swap,
        Rule::Sealed,
        Rule::NoLinks(mount("ext4")),
        Rule::HiddenBySystemd(mount("tmpfs")),
        Rule::NoProgram,
        Rule::ProtectedLink { owner: ANN },
        Rule::Private {
            owner: ANN,
            mount: mount("fuse.sshfs"),
        },
        Rule::Missing,
        Rule::NotDirectory(Kind::Pipe),
        Rule::TooManyLinks,
        Rule::TooLong,
        Rule::Exists(Kind::Link),
        Rule::NotEmpty,
        Rule::MountPoint,
        Rule::NoName,
        Rule::NotExecutable(Kind::Socket),
        Rule::TooManyScripts,
        Rule::NotOpened,
        Rule::Unexplained,
    ];
    insta::assert_snapshot!(told(rules.iter().map(|rule| format!(
        "{}: {}",
        rule.name(),
        words.rule(Path::new("/srv/box/f"), None, rule)
    ))));
}

#[test]
fn every_permission_has_a_sentence() {
    let machine = Machine::new(LINUX);
    let subject = user(BOB, &[OPS]);
    let mut lines = Vec::new();
    let entry = |tag, has, left| Basis::Entry { tag, has, left };
    let ace = |who, allows| Basis::Ace {
        place: 2,
        ace: Ace {
            who,
            allows,
            rights: Vec::new(),
            only_inherited: false,
            is_inherited: false,
        },
    };
    let mode = |class, has| Basis::Mode { class, has };
    for (platform, kind, purpose, basis) in [
        (LINUX, Kind::File, Use::Read, mode(Class::Owner, Perm::W)),
        (
            LINUX,
            Kind::Directory,
            Use::Read,
            mode(Class::Group, Perm::X),
        ),
        (
            LINUX,
            Kind::Directory,
            Use::Enter,
            mode(Class::Others, Perm::NONE),
        ),
        (
            LINUX,
            Kind::File,
            Use::Write,
            entry(Tag::User(BOB), RW, Perm::R),
        ),
        (
            LINUX,
            Kind::File,
            Use::Execute,
            entry(Tag::Group(OPS), RW, RW),
        ),
        (
            LINUX,
            Kind::Directory,
            Use::AddFile,
            entry(Tag::OwningGroup, RW, RW),
        ),
        (LINUX, Kind::Directory, Use::Remove, Basis::Groups),
        (
            LINUX,
            Kind::File,
            Use::Read,
            Basis::Capability(Capability::DacReadSearch),
        ),
        (
            Platform::MacOs,
            Kind::Directory,
            Use::AddDirectory,
            ace(Who::User(BOB), true),
        ),
        (
            Platform::MacOs,
            Kind::File,
            Use::Read,
            ace(Who::Group(77), false),
        ),
        (
            Platform::MacOs,
            Kind::File,
            Use::Read,
            ace(Who::Unknown, false),
        ),
        (Platform::MacOs, Kind::File, Use::Read, Basis::Superuser),
    ] {
        let words = Words {
            names: &machine,
            subject: &subject,
            platform,
            root: machine.root(),
        };
        let step = Step {
            path: "/srv/f".into(),
            node: node(kind, 0o640, ANN, DEV),
            purpose,
            answer: Answer::Allowed(basis),
        };
        lines.extend(words.step(&step));
        if lines.len() == 1 {
            let own = node(kind, 0o640, BOB, DEV);
            lines.extend(words.step(&Step { node: own, ..step }));
        }
    }
    insta::assert_snapshot!(told(lines));
}

#[test]
fn every_doubt_and_every_note_has_a_sentence() {
    let machine = Machine::new(LINUX);
    let subject = Subject {
        origin: Origin::Process(812),
        ..root()
    };
    let words = Words {
        names: &machine,
        subject: &subject,
        platform: LINUX,
        root: machine.root(),
    };
    let path = || "/srv/f".into();
    let own = Mount {
        enforcement: Enforcement::Own,
        ..Mount::clone(&mount("proc"))
    };
    let twice = Mount {
        enforcement: Enforcement::Twice,
        ..Mount::clone(&mount("fuse.mergerfs"))
    };
    let doubts = [
        Doubt::SecurityModule {
            name: "AppArmor",
            profile: Some("docker-default".to_owned()),
        },
        Doubt::SecurityModule {
            name: "SELinux",
            profile: None,
        },
        Doubt::FileSystem(mount("nfs4")),
        Doubt::FileSystem(Rc::new(own)),
        Doubt::FileSystem(Rc::new(twice)),
        Doubt::UserNamespace(path()),
        Doubt::Owner(path()),
        Doubt::MappedMount(mount("ext4")),
        Doubt::UnknownMount(path()),
        Doubt::Device(path()),
        Doubt::TooDeep(path()),
        Doubt::RelativeProgram {
            file: path(),
            program: "python3".into(),
        },
        Doubt::Format(path()),
        Doubt::Hidden(path()),
        Doubt::Failed {
            path: path(),
            message: "Input/output error".to_owned(),
        },
        Doubt::MaybeScript(path()),
        Doubt::KernelLink(path()),
        Doubt::LinkToLink(path()),
        Doubt::AccessList(path()),
        Doubt::Privacy(path()),
        Doubt::Integrity(path()),
        Doubt::Sandbox,
    ];
    let notes = [
        Note::Interpreter {
            script: path(),
            program: "/bin/sh".into(),
        },
        Note::ProtectedFile {
            path: path(),
            setting: "fs.protected_regular",
        },
        Note::Loader {
            program: path(),
            loader: "/lib/ld.so".into(),
        },
        Note::AskCreate("/srv/a b".into()),
        Note::OwnTemporary {
            point: "/tmp".into(),
            setting: Some("PrivateTmp"),
        },
        Note::OwnTemporary {
            point: "/tmp".into(),
            setting: None,
        },
        Note::ShellRuns(path()),
        Note::DockerProfile,
        Note::KernelAgrees,
        Note::Profiles,
    ];
    let doubts = doubts
        .iter()
        .map(|doubt| format!("{}: {}", doubt.name(), words.doubt(doubt)));
    insta::assert_snapshot!(told(doubts.chain(notes.iter().map(note))));
}

#[test]
fn every_advice_has_a_sentence() {
    let machine = Machine::new(LINUX);
    let subject = user(BOB, &[OPS]);
    let mut lines = Vec::new();
    for origin in [Origin::Caller, Origin::Process(812)] {
        let subject = Subject {
            origin,
            ..subject.clone()
        };
        let words = Words {
            names: &machine,
            subject: &subject,
            platform: LINUX,
            root: machine.root(),
        };
        lines.push(words.advice(&Advice::NewSession {
            groups: vec![DEV, OPS],
        }));
    }
    let words = Words {
        names: &machine,
        subject: &subject,
        platform: LINUX,
        root: machine.root(),
    };
    let path = || "/srv/f".into();
    lines.extend(
        [
            Advice::RunAs {
                path: path(),
                uids: vec![ANN, 4242, 0],
            },
            Advice::NotAlone { path: path() },
            Advice::NoList { path: path() },
            Advice::MountOptions(mount("vfat")),
            Advice::NeverWritten(mount("squashfs")),
            Advice::Snapshot(path()),
            Advice::EndSwap(path()),
            Advice::Replace(path()),
            Advice::PrivateKey {
                path: path(),
                owner: ANN,
                is_certain: true,
            },
            Advice::PrivateKey {
                path: path(),
                owner: ANN,
                is_certain: false,
            },
            Advice::OpenBelow {
                path: path(),
                mount: mount("fuse.mergerfs"),
            },
            Advice::UnitSetting(mount("tmpfs")),
            Advice::LetUnitWrite {
                path: path(),
                unit: "app.service".to_owned(),
            },
            Advice::MountForProcess(mount("ext4")),
            Advice::OpenElsewhere {
                path: path(),
                mount: mount("ext4"),
            },
            Advice::ExecuteElsewhere(mount("ext4")),
            Advice::AllowOthers(mount("fuse.sshfs")),
            Advice::AvoidLink(path()),
        ]
        .iter()
        .map(|advice| words.advice(advice)),
    );
    insta::assert_snapshot!(told(lines));
}

#[test]
fn tells_who_else_gains() {
    let machine = Machine::new(LINUX);
    let words = Words {
        names: &machine,
        subject: &user(BOB, &[OPS]),
        platform: LINUX,
        root: machine.root(),
    };
    let mode = |holder| Change::Mode {
        path: "/srv/f".into(),
        node: Rc::new(node(Kind::File, 0o600, ANN, DEV)),
        is_key: false,
        holder,
        add: Perm::X,
    };
    let gains = |change: &Change| words.others_who_gain(change);
    assert_eq!(gains(&mode(Holder::Owner)), None);
    assert_eq!(
        gains(&mode(Holder::Group(DEV))).as_deref(),
        Some("group dev")
    );
    assert_eq!(
        gains(&mode(Holder::AnyExecute)).as_deref(),
        Some("its owner and whoever its access list lets execute it")
    );
    let remount = |is_back| Change::Remount {
        mount: mount("ext4"),
        is_back,
        platform: LINUX,
    };
    assert_eq!(
        gains(&remount(false)).as_deref(),
        Some("everybody whom the mode lets")
    );
    assert_eq!(gains(&remount(true)), None);
}

#[test]
fn the_setting_that_hides_a_place_is_named() {
    let machine = Machine::new(LINUX);
    let subject = Subject {
        origin: Origin::Process(812),
        unit: Some("app.service".to_owned()),
        ..user(BOB, &[OPS])
    };
    let words = Words {
        names: &machine,
        subject: &subject,
        platform: LINUX,
        root: machine.root(),
    };
    let lines = [
        "/home",
        "/run/user",
        "/srv/x",
        "/dev/kmsg",
        "/usr/lib/modules",
    ]
    .map(|point| {
        words.advice(&Advice::UnitSetting(Rc::new(Mount {
            point: point.into(),
            ..Mount::default()
        })))
    });
    insta::assert_snapshot!(told(lines));
}

#[test]
fn an_owner_without_a_number_is_not_called_nobody() {
    let machine = Machine::new(LINUX);
    let subject = user(BOB, &[OPS]);
    let words = Words {
        names: &machine,
        subject: &subject,
        platform: LINUX,
        root: machine.root(),
    };
    let mut owned = node(Kind::File, 0o600, 65534, 65534);
    owned.uid_means = &[Meaning::Foreign];
    owned.gid_means = &[Meaning::Foreign];
    let basis = Basis::Mode {
        class: Class::Others,
        has: Perm::NONE,
    };
    assert_eq!(
        words.basis(&owned, &basis),
        "bob is neither its owner (who has no number here) nor in its group (which has no \
         number here), and others have ---"
    );
}

#[test]
fn the_reason_is_about_the_file_that_was_asked_about() {
    let mut machine = Machine::new(LINUX);
    machine.file("/srv/sh", 0o755, 0, 0);
    machine.script("/srv/script", "/srv/sh", 0o755);
    machine.file("/srv/f", 0o644, 0, 0);
    let subject = user(BOB, &[OPS]);
    let words = Words {
        names: &machine,
        subject: &subject,
        platform: LINUX,
        root: machine.root(),
    };
    for (action, path, expected) in [
        (
            Action::Execute,
            "/srv/script",
            "executing /srv/script takes x",
        ),
        (Action::Read, "/srv/f", "reading /srv/f takes r"),
        (Action::Execute, "/srv", "entering /srv takes x"),
    ] {
        let reason = words
            .reason(&machine.judge(&subject, action, path))
            .unwrap();
        assert!(reason.starts_with(expected), "{reason}");
    }
}
