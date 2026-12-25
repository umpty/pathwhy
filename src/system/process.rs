//! What Linux tells about a process.

use crate::rule::Doubt;
use crate::subject::{Capabilities, IdMap};

/// The identity in `/proc/<pid>/status`.
#[derive(Debug, PartialEq, Eq)]
pub struct Status {
    /// The user that files are opened with.
    pub uid: u32,
    /// Every group, the one that files are opened with first.
    pub groups: Vec<u32>,
    pub effective: Capabilities,
    /// What a program starts with that this process executes.
    pub after_execution: Capabilities,
    /// What a program can gain at most, also as root.
    pub bounding: Capabilities,
}

impl Status {
    /// Nothing when a line is missing or has another shape.
    pub fn parse(text: &str) -> Option<Self> {
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        };
        let numbers = |name: &str| -> Option<Vec<u32>> {
            field(name)?
                .split_whitespace()
                .map(|number| number.parse().ok())
                .collect()
        };
        let capabilities = |name: &str| {
            u64::from_str_radix(field(name)?.trim(), 16)
                .ok()
                .map(Capabilities::from_bits)
        };
        let uid = *numbers("Uid")?.get(3)?;
        let bounding = capabilities("CapBnd")?;
        let mut groups = vec![*numbers("Gid")?.get(3)?];
        for group in numbers("Groups")? {
            if !groups.contains(&group) {
                groups.push(group);
            }
        }
        Some(Self {
            uid,
            groups,
            effective: capabilities("CapEff")?,
            // Root gains them again, unless the process gave that up.
            after_execution: match (uid, field("NoNewPrivs").map(str::trim)) {
                (0, Some("1")) => bounding.common(capabilities("CapPrm")?),
                (0, _) => bounding,
                _ => capabilities("CapAmb").unwrap_or_default(),
            },
            bounding,
        })
    }
}

/// What the label of a process in `/proc/<pid>/attr/current` says: a context of
/// `SELinux`, or a profile of `AppArmor` with its mode.
pub fn confinement(label: &str) -> Option<Doubt> {
    let label = label.trim_end_matches(['\0', '\n']);
    let doubt = |name, profile: &str| {
        Some(Doubt::SecurityModule {
            name,
            profile: Some(profile.to_owned()),
        })
    };
    if let Some((profile, mode)) = label.rsplit_once(" (") {
        return match mode {
            "complain)" | "unconfined)" => None,
            _ => doubt("AppArmor", profile),
        };
    }
    let is_context = label.split(':').count() >= 3;
    if is_context {
        doubt("SELinux", label)
    } else {
        None
    }
}

/// The service of systemd that a process belongs to, from `/proc/<pid>/cgroup`.
pub fn unit(groups: &str) -> Option<String> {
    let path = groups.lines().find_map(|line| {
        let (_, rest) = line.split_once(':')?;
        let (controllers, path) = rest.split_once(':')?;
        matches!(controllers, "" | "name=systemd").then_some(path)
    })?;
    // A session or a container is in a scope, which has no file with settings.
    let is_unit = |name: &&str| [".service", ".scope"].iter().any(|end| name.ends_with(end));
    path.split('/')
        .rfind(is_unit)
        .filter(|name| name.ends_with(".service"))
        .map(str::to_owned)
}

/// The columns of a table such as `/proc/self/uid_map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The numbers in the namespace that the table belongs to.
    Inside = 0,
    /// Those of the namespace that reads it.
    Outside = 1,
}

/// Reads one side of the table. Lines of another shape are left out.
pub fn parse_ids(map: &str, side: Side) -> IdMap {
    let range = |line: &str| {
        let fields: Vec<u32> = line
            .split_whitespace()
            .map(|field| field.parse().ok())
            .collect::<Option<_>>()?;
        Some((*fields.get(side as usize)?, *fields.get(2)?))
    };
    IdMap::new(map.lines().filter_map(range).collect())
}

/// Whether a list such as `/proc/sys/fs/binfmt_misc` names no format that was added
/// to the kernel.
pub fn has_no_formats(mut names: impl Iterator<Item = String>) -> bool {
    names.all(|name| name == "register" || name == "status")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subject::Capability;
    use proptest::prelude::*;

    const STATUS: &str = "Name:\tcat\nUmask:\t0022\nUid:\t1000\t1001\t1002\t1003\n\
        Gid:\t50\t51\t52\t53\nGroups:\t4 53 27 \nCapInh:\t0000000000000000\n\
        CapPrm:\t0000000000000004\n\
        CapEff:\t0000000000000004\nCapBnd:\t00000000a80425fb\n\
        CapAmb:\t0000000000000002\nNoNewPrivs:\t0\n";

    #[test]
    fn reads_the_identity_that_opens_files() {
        let status = Status::parse(STATUS).unwrap();
        assert_eq!(status.uid, 1003);
        assert_eq!(status.groups, [53, 4, 27]);
        assert!(status.effective.has(Capability::DacReadSearch));
        assert!(!status.effective.has(Capability::DacOverride));
        assert!(status.bounding.has(Capability::DacOverride));
    }

    #[test]
    fn knows_what_an_executed_program_keeps() {
        let after = |text: &str| Status::parse(text).unwrap().after_execution;
        let user = after(STATUS);
        assert!(user.has(Capability::DacOverride) && !user.has(Capability::DacReadSearch));
        let root = STATUS.replace("1003", "0");
        assert_eq!(after(&root), Capabilities::from_bits(0xa804_25fb));
        let tied = root.replace("NoNewPrivs:\t0", "NoNewPrivs:\t1");
        assert_eq!(after(&tied), Capabilities::NONE);
    }

    #[test]
    fn refuses_a_status_with_a_line_missing() {
        for name in ["Uid", "Gid", "Groups", "CapEff", "CapBnd"] {
            assert_eq!(Status::parse(&STATUS.replace(name, "Gone")), None, "{name}");
        }
        assert_eq!(Status::parse(&STATUS.replace("1003", "x")), None);
    }

    #[test]
    fn reads_the_label_of_a_security_module() {
        let name = |label| match confinement(label) {
            Some(Doubt::SecurityModule {
                name,
                profile: Some(profile),
            }) => Some((name, profile)),
            _ => None,
        };
        assert_eq!(
            name("docker-default (enforce)\n"),
            Some(("AppArmor", "docker-default".to_owned()))
        );
        assert_eq!(
            name("system_u:system_r:httpd_t:s0\0"),
            Some(("SELinux", "system_u:system_r:httpd_t:s0".to_owned()))
        );
        assert_eq!(name("unconfined\n"), None);
        assert_eq!(name("firefox (complain)\n"), None);
        assert_eq!(name("firefox (unconfined)\n"), None);
        assert_eq!(name(""), None);
    }

    #[test]
    fn knows_which_users_have_a_number() {
        let full = parse_ids("         0          0 4294967295\n", Side::Inside);
        assert!(full.is_full() && full.contains(65534));
        let partial = parse_ids("0 1000 1\n1 100000 65536\nbroken\n", Side::Inside);
        assert!(!partial.is_full());
        assert!(partial.contains(0) && partial.contains(65536));
        assert!(!partial.contains(65537));
        let outside = parse_ids("0 1000 1\n1 100000 65536\n", Side::Outside);
        assert!(outside.contains(1000) && outside.contains(100_001));
        assert!(!outside.contains(0));
        assert!(!parse_ids("", Side::Inside).contains(0));
    }

    #[test]
    fn finds_the_unit_of_a_service() {
        for (groups, expected) in [
            ("0::/system.slice/app@1.service\n", Some("app@1.service")),
            ("0::/system.slice/app.service/worker\n", Some("app.service")),
            (
                "4:memory:/\n1:name=systemd:/system.slice/app.service\n0::/\n",
                Some("app.service"),
            ),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n",
                None,
            ),
            ("0::/user.slice/user-1000.slice/session-3.scope\n", None),
            ("0::/\n", None),
            ("broken\n", None),
        ] {
            assert_eq!(unit(groups).as_deref(), expected, "{groups}");
        }
    }

    #[test]
    fn knows_the_names_that_are_no_format() {
        let names = |names: &[&str]| has_no_formats(names.iter().map(ToString::to_string));
        assert!(names(&["register", "status"]));
        assert!(!names(&["register", "status", "qemu-arm"]));
    }

    proptest! {
        #[test]
        fn no_text_breaks_the_parsers(text: String) {
            Status::parse(&text);
            confinement(&text);
            unit(&text);
            parse_ids(&text, Side::Outside).contains(7);
        }
    }
}
