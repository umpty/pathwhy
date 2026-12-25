//! What Linux tells about a process.

use crate::rule::Doubt;
use crate::subject::Capabilities;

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

/// Whether a table such as `/proc/self/uid_map` leaves some numbers out.
pub fn leaves_out_ids(map: &str) -> bool {
    let fields: Vec<&str> = map.split_whitespace().collect();
    fields != ["0", "0", "4294967295"]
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
    fn sees_a_user_namespace_that_leaves_ids_out() {
        assert!(!leaves_out_ids("         0          0 4294967295\n"));
        assert!(leaves_out_ids("0 1000 1\n1 100000 65536\n"));
    }

    proptest! {
        #[test]
        fn no_text_breaks_the_parsers(text: String) {
            Status::parse(&text);
            confinement(&text);
            leaves_out_ids(&text);
        }
    }
}
