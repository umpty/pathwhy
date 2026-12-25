//! Users and groups by name and number, as the system knows them.
//!
//! The database can live in a directory service that only the C library of the
//! system reaches. A static program cannot use that, so `id` and `getent` are
//! asked, which every system brings.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::system::read_foreign;
use crate::words::Names;

/// An account and all its groups, the primary one first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub groups: Vec<u32>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Unknown {
    #[error("there is no user {0}")]
    User(String),
    #[error("there is no group {0}")]
    Group(String),
    #[error("uid {0} has no account, so its groups are not known. Name one with --group")]
    Groups(u32),
}

/// Looks an account up by name or by number.
pub fn find(user: &str) -> Result<Account, Unknown> {
    let unknown = || Unknown::User(user.to_owned());
    let (uid, name) = match user.parse() {
        Ok(uid) => (uid, user_name(uid).ok_or(Unknown::Groups(uid))?),
        Err(_) if user.starts_with('-') => return Err(unknown()),
        Err(_) => {
            let uid = answer("id", &["-u", user])
                .and_then(|uid| uid.trim().parse().ok())
                .or_else(|| field(USERS, 0, user, 2)?.parse().ok())
                .ok_or_else(unknown)?;
            (uid, user.to_owned())
        }
    };
    let groups = groups_of(&name).ok_or_else(unknown)?;
    Ok(Account { uid, groups })
}

/// Looks a group up by name or by number.
pub fn find_group(group: &str) -> Result<u32, Unknown> {
    if let Ok(gid) = group.parse() {
        return Ok(gid);
    }
    field(GROUPS, 0, group, 2)
        .or_else(|| group_record(group, "name").and_then(|record| gid_in(&record)))
        .and_then(|gid| gid.parse().ok())
        .ok_or_else(|| Unknown::Group(group.to_owned()))
}

/// The home of the account with this number.
fn home(uid: u32) -> Option<String> {
    let number = uid.to_string();
    field(USERS, 2, &number, 5).or_else(|| {
        let (record, place) = if cfg!(target_os = "macos") {
            (answer("id", &["-P", &number]), 8)
        } else {
            (answer("getent", &["passwd", &number]), 5)
        };
        find_field(&record?, 2, &number, place)
    })
}

/// The groups of the account with this number, or none when there is no account.
pub fn groups_of_user(uid: u32) -> Vec<u32> {
    if cfg!(target_os = "macos") {
        // Its `id` takes a number, and finding the name first takes as long again.
        return groups_of(&uid.to_string()).unwrap_or_default();
    }
    user_name(uid)
        .and_then(|name| groups_of(&name))
        .unwrap_or_default()
}

/// The same for a process with a root of its own, which has accounts of its own.
pub fn groups_of_user_in(root: &Path, uid: u32) -> Vec<u32> {
    let read = |file: &str| read_foreign(&root.join(&file[1..])).unwrap_or_default();
    let users = read(USERS);
    find_field(&users, 2, &uid.to_string(), 0)
        .and_then(|name| groups_in(&users, &read(GROUPS), &name))
        .unwrap_or_default()
}

const USERS: &str = "/etc/passwd";
const GROUPS: &str = "/etc/group";

fn groups_of(name: &str) -> Option<Vec<u32>> {
    let listed = answer("id", &["-G", name]).and_then(|groups| {
        let groups: Result<Vec<u32>, _> = groups.split_whitespace().map(str::parse).collect();
        groups.ok().filter(|groups| !groups.is_empty())
    });
    listed.or_else(|| {
        let users = fs::read_to_string(USERS).ok()?;
        let groups = fs::read_to_string(GROUPS).unwrap_or_default();
        groups_in(&users, &groups, name)
    })
}

/// The groups in the text of the two files, for a system without `id`, such as a
/// container that holds one program.
fn groups_in(users: &str, groups: &str, name: &str) -> Option<Vec<u32>> {
    let primary = find_field(users, 0, name, 3)?.parse().ok()?;
    let mut all = vec![primary];
    all.extend(memberships(groups, name).filter(|gid| *gid != primary));
    Some(all)
}

fn memberships<'a>(file: &'a str, name: &'a str) -> impl Iterator<Item = u32> + 'a {
    file.lines().filter_map(move |line| {
        let fields: Vec<&str> = line.split(':').collect();
        let is_member = fields.get(3)?.split(',').any(|member| member == name);
        is_member.then(|| fields[2].parse().ok())?
    })
}

fn user_name(uid: u32) -> Option<String> {
    let number = uid.to_string();
    field(USERS, 2, &number, 0).or_else(|| {
        let record = if cfg!(target_os = "macos") {
            answer("id", &["-un", &number])
        } else {
            answer("getent", &["passwd", &number])
        };
        first_field(&record?, &number)
    })
}

fn group_name(gid: u32) -> Option<String> {
    let number = gid.to_string();
    field(GROUPS, 2, &number, 0).or_else(|| {
        let record = group_record(&number, "gid")?;
        match record.lines().find_map(|line| line.strip_prefix("name: ")) {
            Some(name) => Some(name.trim().to_owned()),
            None => first_field(&record, &number),
        }
    })
}

/// The first field of a record, unless it is empty or only the number again.
fn first_field(record: &str, number: &str) -> Option<String> {
    let name = record.trim().split(':').next()?;
    (!name.is_empty() && name != number).then(|| name.to_owned())
}

/// What the directory service says about a group: a line as in `/etc/group`, or
/// on macOS lines such as `gid: 20`.
fn group_record(group: &str, key: &str) -> Option<String> {
    if cfg!(target_os = "macos") {
        answer("dscacheutil", &["-q", "group", "-a", key, group])
    } else {
        answer("getent", &["group", group])
    }
}

fn gid_in(record: &str) -> Option<String> {
    let gid = match record.lines().find_map(|line| line.strip_prefix("gid: ")) {
        Some(gid) => gid,
        None => record.lines().next()?.split(':').nth(2)?,
    };
    Some(gid.trim().to_owned())
}

/// The field `wanted` of the first line whose field `key` has this value.
fn field(path: &str, key: usize, value: &str, wanted: usize) -> Option<String> {
    find_field(&fs::read_to_string(path).ok()?, key, value, wanted)
}

fn find_field(file: &str, key: usize, value: &str, wanted: usize) -> Option<String> {
    file.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.get(key) == Some(&value))
        .and_then(|fields| fields.get(wanted).map(ToString::to_string))
}

/// The output of a program that ran without a failure and said something.
fn answer(program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    (output.status.success() && !text.trim().is_empty()).then_some(text)
}

/// The names that were looked up, each asked once.
#[derive(Debug, Default)]
pub struct Known {
    /// Where the accounts are, when they are not those of the caller.
    root: Option<PathBuf>,
    users: RefCell<HashMap<u32, Option<String>>>,
    groups: RefCell<HashMap<u32, Option<String>>>,
}

impl Known {
    /// The accounts of the caller, or those in the files under a root.
    pub fn new(root: Option<&Path>) -> Self {
        Self {
            root: root.map(ToOwned::to_owned),
            ..Self::default()
        }
    }

    fn find(
        &self,
        id: u32,
        (file, wanted): (&str, usize),
        ask: fn(u32) -> Option<String>,
    ) -> Option<String> {
        match &self.root {
            Some(root) => {
                let text = read_foreign(&root.join(&file[1..]))?;
                find_field(&text, 2, &id.to_string(), wanted)
            }
            None => ask(id),
        }
    }
}

impl Names for Known {
    fn user(&self, uid: u32) -> Option<String> {
        let mut users = self.users.borrow_mut();
        users
            .entry(uid)
            .or_insert_with(|| {
                self.find(uid, (USERS, 0), user_name)
                    .or_else(|| (uid == 0).then(|| "root".to_owned()))
            })
            .clone()
    }

    fn group(&self, gid: u32) -> Option<String> {
        let mut groups = self.groups.borrow_mut();
        groups
            .entry(gid)
            .or_insert_with(|| self.find(gid, (GROUPS, 0), group_name))
            .clone()
    }

    fn home(&self, uid: u32) -> Option<PathBuf> {
        let home = PathBuf::from(self.find(uid, (USERS, 5), home)?);
        if self.root.is_some() {
            return Some(home);
        }
        // The path of the file that is asked about holds no link either.
        Some(home.canonicalize().unwrap_or(home))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "# comment:x:0:0\nroot:x:0:0:root:/root:/bin/sh\nann:x:1000:50::/:\n";
    const GROUP: &str = "root:x:0:\nstaff:x:50:\ndev:x:60:bob,ann\nops:x:70:annabel\n";

    #[test]
    fn reads_the_files() {
        assert_eq!(find_field(PASSWD, 0, "ann", 3).as_deref(), Some("50"));
        assert_eq!(find_field(PASSWD, 2, "1000", 0).as_deref(), Some("ann"));
        assert_eq!(find_field(PASSWD, 0, "bob", 2), None);
        assert_eq!(memberships(GROUP, "ann").collect::<Vec<_>>(), [60]);
    }

    #[test]
    fn finds_the_home_of_an_account() {
        let known = Known::new(None);
        let home = known.home(0).unwrap();
        assert!(home.is_absolute() && home.is_dir(), "{home:?}");
        assert_eq!(known.home(3_999_999_999), None);
    }

    #[test]
    fn reads_the_records_of_both_systems() {
        let macos = "name: staff\npassword: *\ngid: 20\nusers: root\n\n";
        assert_eq!(gid_in(macos).as_deref(), Some("20"));
        assert_eq!(gid_in("dev:x:60:bob\n").as_deref(), Some("60"));
        assert_eq!(
            first_field("ann:x:1000:50::/:\n", "1000").as_deref(),
            Some("ann")
        );
        assert_eq!(first_field("1000\n", "1000"), None);
        assert_eq!(first_field("\n", "1000"), None);
    }

    #[test]
    fn finds_root_by_name_and_by_number() {
        let by_name = find("root").unwrap();
        assert_eq!(by_name.uid, 0);
        assert_eq!(by_name.groups[0], 0);
        assert_eq!(find("0").unwrap(), by_name);
        assert_eq!(Known::default().user(0).as_deref(), Some("root"));
    }

    #[test]
    fn a_root_of_its_own_has_accounts_of_its_own() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("etc")).unwrap();
        fs::write(root.path().join("etc/passwd"), PASSWD).unwrap();
        fs::write(root.path().join("etc/group"), GROUP).unwrap();
        let known = Known::new(Some(root.path()));
        assert_eq!(known.user(1000).as_deref(), Some("ann"));
        assert_eq!(known.group(60).as_deref(), Some("dev"));
        assert_eq!(known.user(1), None);
        assert_eq!(groups_of_user_in(root.path(), 1000), [50, 60]);
        assert_eq!(groups_of_user_in(root.path(), 7), Vec::<u32>::new());
        fs::remove_file(root.path().join("etc/group")).unwrap();
        std::os::unix::fs::symlink("/etc/group", root.path().join("etc/group")).unwrap();
        assert_eq!(Known::new(Some(root.path())).group(0), None);
    }

    #[test]
    fn refuses_who_is_not_there() {
        assert_eq!(find("no such"), Err(Unknown::User("no such".to_owned())));
        assert_eq!(find("-u"), Err(Unknown::User("-u".to_owned())));
        assert_eq!(find(""), Err(Unknown::User(String::new())));
        assert_eq!(find("3999999999"), Err(Unknown::Groups(3_999_999_999)));
        assert_eq!(
            find_group("no such"),
            Err(Unknown::Group("no such".to_owned()))
        );
        assert_eq!(find_group("12"), Ok(12));
        assert_eq!(Known::default().group(3_999_999_999), None);
    }
}
