//! Access control lists: the POSIX ones of Linux and the extended ones of macOS.

use crate::perm::Perm;

/// The list of one file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AccessList {
    /// The file system has lists, and this file has none.
    #[default]
    None,
    /// The file system has no lists.
    Unsupported,
    /// The list could not be read, so nothing can be said for sure.
    Unreadable,
    Posix(Vec<PosixEntry>),
    Extended(Vec<Ace>),
}

impl AccessList {
    pub fn has_entries(&self) -> bool {
        match self {
            Self::Posix(entries) => !entries.is_empty(),
            Self::Extended(entries) => !entries.is_empty(),
            Self::None | Self::Unsupported | Self::Unreadable => false,
        }
    }
}

/// Whom an entry of a POSIX list is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    Owner,
    User(u32),
    OwningGroup,
    Group(u32),
    Mask,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosixEntry {
    pub tag: Tag,
    pub perm: Perm,
}

impl PosixEntry {
    /// Whether the mask limits this entry.
    pub const fn is_masked(self) -> bool {
        matches!(self.tag, Tag::User(_) | Tag::OwningGroup | Tag::Group(_))
    }
}

/// Reads the value of the attribute `system.posix_acl_access`, as documented in
/// `linux/posix_acl_xattr.h`: a version, then eight bytes per entry.
///
/// Returns nothing when the value has another shape.
pub fn parse_posix(value: &[u8]) -> Option<Vec<PosixEntry>> {
    const VERSION: u32 = 2;
    let (version, entries) = value.split_first_chunk::<4>()?;
    let (entries, rest) = entries.as_chunks::<8>();
    if u32::from_le_bytes(*version) != VERSION || !rest.is_empty() {
        return None;
    }
    entries.iter().copied().map(parse_posix_entry).collect()
}

fn parse_posix_entry(entry: [u8; 8]) -> Option<PosixEntry> {
    let [tag, tag_high, perm, _, a, b, c, d] = entry;
    let id = u32::from_le_bytes([a, b, c, d]);
    let tag = match u16::from_le_bytes([tag, tag_high]) {
        0x01 => Tag::Owner,
        0x02 => Tag::User(id),
        0x04 => Tag::OwningGroup,
        0x08 => Tag::Group(id),
        0x10 => Tag::Mask,
        0x20 => Tag::Other,
        _ => return None,
    };
    Some(PosixEntry {
        tag,
        perm: Perm::from_bits(perm.into()),
    })
}

/// Whom an entry of an extended list is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    User(u32),
    Group(u32),
    /// An account that does not exist any more, or one that cannot be found.
    Unknown,
}

/// What an entry of an extended list is about, with the word that `chmod` takes.
/// The first four have another word on a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Right {
    /// Read a file, or list a directory.
    Read,
    /// Write a file, or make a file in a directory.
    Write,
    /// Execute a file, or look up a name in a directory.
    Execute,
    /// Append to a file, or make a directory in a directory.
    Append,
    Delete,
    DeleteChild,
}

impl Right {
    /// The word for a file and the one for a directory.
    pub const fn words(self) -> [&'static str; 2] {
        match self {
            Self::Read => ["read", "list"],
            Self::Write => ["write", "add_file"],
            Self::Execute => ["execute", "search"],
            Self::Append => ["append", "add_subdirectory"],
            Self::Delete => ["delete", "delete"],
            Self::DeleteChild => ["delete_child", "delete_child"],
        }
    }

    pub const fn word(self, is_directory: bool) -> &'static str {
        self.words()[is_directory as usize]
    }

    const ALL: [Self; 6] = [
        Self::Read,
        Self::Write,
        Self::Execute,
        Self::Append,
        Self::Delete,
        Self::DeleteChild,
    ];

    fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|right| right.words().contains(&word))
    }
}

/// One entry of an extended list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub who: Who,
    pub allows: bool,
    /// The rights that decide about a path. The others are left out.
    pub rights: Vec<Right>,
    /// Counts only for what is made in the directory later.
    pub only_inherited: bool,
    /// Came from the directory when the file was made.
    pub is_inherited: bool,
}

/// Whether the entries are in the order that `chmod +a` keeps: those of the file
/// before inherited ones, and in both denials before permissions. In any other
/// order it asks for the place of a new entry.
pub(crate) fn is_canonical(entries: &[Ace]) -> bool {
    entries.is_sorted_by_key(|ace| (ace.is_inherited, ace.allows))
}

/// Reads the text form that `acl_to_text` gives: a header, then one line per
/// entry, `user:<uuid>:<name>:<id>:allow,<flags>:<rights>`.
///
/// Returns nothing when the text has another shape.
pub fn parse_extended(text: &str) -> Option<Vec<Ace>> {
    let mut lines = text.lines();
    lines.next()?.strip_prefix("!#acl ")?;
    lines.map(parse_ace).collect()
}

fn parse_ace(line: &str) -> Option<Ace> {
    let mut fields = line.split(':');
    let kind = fields.next()?;
    let _uuid = fields.next()?;
    let mut rest: Vec<&str> = fields.collect();
    let rights = rest.pop()?;
    let mut flags = rest.pop()?.split(',');
    let id = rest.pop().and_then(|id| id.parse().ok());
    let who = match (kind, id) {
        ("user", Some(id)) => Who::User(id),
        ("group", Some(id)) => Who::Group(id),
        ("user" | "group", None) => Who::Unknown,
        _ => return None,
    };
    let allows = match flags.next()? {
        "allow" => true,
        "deny" => false,
        _ => return None,
    };
    let flags: Vec<&str> = flags.collect();
    Some(Ace {
        who,
        allows,
        rights: rights.split(',').filter_map(Right::from_word).collect(),
        only_inherited: flags.contains(&"only_inherit"),
        is_inherited: flags.contains(&"inherited"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn raw(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut value = 2_u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            value.extend(tag.to_le_bytes());
            value.extend(perm.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        value
    }

    #[test]
    fn reads_a_posix_list() {
        let value = raw(&[
            (0x01, 7, u32::MAX),
            (0x02, 6, 1000),
            (0x04, 5, u32::MAX),
            (0x08, 1, 50),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);
        let entries = parse_posix(&value).unwrap();
        let tags: Vec<Tag> = entries.iter().map(|entry| entry.tag).collect();
        assert_eq!(
            tags,
            [
                Tag::Owner,
                Tag::User(1000),
                Tag::OwningGroup,
                Tag::Group(50),
                Tag::Mask,
                Tag::Other
            ]
        );
        assert_eq!(entries[1].perm, Perm::R | Perm::W);
        assert!(entries[1].is_masked() && !entries[5].is_masked());
    }

    #[test]
    fn refuses_a_posix_list_of_another_shape() {
        assert_eq!(parse_posix(b""), None);
        assert_eq!(parse_posix(&[1, 0, 0, 0]), None);
        assert_eq!(parse_posix(&[2, 0, 0, 0, 1]), None);
        assert_eq!(parse_posix(&raw(&[(0x40, 0, 0)])), None);
    }

    #[test]
    fn reads_an_extended_list() {
        let text = "!#acl 1\n\
            user:FFFFEEEE-DDDD-CCCC-BBBB-AAAA000001F5:ann:501:allow:read,write\n\
            group:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny,inherited:delete,chown\n\
            user:0A81BB1E-0000-4000-8000-000000000000:::allow,only_inherit:search\n";
        let list = parse_extended(text).unwrap();
        assert_eq!(
            list,
            [
                Ace {
                    who: Who::User(501),
                    allows: true,
                    rights: vec![Right::Read, Right::Write],
                    only_inherited: false,
                    is_inherited: false
                },
                Ace {
                    who: Who::Group(12),
                    allows: false,
                    rights: vec![Right::Delete],
                    only_inherited: false,
                    is_inherited: true
                },
                Ace {
                    who: Who::Unknown,
                    allows: true,
                    rights: vec![Right::Execute],
                    only_inherited: true,
                    is_inherited: false
                },
            ]
        );
        assert!(AccessList::Extended(list).has_entries());
    }

    #[test]
    fn knows_the_order_that_chmod_keeps() {
        let ace = |allows, is_inherited| Ace {
            who: Who::Unknown,
            allows,
            rights: Vec::new(),
            only_inherited: false,
            is_inherited,
        };
        assert!(is_canonical(&[]));
        assert!(is_canonical(&[
            ace(false, false),
            ace(true, false),
            ace(false, true),
            ace(true, true)
        ]));
        assert!(!is_canonical(&[ace(true, false), ace(false, false)]));
        assert!(!is_canonical(&[ace(false, true), ace(false, false)]));
    }

    #[test]
    fn refuses_an_extended_list_of_another_shape() {
        for text in [
            "",
            "user:x:y:1:allow:read",
            "!#acl 1\nuser",
            "!#acl 1\nowner:x:y:1:allow:read",
            "!#acl 1\nuser:x:y:1:perhaps:read",
        ] {
            assert_eq!(parse_extended(text), None, "{text}");
        }
    }

    proptest! {
        #[test]
        fn no_value_breaks_the_parsers(value: Vec<u8>, text: String) {
            let _ = parse_posix(&value);
            let _ = parse_extended(&text);
            let _ = parse_extended(&format!("!#acl 1\n{text}"));
        }
    }
}
