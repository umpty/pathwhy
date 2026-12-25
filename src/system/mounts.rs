//! The table of mounts of Linux, `/proc/<pid>/mountinfo`.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::node::{Enforcement, Fuse, Mount};

/// File systems whose files follow the rules that are known here.
const PLAIN: &str = "adfs affs aufs autofs bcachefs bfs btrfs cramfs devpts devtmpfs ecryptfs efs \
    erofs exfat ext2 ext3 ext4 f2fs hfs hfsplus hpfs hugetlbfs iso9660 jffs2 jfs minix \
    mqueue msdos nilfs2 ntfs3 ocfs2 omfs overlay pstore ramfs reiserfs romfs rootfs shiftfs squashfs \
    sysv tmpfs ubifs udf ufs vfat xfs zfs";

/// File systems where a server has the last word.
const REMOTE: &str = "9p acfs afs ceph cifs coda davfs gfs2 glusterfs gpfs lustre ncpfs nfs nfs4 \
    orangefs smb3 smbfs virtiofs vboxsf";

#[derive(Debug, Default)]
pub struct Mounts(Vec<(u64, Rc<Mount>)>);

impl Mounts {
    /// Lines of another shape are left out.
    pub fn parse(table: &[u8]) -> Self {
        Self(
            table
                .split(|byte| *byte == b'\n')
                .filter_map(parse_line)
                .collect(),
        )
    }

    /// The mount with this number, or else the one whose point is the closest above
    /// the path. Of several on one point the last is on top.
    pub fn find(&self, id: Option<u64>, path: &Path) -> Rc<Mount> {
        let by_id = id.and_then(|id| self.0.iter().find(|(known, _)| *known == id));
        by_id
            .or_else(|| {
                self.0
                    .iter()
                    .filter(|(_, mount)| path.starts_with(&mount.point))
                    .max_by_key(|(_, mount)| mount.point.as_os_str().len())
            })
            .map_or_else(Rc::default, |(_, mount)| Rc::clone(mount))
    }

    /// The mount on exactly this point.
    pub fn on(&self, point: &Path) -> Option<Rc<Mount>> {
        self.0
            .iter()
            .rev()
            .find(|(_, mount)| mount.point == point)
            .map(|(_, mount)| Rc::clone(mount))
    }
}

/// `36 35 98:0 /root /point rw,noatime master:1 - ext3 /dev/root rw,errors=continue`
fn parse_line(line: &[u8]) -> Option<(u64, Rc<Mount>)> {
    let mut fields = line.split(|byte| *byte == b' ');
    let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
    let point = unescape(fields.nth(3)?);
    let options = fields.next()?;
    let mut rest = fields.skip_while(|field| *field != b"-").skip(1);
    let kind = String::from_utf8_lossy(&unescape(rest.next()?)).into_owned();
    let everywhere = rest.nth(1).unwrap_or_default();
    let mount = Mount {
        point: PathBuf::from(OsString::from_vec(point)),
        is_read_only: has(options, "ro"),
        is_read_only_everywhere: has(everywhere, "ro"),
        no_exec: has(options, "noexec"),
        no_devices: has(options, "nodev"),
        no_setuid: has(options, "nosuid"),
        ignores_owners: false,
        fuse: fuse(&kind, everywhere),
        enforcement: enforcement(&kind, everywhere),
        kind,
    };
    Some((id, Rc::new(mount)))
}

fn options(field: &[u8]) -> impl Iterator<Item = &str> {
    field
        .split(|byte| *byte == b',')
        .filter_map(|option| std::str::from_utf8(option).ok())
}

fn has(field: &[u8], option: &str) -> bool {
    options(field).any(|known| known == option)
}

fn is_fuse(kind: &str) -> bool {
    kind == "fuse" || kind == "fuseblk" || kind.starts_with("fuse.")
}

fn fuse(kind: &str, field: &[u8]) -> Option<Fuse> {
    if !is_fuse(kind) {
        return None;
    }
    let id = |name: &str| options(field).find_map(|option| option.strip_prefix(name)?.parse().ok());
    Some(Fuse {
        uid: id("user_id=")?,
        gid: id("group_id=")?,
        allows_others: has(field, "allow_other"),
    })
}

fn enforcement(kind: &str, field: &[u8]) -> Enforcement {
    let is_in = |list: &str| list.split_whitespace().any(|known| known == kind);
    if is_in(PLAIN) || is_fuse(kind) && has(field, "default_permissions") {
        Enforcement::Kernel
    } else if is_in(REMOTE) {
        Enforcement::Server
    } else {
        Enforcement::Own
    }
}

/// The kernel writes a space, a tab, a line break and a backslash as `\` and
/// three octal digits.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((first, tail)) = rest.split_first() {
        rest = tail;
        let code = tail.first_chunk::<3>().filter(|_| *first == b'\\');
        let byte = code.and_then(|digits| {
            let digits = std::str::from_utf8(digits).ok()?;
            u8::from_str_radix(digits, 8).ok()
        });
        if let Some(byte) = byte {
            plain.push(byte);
            rest = &tail[3..];
        } else {
            plain.push(*first);
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TABLE: &[u8] = b"\
        21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
        22 21 0:20 / /proc rw,nosuid,nodev,noexec shared:2 - proc proc rw\n\
        23 21 0:21 / /srv/a\\040b ro,noexec - tmpfs tmpfs rw\n\
        24 21 0:22 / /srv/nfs rw - nfs4 host:/x ro,vers=4.2\n\
        25 21 0:23 / /home/ann/box rw,nodev - fuse.sshfs ann@host: rw,user_id=1000,group_id=1000\n\
        26 21 0:24 / /disk rw - fuseblk /dev/sdb1 rw,user_id=0,group_id=0,default_permissions,allow_other\n\
        27 21 0:25 / /srv/a\\040b rw - xfs /dev/sdc rw\n\
        broken line\n";

    #[test]
    fn reads_the_table() {
        let mounts = Mounts::parse(TABLE);
        let hidden = mounts.find(Some(23), Path::new("/"));
        assert_eq!(hidden.point, Path::new("/srv/a b"));
        assert!(hidden.is_read_only && !hidden.is_read_only_everywhere && hidden.no_exec);
        assert!(!hidden.no_devices);
        let nfs = mounts.find(None, Path::new("/srv/nfs/file"));
        assert!(nfs.is_read_only_everywhere && !nfs.is_read_only);
        assert_eq!(nfs.enforcement, Enforcement::Server);
        assert_eq!(
            mounts.find(None, Path::new("/proc/1")).enforcement,
            Enforcement::Own
        );
    }

    #[test]
    fn finds_the_mount_on_top() {
        let mounts = Mounts::parse(TABLE);
        for (path, kind) in [
            ("/", "ext4"),
            ("/srv", "ext4"),
            ("/srv/a b/c", "xfs"),
            ("/srv/a bc", "ext4"),
        ] {
            assert_eq!(mounts.find(None, Path::new(path)).kind, kind, "{path}");
            assert_eq!(mounts.find(Some(99), Path::new(path)).kind, kind, "{path}");
        }
        assert_eq!(mounts.on(Path::new("/srv/a b")).unwrap().kind, "xfs");
        assert_eq!(mounts.on(Path::new("/srv")), None);
        assert_eq!(
            *Mounts::default().find(None, Path::new("/")),
            Mount::default()
        );
    }

    #[test]
    fn knows_who_may_use_a_mount_of_a_user() {
        let mounts = Mounts::parse(TABLE);
        let private = mounts.on(Path::new("/home/ann/box")).unwrap();
        assert_eq!(
            private.fuse,
            Some(Fuse {
                uid: 1000,
                gid: 1000,
                allows_others: false
            })
        );
        assert_eq!(private.enforcement, Enforcement::Own);
        let disk = mounts.on(Path::new("/disk")).unwrap();
        assert!(disk.fuse.unwrap().allows_others);
        assert_eq!(disk.enforcement, Enforcement::Kernel);
    }

    proptest! {
        #[test]
        fn no_table_breaks_the_parser(table: Vec<u8>, point in "[a-z/\\\\0-9 ]{0,40}") {
            Mounts::parse(&table);
            Mounts::parse(format!("1 1 0:1 / /{point} rw - {point} x rw").as_bytes());
        }
    }
}
