//! The first line of a script.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// How many bytes of a file the kernel looks at.
pub const BEGINNING: usize = 256;

/// How many scripts may be the interpreter of one another.
pub(crate) const MOST_INTERPRETERS: usize = 4;

/// The absolute path of the interpreter that a script names, or nothing when the
/// file is no script. A relative one depends on the directory of the process.
pub(crate) fn interpreter(beginning: &[u8]) -> Option<PathBuf> {
    let line = beginning.strip_prefix(b"#!")?;
    let line = line.split(|byte| *byte == b'\n').next()?;
    let program = line
        .trim_ascii_start()
        .split(|byte| matches!(byte, b' ' | b'\t' | 0))
        .next()?;
    program
        .starts_with(b"/")
        .then(|| PathBuf::from(OsStr::from_bytes(program)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_interpreter() {
        for (beginning, expected) in [
            (&b"#!/bin/sh\necho"[..], Some("/bin/sh")),
            (b"#! \t/usr/bin/env python3\n", Some("/usr/bin/env")),
            (b"#!/bin/sh", Some("/bin/sh")),
            (b"#!sh\n", None),
            (b"#!\n/bin/sh", None),
            (b"\x7fELF", None),
            (b"", None),
        ] {
            assert_eq!(interpreter(beginning), expected.map(PathBuf::from));
        }
    }
}
