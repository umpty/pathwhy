//! What a file has to be for the kernel to execute it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// How many bytes of a file the kernel looks at.
const BEGINNING: usize = 256;

/// Reads bytes of the file from a place on, fewer where it ends.
pub(crate) type Read<'a, E> = &'a dyn Fn(u64, usize) -> Result<Vec<u8>, E>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Program {
    /// A script with the interpreter that it names.
    Script(PathBuf),
    /// A program, with the loader that the kernel starts in its place.
    Compiled {
        loader: Option<PathBuf>,
        /// Whether every kernel for this processor runs it.
        is_native: bool,
    },
    /// Nothing that any kernel runs.
    Nothing,
    /// Something that only a kernel runs that was told how.
    Other,
}

/// Recognizes a file by its first bytes, as Linux or as macOS does.
pub(crate) fn recognize<E>(is_linux: bool, read: Read<'_, E>) -> Result<Program, E> {
    let beginning = read(0, BEGINNING)?;
    if beginning.is_empty() {
        return Ok(Program::Nothing);
    }
    if let Some(line) = beginning.strip_prefix(b"#!") {
        let is_cut = beginning.len() == BEGINNING;
        return Ok(interpreter(line, is_cut).map_or(Program::Nothing, Program::Script));
    }
    if is_linux {
        elf(&beginning, read)
    } else {
        Ok(mach(&beginning))
    }
}

/// `load_script` in `fs/binfmt_script.c`.
fn interpreter(line: &[u8], is_cut: bool) -> Option<PathBuf> {
    let end = line.iter().position(|byte| *byte == b'\n');
    let line = &line[..end.unwrap_or(line.len())];
    let start = line.iter().position(|byte| !matches!(byte, b' ' | b'\t'))?;
    let line = &line[start..];
    let stop = line
        .iter()
        .position(|byte| matches!(byte, b' ' | b'\t' | 0));
    // A name that goes on where the kernel does not look is refused.
    if stop.is_none() && end.is_none() && is_cut {
        return None;
    }
    let name = &line[..stop.unwrap_or(line.len())];
    (!name.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(name)))
}

/// The machine of this processor and the one it can run besides, in the numbers of
/// `linux/elf-em.h`.
const MACHINES: (u16, u16) = if cfg!(target_arch = "x86_64") {
    (62, 3)
} else if cfg!(target_arch = "aarch64") {
    (183, 40)
} else {
    (0, 0)
};

/// Where the fields are in a file for 64 or 32 bits.
struct Layout {
    table: usize,
    entry_size: usize,
    count: usize,
    entry: usize,
    offset: usize,
    size: usize,
    /// How long an address is.
    word: usize,
}

const WIDE: Layout = Layout {
    table: 32,
    entry_size: 54,
    count: 56,
    entry: 56,
    offset: 8,
    size: 32,
    word: 8,
};

const NARROW: Layout = Layout {
    table: 28,
    entry_size: 42,
    count: 44,
    entry: 32,
    offset: 4,
    size: 16,
    word: 4,
};

/// `load_elf_binary` in `fs/binfmt_elf.c`, as far as it finds the loader.
fn elf<E>(beginning: &[u8], read: Read<'_, E>) -> Result<Program, E> {
    const LOADER: u64 = 3;
    const LONGEST_TABLE: usize = 65536;
    const LONGEST_PATH: u64 = 4096;
    let number = |bytes: &[u8], at: usize, length: usize| -> Option<u64> {
        let mut number = [0; 8];
        number[..length].copy_from_slice(bytes.get(at..at + length)?);
        Some(u64::from_le_bytes(number))
    };
    let layout = match beginning.get(..6) {
        Some(b"\x7fELF\x02\x01") => WIDE,
        Some(b"\x7fELF\x01\x01") => NARROW,
        _ => return Ok(Program::Other),
    };
    let machine = number(beginning, 18, 2).and_then(|machine| u16::try_from(machine).ok());
    let is_native = machine == Some(MACHINES.0);
    if !is_native && machine != Some(MACHINES.1) {
        return Ok(Program::Other);
    }
    let header = (
        number(beginning, layout.table, layout.word),
        number(beginning, layout.entry_size, 2).and_then(|size| usize::try_from(size).ok()),
        number(beginning, layout.count, 2).and_then(|count| usize::try_from(count).ok()),
    );
    let (Some(table), Some(entry_size), Some(count)) = header else {
        return Ok(Program::Other);
    };
    let length = count * layout.entry;
    if entry_size != layout.entry || length == 0 || length > LONGEST_TABLE {
        return Ok(Program::Other);
    }
    for entry in read(table, length)?.chunks_exact(layout.entry) {
        if number(entry, 0, 4) != Some(LOADER) {
            continue;
        }
        let (Some(offset), Some(size)) = (
            number(entry, layout.offset, layout.word),
            number(entry, layout.size, layout.word),
        ) else {
            return Ok(Program::Other);
        };
        if !(2..=LONGEST_PATH).contains(&size) {
            return Ok(Program::Other);
        }
        let name = read(offset, usize::try_from(size).unwrap_or(0))?;
        if name.last() != Some(&0) || u64::try_from(name.len()) != Ok(size) {
            return Ok(Program::Other);
        }
        let end = name.iter().position(|byte| *byte == 0).unwrap_or(0);
        return Ok(Program::Compiled {
            loader: Some(PathBuf::from(OsStr::from_bytes(&name[..end]))),
            is_native,
        });
    }
    Ok(Program::Compiled {
        loader: None,
        is_native,
    })
}

/// The first bytes of `mach-o/loader.h` and `mach-o/fat.h`.
fn mach(beginning: &[u8]) -> Program {
    const MAGIC: [&[u8]; 4] = [
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
    ];
    if MAGIC.iter().any(|magic| beginning.starts_with(magic)) {
        Program::Compiled {
            loader: None,
            is_native: true,
        }
    } else {
        Program::Nothing
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    fn look(is_linux: bool, file: &[u8]) -> Program {
        let read = |from: u64, length: usize| -> Result<Vec<u8>, ()> {
            let from = usize::try_from(from).unwrap_or(usize::MAX).min(file.len());
            let to = from.saturating_add(length).min(file.len());
            Ok(file[from..to].to_vec())
        };
        recognize(is_linux, &read).unwrap()
    }

    fn script(name: &str) -> Program {
        Program::Script(name.into())
    }

    #[test]
    fn finds_the_interpreter() {
        let cut = format!("#!/{}", "x".repeat(400));
        let spaced = format!("#!/bin/sh {}", "x".repeat(400));
        for (file, expected) in [
            (&b"#!/bin/sh\necho"[..], script("/bin/sh")),
            (b"#! \t/usr/bin/env python3\n", script("/usr/bin/env")),
            (b"#!/bin/sh", script("/bin/sh")),
            (b"#!python3\n", script("python3")),
            (b"#!\n/bin/sh", Program::Nothing),
            (b"#!", Program::Nothing),
            (b"#!  \n", Program::Nothing),
            (b"", Program::Nothing),
            (cut.as_bytes(), Program::Nothing),
            (spaced.as_bytes(), script("/bin/sh")),
        ] {
            assert_eq!(look(true, file), expected);
            assert_eq!(look(false, file), expected);
        }
    }

    #[test]
    fn knows_what_only_some_kernels_run() {
        assert_eq!(look(true, b"exit 0\n"), Program::Other);
        assert_eq!(look(false, b"exit 0\n"), Program::Nothing);
        assert_eq!(look(true, b"\x7fELF\x02\x01"), Program::Other);
        let native = Program::Compiled {
            loader: None,
            is_native: true,
        };
        assert_eq!(look(false, b"\xcf\xfa\xed\xfe rest"), native);
    }

    pub(crate) fn with_loader(loader: &str) -> Vec<u8> {
        program(&WIDE, MACHINES.0, format!("{loader}\0").as_bytes())
    }

    pub(crate) fn without_loader() -> Vec<u8> {
        let mut file = with_loader("/x");
        file[256 + WIDE.entry] = 1;
        file
    }

    /// The same for the other processor.
    pub(crate) fn for_another() -> Vec<u8> {
        program(&NARROW, MACHINES.1, b"/lib/ld.so\0")
    }

    /// A header, a table with two entries and the name of the loader.
    fn program(layout: &Layout, machine: u16, loader: &[u8]) -> Vec<u8> {
        let mut file = vec![0; 256 + layout.entry * 2];
        file[..6].copy_from_slice(if layout.word == 8 {
            b"\x7fELF\x02\x01"
        } else {
            b"\x7fELF\x01\x01"
        });
        let mut put = |at: usize, number: usize, length: usize| {
            file[at..at + length].copy_from_slice(&number.to_le_bytes()[..length]);
        };
        put(18, machine.into(), 2);
        put(layout.table, 256, layout.word);
        put(layout.entry_size, layout.entry, 2);
        put(layout.count, 2, 2);
        let second = 256 + layout.entry;
        put(second, 3, 4);
        put(second + layout.offset, second + layout.entry, layout.word);
        put(second + layout.size, loader.len(), layout.word);
        file.extend(loader);
        file
    }

    #[test]
    fn finds_the_loader() {
        for (layout, machine, is_native) in
            [(&WIDE, MACHINES.0, true), (&NARROW, MACHINES.1, false)]
        {
            let expected = Program::Compiled {
                loader: Some("/lib/ld.so".into()),
                is_native,
            };
            assert_eq!(
                look(true, &program(layout, machine, b"/lib/ld.so\0")),
                expected
            );
            for broken in [&b"/lib/ld.so"[..], b"", b"\0"] {
                let file = program(layout, machine, broken);
                assert_eq!(look(true, &file), Program::Other, "{broken:?}");
            }
        }
        assert_eq!(look(true, &program(&WIDE, 1, b"/x\0")), Program::Other);
        let mut cut = program(&WIDE, MACHINES.0, b"/lib/ld.so\0");
        cut.pop();
        assert_eq!(look(true, &cut), Program::Other);
    }

    proptest! {
        #[test]
        fn no_file_breaks_it(
            rest: Vec<u8>,
            wide: bool,
            changes in proptest::collection::vec((0..400_usize, any::<u8>()), 0..12),
        ) {
            look(true, &rest);
            look(false, &rest);
            let layout = if wide { &WIDE } else { &NARROW };
            let machine = if wide { MACHINES.0 } else { MACHINES.1 };
            let mut file = program(layout, machine, b"/lib/ld.so\0");
            for (at, byte) in changes {
                if let Some(known) = file.get_mut(at) {
                    *known = byte;
                }
            }
            look(true, &file);
        }
    }
}
