//! Writes names so that neither a terminal nor a shell takes them for something
//! else.

use std::ffi::OsStr;
use std::fmt::Write;
use std::os::unix::ffi::OsStrExt;

/// Text for people. Control characters, characters that reorder text and bytes
/// that are not UTF-8 are written as escapes, and a backslash is doubled so that
/// the result is unambiguous.
pub(crate) fn escape(name: impl AsRef<OsStr>) -> String {
    let mut text = String::new();
    for chunk in name.as_ref().as_bytes().utf8_chunks() {
        for character in chunk.valid().chars() {
            if character == '\\' || is_unsafe(character) {
                text.extend(character.escape_default());
            } else {
                text.push(character);
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(text, "\\x{byte:02x}");
        }
    }
    text
}

/// One word of a command line for `bash` and `zsh`.
pub(crate) fn shell(word: impl AsRef<OsStr>) -> String {
    let word = word.as_ref();
    let is_plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"/._-+=:,@%".contains(byte);
    let bytes = word.as_bytes();
    match word.to_str() {
        Some(text) if !text.is_empty() && bytes.iter().all(is_plain) => text.to_owned(),
        Some(text) if !text.chars().any(is_unsafe) => {
            format!("'{}'", text.replace('\'', r"'\''"))
        }
        _ => {
            let mut quoted = String::from("$'");
            for byte in bytes {
                if byte.is_ascii_graphic() && !matches!(byte, b'\'' | b'\\') || *byte == b' ' {
                    quoted.push(char::from(*byte));
                } else {
                    let _ = write!(quoted, "\\x{byte:02x}");
                }
            }
            quoted.push('\'');
            quoted
        }
    }
}

fn is_unsafe(character: char) -> bool {
    character.is_control()
        || matches!(character, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_what_a_terminal_would_obey() {
        assert_eq!(escape("plain name é"), "plain name é");
        assert_eq!(escape("a\nb\u{1b}[31m"), "a\\nb\\u{1b}[31m");
        assert_eq!(escape("back\\slash"), "back\\\\slash");
        assert_eq!(escape("\u{202e}gpj.exe"), "\\u{202e}gpj.exe");
        assert_eq!(escape(OsStr::from_bytes(b"a\xffb")), "a\\xffb");
    }

    #[test]
    fn quotes_what_a_shell_would_expand() {
        for (word, expected) in [
            ("/srv/a-b_c.d", "/srv/a-b_c.d"),
            ("u:bob:rx,m::rx", "u:bob:rx,m::rx"),
            ("", "''"),
            ("/a b", "'/a b'"),
            ("/$(id)`x`;*~", "'/$(id)`x`;*~'"),
            ("/it's", r"'/it'\''s'"),
            ("/é", "'/é'"),
            ("/a\nb'", r"$'/a\x0ab\x27'"),
            ("/back\\", r"'/back\'"),
        ] {
            assert_eq!(shell(word), expected);
        }
        assert_eq!(shell(OsStr::from_bytes(b"/\xff!")), r"$'/\xff!'");
    }

    #[test]
    fn the_shell_reads_back_what_was_quoted() {
        for word in [&b"/a b"[..], b"/it's $HOME", b"/a\nb'\\", b"/\xff\x01 9"] {
            let word = OsStr::from_bytes(word);
            let output = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!("printf %s {}", shell(word)))
                .output()
                .unwrap();
            assert_eq!(OsStr::from_bytes(&output.stdout), word);
        }
    }
}
