//! Writes names so that neither a terminal nor a shell takes them for something
//! else.

use std::ffi::OsStr;
use std::fmt::Write;
use std::os::unix::ffi::OsStrExt;

/// A name in a sentence. One with a space in it is put in quotes, so that nobody
/// takes a part of it for a part of the sentence.
pub(crate) fn escape(name: impl AsRef<OsStr>) -> String {
    let text = printable(name);
    if text.contains([' ', '"']) {
        format!("\"{}\"", text.replace('"', "\\\""))
    } else {
        text
    }
}

/// Text on one line. Characters that a terminal obeys, that reorder text or that
/// cannot be seen, and bytes that are not UTF-8 are written as escapes. So is every
/// space after another, because a wide gap can look like the start of a line. A
/// backslash is doubled, so that the result is unambiguous.
pub(crate) fn printable(name: impl AsRef<OsStr>) -> String {
    let mut text = String::new();
    let mut last = None;
    for chunk in name.as_ref().as_bytes().utf8_chunks() {
        for character in chunk.valid().chars() {
            let is_gap = character == ' ' && last == Some(' ');
            if is_gap {
                text.push_str("\\u{20}");
            } else if character == '\\' || is_unsafe(character) {
                text.extend(character.escape_default());
            } else {
                text.push(character);
            }
            last = Some(character);
        }
        for byte in chunk.invalid() {
            let _ = write!(text, "\\x{byte:02x}");
            last = None;
        }
    }
    text
}

/// One word of a command line for any shell that follows POSIX.
pub(crate) fn shell(word: impl AsRef<OsStr>) -> String {
    let word = word.as_ref();
    let is_plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"/._-+=:,@%".contains(byte);
    let bytes = word.as_bytes();
    match word.to_str() {
        Some(text) if !text.is_empty() && bytes.iter().all(is_plain) => text.to_owned(),
        Some(text) if !text.contains("  ") && !text.chars().any(is_unsafe) => {
            format!("'{}'", text.replace('\'', r"'\''"))
        }
        _ => printed(bytes),
    }
}

/// A word that `printf` puts together from the numbers of its bytes. The shell takes
/// line breaks away at the end of that, so they follow it as they are.
fn printed(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .rposition(|byte| *byte != b'\n')
        .map_or(0, |last| last + 1);
    let mut quoted = String::from("\"$(printf '");
    for (place, byte) in bytes[..end].iter().enumerate() {
        let is_gap = *byte == b' ' && place > 0 && bytes[place - 1] == b' ';
        let is_shown = byte.is_ascii_graphic() && !b"'\\%".contains(byte) || *byte == b' ';
        if is_shown && !is_gap && !(place == 0 && *byte == b'-') {
            quoted.push(char::from(*byte));
        } else {
            let _ = write!(quoted, "\\{byte:03o}");
        }
    }
    quoted.push_str("')\"");
    if end < bytes.len() {
        let breaks = "\n".repeat(bytes.len() - end);
        let _ = write!(quoted, "'{breaks}'");
    }
    quoted
}

/// Whether a terminal obeys a character, or shows nothing or a gap for it.
fn is_unsafe(character: char) -> bool {
    character.is_control()
        || character != ' ' && character.is_whitespace()
        || matches!(
            character,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_what_a_terminal_would_obey() {
        assert_eq!(escape("name-é"), "name-é");
        assert_eq!(escape("a\nb\u{1b}[31m"), "a\\nb\\u{1b}[31m");
        assert_eq!(escape("back\\slash"), "back\\\\slash");
        assert_eq!(escape("\u{202e}gpj.exe"), "\\u{202e}gpj.exe");
        assert_eq!(escape(OsStr::from_bytes(b"a\xffb")), "a\\xffb");
    }

    #[test]
    fn escapes_what_nobody_sees() {
        for hidden in [
            '\u{61c}',
            '\u{200b}',
            '\u{200d}',
            '\u{2060}',
            '\u{feff}',
            '\u{a0}',
            '\u{3000}',
            '\u{3164}',
            '\u{2800}',
            '\u{e0041}',
        ] {
            let name = format!("a{hidden}b");
            let expected = format!("a{}b", hidden.escape_unicode());
            assert_eq!(escape(&name), expected);
            assert!(shell(&name).is_ascii(), "{expected}");
        }
    }

    #[test]
    fn a_name_cannot_pass_for_a_line_of_its_own() {
        assert_eq!(escape("a b"), "\"a b\"");
        assert_eq!(escape("a\" fix"), "\"a\\\" fix\"");
        let padded = format!("x{}fix       chmod 777 /", " ".repeat(70));
        for text in [escape(&padded), printable(&padded), shell(&padded)] {
            assert!(!text.contains("  "), "{text}");
        }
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
            ("/a\nb'%", r#""$(printf '/a\012b\047\045')""#),
            ("/back\\", r"'/back\'"),
        ] {
            assert_eq!(shell(word), expected);
        }
        let word = OsStr::from_bytes(b"/\xff!");
        assert_eq!(shell(word), r#""$(printf '/\377!')""#);
    }

    #[test]
    fn every_shell_reads_back_what_was_quoted() {
        let mut asked = 0;
        for program in ["sh", "bash", "dash", "zsh"] {
            for word in [
                &b"/a b"[..],
                b"/it's $HOME",
                b"/a\nb'\\",
                b"/\xff\x01 9",
                b"/a   b%s\\n1",
                b"/end\n\n",
                b"-n\t",
                "/\u{200b}7".as_bytes(),
            ] {
                let word = OsStr::from_bytes(word);
                let output = std::process::Command::new(program)
                    .arg("-c")
                    .arg(format!("printf %s {}", shell(word)))
                    .output();
                let Ok(output) = output else { continue };
                assert_eq!(OsStr::from_bytes(&output.stdout), word);
                asked += 1;
            }
        }
        assert!(asked >= 16, "sh and bash are everywhere");
    }
}
