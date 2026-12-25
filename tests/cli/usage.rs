//! Options, exit codes and messages.

use crate::{Place, command, run, text};

#[test]
fn the_help_of_the_program() {
    let output = run(["--help"]);
    assert_eq!(output.status.code(), Some(0));
    insta::assert_snapshot!(text(&output.stdout));
}

#[test]
fn the_help_of_a_question() {
    let output = run(["read", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    insta::assert_snapshot!(text(&output.stdout));
}

#[test]
fn prints_the_version() {
    let output = run(["--version"]);
    assert_eq!(output.status.code(), Some(0));
    let expected = format!("pathwhy {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(text(&output.stdout), expected);
}

#[test]
fn wrong_usage_exits_with_2_and_says_what_is_wrong() {
    for (arguments, wrong) in [
        (&[][..], "Usage: pathwhy"),
        (&["reads", "/"], "'read'"),
        (&["read"], "<PATH>"),
        (&["read", "-"], "standard input"),
        (&["read", ""], "cannot be empty"),
        (&["read", "--user", "", "/"], "--user"),
        (&["read", "--group", "", "/"], "--group"),
        (&["read", "--jsn", "/"], "'--json'"),
        (&["read", "--quiet", "--json", "/"], "cannot be used with"),
        (
            &["read", "--pid", "1", "--user", "root", "/"],
            "cannot be used with",
        ),
        (&["read", "--pid", "0", "/"], "--pid"),
        (&["read", "--pid", "x", "/"], "--pid"),
        (&["man", "completions"], "completions"),
    ] {
        let output = run(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert_eq!(text(&output.stdout), "");
        let message = text(&output.stderr);
        assert!(message.contains(wrong), "{arguments:?}: {message}");
        assert!(
            message.contains("Usage: pathwhy"),
            "{arguments:?}: {message}"
        );
    }
}

#[test]
fn an_unknown_account_exits_with_3() {
    for (arguments, message) in [
        (
            ["--user", "no such\u{1b}[31m"],
            "pathwhy: there is no user no such\\u{1b}[31m\n",
        ),
        (
            ["--group", "no such"],
            "pathwhy: there is no group no such\n",
        ),
        (
            ["--user", "3999999999"],
            "pathwhy: uid 3999999999 has no account, so its groups are not known. Name one with --group\n",
        ),
    ] {
        let output = run(["read", arguments[0], arguments[1], "/"]);
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(text(&output.stderr), message);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn output_that_cannot_be_written_exits_with_3() {
    let full = std::fs::File::create("/dev/full").unwrap();
    let output = command().args(["read", "/"]).stdout(full).output().unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(text(&output.stderr).contains("cannot write the output"));
}

#[test]
fn a_directory_that_is_gone_exits_with_3() {
    let place = Place::new();
    let gone = place.directory("gone", 0o700);
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg("cd \"$1\" && rmdir \"$1\" && \"$2\" read f")
        .arg("sh")
        .arg(&gone)
        .arg(env!("CARGO_BIN_EXE_pathwhy"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(text(&output.stderr).contains("cannot find the current directory"));
}

#[test]
fn prints_completions_and_manual_pages() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let output = run(["completions", shell]);
        assert_eq!(output.status.code(), Some(0));
        assert!(text(&output.stdout).contains("pathwhy"), "{shell}");
    }
    assert!(text(&run(["man"]).stdout).contains(".TH pathwhy"));
    assert!(text(&run(["man", "delete"]).stdout).contains("empty directory"));
}

#[test]
fn a_closed_pipe_is_the_end_of_output() {
    use std::process::Stdio;
    for arguments in [&["read", "--json", "/"][..], &["--help"], &["man"]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = command()
            .args(arguments)
            .stdout(writer)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{arguments:?}");
        assert_eq!(text(&output.stderr), "", "{arguments:?}");
    }
}
