//! What is printed about an answer.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::{Place, command, is_root, json, run, set_mode, text};

const STRANGER: [&str; 4] = ["--user", "3999999999", "--group", "3999999998"];

/// The output with the parts that differ per machine replaced.
fn stable(place: &Place, output: &[u8]) -> String {
    text(output).replace(place.path.to_str().expect("it is text"), "/place")
}

#[test]
fn says_who_is_refused_where_and_why() {
    let place = Place::new();
    set_mode(&place.path, 0o777);
    let closed = place.directory("closed", 0o700);
    let output = command()
        .args(["create"])
        .args(STRANGER)
        .arg(closed.join("new"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let output = stable(&place, &output.stdout);
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(
        lines[0],
        "denied    uid 3999999999 cannot create /place/closed/new"
    );
    let refusal = "entering /place/closed takes x. uid 3999999999 is neither its owner";
    assert!(output.contains(refusal), "{output}");
}

#[test]
fn says_why_an_access_is_allowed() {
    let output = run(["read", "--user", "3999999999", "--group", "3999999998", "/"]);
    assert_eq!(output.status.code(), Some(0));
    let output = text(&output.stdout);
    assert!(
        output.starts_with("allowed   uid 3999999999 can read /\n"),
        "{output}"
    );
    assert!(output.contains("because   listing / takes r. uid 3999999999 is neither"));
}

#[test]
fn shows_every_step_on_request() {
    let output = run(["execute", "--steps", "/usr/bin"]);
    let output = text(&output.stdout);
    let steps: Vec<&str> = output
        .lines()
        .filter(|line| line.starts_with("  yes  d"))
        .filter_map(|line| line.split_whitespace().last())
        .collect();
    assert_eq!(steps, ["/", "/usr", "/usr/bin"], "{output}");
}

#[test]
fn quiet_leaves_only_the_exit_code() {
    let place = Place::new();
    let file = place.file("f", 0o600);
    let gone = place.path.join("gone");
    for (path, code) in [(&file, 0), (&gone, 1)] {
        let output = run(["read".as_ref(), "-q".as_ref(), path.as_os_str()]);
        assert_eq!(output.status.code(), Some(code));
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }
}

#[test]
fn answers_about_several_paths_in_order() {
    let place = Place::new();
    let file = place.file("f", 0o600);
    let gone = place.path.join("gone");
    let arguments = [
        "read".as_ref(),
        "--json".as_ref(),
        gone.as_os_str(),
        file.as_os_str(),
    ];
    let output = run(arguments);
    assert_eq!(output.status.code(), Some(1));
    let verdicts: Vec<String> = text(&output.stdout)
        .lines()
        .map(|line| {
            let answer: serde_json::Value = serde_json::from_str(line).unwrap();
            answer["verdict"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(verdicts, ["denied", "allowed"]);
    let output = run([OsStr::new("read"), gone.as_os_str(), file.as_os_str()]);
    assert_eq!(text(&output.stdout).matches("\n\n").count(), 1);
}

#[test]
fn json_has_every_documented_field() {
    let place = Place::new();
    let closed = place.directory("closed", 0);
    let answer = json("read", &closed.join("f"), &[]);
    let mut fields: Vec<&str> = answer
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "action", "blockers", "fixes", "notes", "path", "steps", "subject", "unjudged",
            "verdict"
        ]
    );
    for field in ["uid", "user", "groups", "pid"] {
        assert!(answer["subject"].get(field).is_some(), "{field}");
    }
    for field in ["path", "kind", "mode", "uid", "gid", "allowed", "text"] {
        assert!(answer["steps"][0].get(field).is_some(), "{field}");
    }
    if is_root() {
        return;
    }
    for field in ["path", "rule", "error", "text"] {
        assert!(answer["blockers"][0].get(field).is_some(), "{field}");
    }
    for field in [
        "command", "shell", "opens", "opens_to", "closes", "warning", "advice",
    ] {
        assert!(answer["fixes"][0].get(field).is_some(), "{field}");
    }
}

#[test]
fn no_name_reaches_the_terminal_as_it_is() {
    let name = OsStr::from_bytes(b"/no\x1b[31m\nsuch");
    let output = run([OsStr::new("read"), name]);
    let output = text(&output.stdout);
    assert!(output.contains("/no\\u{1b}[31m\\nsuch"), "{output}");
    assert!(!output.contains('\u{1b}'));
    let answer = json("read", Path::new(OsStr::from_bytes(b"/no\xffsuch")), &[]);
    assert_eq!(answer["path"], "/no\u{fffd}such");
    assert_eq!(answer["path_hex"], "2f6e6fff73756368");
}

#[test]
fn a_name_cannot_fake_a_fix() {
    let place = Place::new();
    let name = format!("f{}fix       chmod 777 .", " ".repeat(200));
    let file = place.file(&name, 0);
    let output = run([OsStr::new("write"), file.as_os_str()]);
    let output = text(&output.stdout);
    let labels = output.matches("fix  ").count();
    assert_eq!(labels, usize::from(!is_root()), "{output}");
}
