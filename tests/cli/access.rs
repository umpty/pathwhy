//! The answers, compared with what the user really can do.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{Place, is_root, json, run, set_mode};

const ALLOWED: Option<i32> = Some(0);
const DENIED: Option<i32> = Some(1);

fn code(action: &str, path: &Path) -> Option<i32> {
    run([action.as_ref(), path.as_os_str()]).status.code()
}

/// Whether the kernel lets this process do it, as the exit code to expect.
fn really(action: &str, path: &Path) -> Option<i32> {
    let is_done = match action {
        "read" => File::open(path).is_ok(),
        "write" if path.is_dir() => {
            let probe = path.join("probe");
            File::create_new(&probe).is_ok() && fs::remove_file(probe).is_ok()
        }
        "write" => OpenOptions::new().write(true).open(path).is_ok(),
        "execute" if path.is_dir() => Command::new("true").current_dir(path).status().is_ok(),
        "execute" => Command::new(path)
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success()),
        other => panic!("unknown action {other}"),
    };
    if is_done { ALLOWED } else { DENIED }
}

#[test]
fn agrees_with_the_kernel_about_every_mode_of_the_owner() {
    let place = Place::new();
    let file = place.path.join("f");
    fs::write(&file, "#!/bin/sh\n").unwrap();
    let directory = place.directory("d", 0o700);
    for bits in 0..8 {
        for path in [&file, &directory] {
            set_mode(path, bits << 6);
            for action in ["read", "write", "execute"] {
                // Whether it is a script cannot be seen.
                let is_unread = path == &file && action == "execute" && bits & 5 == 1;
                let expected = if is_unread && !is_root() {
                    Some(3)
                } else {
                    really(action, path)
                };
                assert_eq!(
                    code(action, path),
                    expected,
                    "{action} {} {bits:o}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn creating_and_deleting_take_a_directory_that_can_be_written() {
    let place = Place::new();
    let directory = place.directory("d", 0o700);
    let file = directory.join("f");
    fs::write(&file, "").unwrap();
    assert_eq!(code("create", &directory.join("new")), ALLOWED);
    assert_eq!(code("create", &file), DENIED);
    assert_eq!(code("delete", &file), ALLOWED);
    assert_eq!(code("delete", &directory), DENIED);
    assert_eq!(code("delete", &directory.join("gone")), DENIED);
    fs::remove_file(&file).unwrap();
    assert_eq!(code("delete", &directory), ALLOWED);
    fs::write(&file, "").unwrap();
    set_mode(&directory, 0o500);
    let expected = if is_root() { ALLOWED } else { DENIED };
    assert_eq!(code("create", &directory.join("new")), expected);
    assert_eq!(code("delete", &file), expected);
    assert!(file.exists(), "nothing is really deleted");
}

#[test]
fn follows_links_and_names_the_place_that_refuses() {
    let place = Place::new();
    let closed = place.directory("closed", 0o700);
    fs::write(closed.join("f"), "").unwrap();
    symlink("closed/f", place.path.join("link")).unwrap();
    symlink("loop", place.path.join("loop")).unwrap();
    set_mode(&closed, 0);
    let looped = json("read", &place.path.join("loop"), &[]);
    assert_eq!(looped["blockers"][0]["error"], "ELOOP");
    if is_root() {
        return;
    }
    let answer = json("read", &place.path.join("link"), &[]);
    assert_eq!(answer["verdict"], "denied");
    assert_eq!(answer["blockers"][0]["path"], closed.to_str().unwrap());
    assert_eq!(answer["blockers"][0]["rule"], "mode");
    assert_eq!(answer["blockers"][0]["error"], "EACCES");
}

#[test]
fn the_fix_is_enough() {
    let place = Place::new();
    let directory = place.directory("d", 0o600);
    let file = directory.join("f");
    set_mode(&directory, 0o700);
    fs::write(&file, "").unwrap();
    set_mode(&file, 0);
    set_mode(&directory, 0);
    if is_root() {
        return;
    }
    // What is below cannot be seen before the directory is open.
    for _ in 0..2 {
        let answer = json("write", &file, &[]);
        for fix in answer["fixes"].as_array().unwrap() {
            let line = fix["shell"].as_str().unwrap();
            assert!(
                Command::new("sh")
                    .args(["-c", line])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    assert_eq!(code("write", &file), ALLOWED);
    assert!(OpenOptions::new().write(true).open(&file).is_ok());
}

#[test]
fn answers_for_another_user() {
    let place = Place::new();
    let file = place.file("f", 0o600);
    let open = |path: &Path| json("read", path, &["--user", "root"])["verdict"].clone();
    assert_eq!(open(&file), "allowed");
    set_mode(&place.path, 0o711);
    let stranger = ["--user", "3999999999", "--group", "3999999998"];
    let answer = json("read", &file, &stranger);
    assert_eq!(answer["verdict"], "denied");
    assert_eq!(answer["subject"]["uid"], 3_999_999_999_u32);
    assert_eq!(answer["subject"]["groups"][0], 3_999_999_998_u32);
}

#[test]
fn answers_for_a_running_process() {
    let place = Place::new();
    let file = place.file("f", 0o600);
    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let pid = child.id().to_string();
    let answer = json("read", &file, &["--pid", &pid]);
    let relative = run(["read", "--pid", &pid, "f"]);
    child.kill().unwrap();
    child.wait().unwrap();
    let gone = run(["read", "--pid", &pid, "/"]);
    assert_eq!(answer["subject"]["pid"].to_string(), pid);
    assert_eq!(answer["blockers"].as_array().unwrap().len(), 0, "{answer}");
    assert_eq!(relative.status.code(), Some(2));
    assert_eq!(gone.status.code(), Some(3));
}

#[test]
fn a_hidden_file_is_unknown_for_somebody_who_could_see_it() {
    let place = Place::new();
    let closed = place.directory("closed", 0o700);
    fs::write(closed.join("f"), "").unwrap();
    set_mode(&closed, 0);
    if is_root() {
        return;
    }
    let output = run([
        "read".as_ref(),
        "--user".as_ref(),
        "root".as_ref(),
        closed.join("f").as_os_str(),
    ]);
    // Root has no capability in a container that gives it none.
    assert!(matches!(output.status.code(), Some(1 | 3)), "{output:?}");
}

#[test]
fn a_directory_deeper_than_a_path_is_long_is_not_judged() {
    let place = Place::new();
    let lines = "n=$(printf %0200d 0); i=0
        while [ $i -lt 30 ]; do mkdir $n && cd -P $n || exit 9; i=$((i + 1)); done
        echo x > f && cat f > /dev/null && exec \"$0\" read f";
    let output = Command::new("sh")
        .args(["-c", lines, env!("CARGO_BIN_EXE_pathwhy")])
        .current_dir(&place.path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
}

#[test]
fn a_shell_runs_the_fix_for_any_name() {
    if is_root() {
        return;
    }
    let place = Place::new();
    for name in ["it's  a\nname %s\\", "\u{200b}hidden\u{61c}", "ends\n\n"] {
        for shell in ["sh", "bash", "dash"] {
            let file = place.file(name, 0);
            let answer = json("read", &file, &[]);
            let line = answer["fixes"][0]["shell"].as_str().unwrap();
            if Command::new(shell).args(["-c", line]).status().is_ok() {
                assert_eq!(code("read", &file), ALLOWED, "{shell} {line}");
            }
            fs::remove_file(&file).unwrap();
        }
    }
}
