//! Measures the budgets of `docs/brief.md` and fails when one is exceeded.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const RUNS: usize = 200;
const DIRECTORIES: usize = 10;
const MAX: Duration = Duration::from_millis(50);

fn main() -> ExitCode {
    match measure() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) | Err(_) => ExitCode::FAILURE,
    }
}

/// Returns whether every budget is met.
fn measure() -> io::Result<bool> {
    let mut out = io::stdout().lock();
    let place = tempfile::tempdir()?;
    let file = deep_file(place.path())?;
    let file = file.to_str().unwrap_or_default();
    let mut is_within = true;
    for (name, arguments) in [
        ("start", &["--version"][..]),
        ("question", &["read", "--quiet", file]),
        (
            "question about another user",
            &["read", "--quiet", "--user", "root", file],
        ),
    ] {
        let mut times: Vec<Duration> = (0..RUNS).map(|_| time(arguments)).collect();
        times.sort();
        let percentile = times[RUNS * 99 / 100];
        writeln!(
            out,
            "{name}: median {:?}, 99th percentile {percentile:?}, maximum {:?}",
            times[RUNS / 2],
            times[RUNS - 1]
        )?;
        is_within &= percentile < MAX;
    }
    let verdict = if is_within {
        "within budget"
    } else {
        "OVER BUDGET"
    };
    writeln!(out, "{verdict}")?;
    Ok(is_within)
}

fn deep_file(place: &Path) -> io::Result<PathBuf> {
    let mut path = place.to_owned();
    for number in 0..DIRECTORIES {
        path.push(format!("directory{number}"));
    }
    fs::create_dir_all(&path)?;
    path.push("file");
    fs::write(&path, "")?;
    Ok(path)
}

fn time(arguments: &[&str]) -> Duration {
    let start = Instant::now();
    let status = Command::new(env!("CARGO_BIN_EXE_pathwhy"))
        .args(arguments)
        .stdout(Stdio::null())
        .status()
        .expect("the program starts");
    assert!(status.success(), "{arguments:?}");
    start.elapsed()
}
