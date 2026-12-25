//! Compares every answer of the program with what the kernel does.
//!
//! Makes random trees with owners, modes, access lists, flags, links and mounts,
//! asks the program about random paths in them, and then really tries the access
//! as each user. It needs root and is meant for a container or a machine that is
//! thrown away: `make kernel`.

#[cfg(target_os = "linux")]
mod places;
mod random;
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
mod system;
mod tree;
mod worker;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use random::Random;
use serde_json::Value;
use tree::Tree;
use worker::{Identity, Task, Worker};

const ACTIONS: [&str; 5] = ["read", "write", "execute", "create", "delete"];
const PATHS_PER_CALL: usize = 12;

struct Options {
    trees: u64,
    seed: u64,
    directory: PathBuf,
    /// Also the places that change the machine for everybody, and none left out.
    is_thrown_away: bool,
}

fn options() -> Options {
    let mut options = Options {
        trees: 100,
        seed: 1,
        // That of `TMPDIR` can be closed to others.
        directory: PathBuf::from("/tmp"),
        is_thrown_away: false,
    };
    let mut arguments = std::env::args().skip(1);
    while let Some(name) = arguments.next() {
        let mut value = || arguments.next().expect("every option takes a value");
        match name.as_str() {
            "--trees" => options.trees = value().parse().expect("--trees takes a number"),
            "--seed" => options.seed = value().parse().expect("--seed takes a number"),
            "--thrown-away" => options.is_thrown_away = value() == "yes",
            "--directory" => options.directory = value().into(),
            other => panic!("unknown option {other}"),
        }
    }
    options
}

#[derive(Default)]
struct Tally {
    answers: BTreeMap<String, u64>,
    unknown: u64,
    fixes: u64,
    wrong: u64,
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--worker") => {
            worker::serve();
            return ExitCode::SUCCESS;
        }
        Some("--as") => return worker::become_and_run(),
        _ => {}
    }
    let options = options();
    assert!(
        rustix::process::geteuid().is_root(),
        "only root can act as every user"
    );
    let base = tempfile::Builder::new()
        .prefix("pathwhy-kernel-")
        .tempdir_in(&options.directory)
        .expect("the directory can be written");
    let base = base.path().canonicalize().expect("the directory is there");
    tree::open_to_everybody(&base);
    // Every user has to reach the programs.
    std::fs::copy(env!("CARGO_BIN_EXE_pathwhy"), base.join(tree::PROGRAM)).expect("there is space");
    system::make_sample(&base);
    let program = base.join("worker");
    std::fs::copy(
        std::env::current_exe().expect("this program has a path"),
        &program,
    )
    .expect("there is space");
    let mut workers: Vec<Worker> = worker::identities()
        .into_iter()
        .map(|identity| Worker::start(identity, &program))
        .collect();
    let mut tally = Tally::default();
    #[cfg(target_os = "linux")]
    {
        tally.wrong += places::compare(&base, &program, options.is_thrown_away);
    }
    for number in 0..options.trees {
        let seed = options.seed.wrapping_add(number);
        let mut random = Random::new(seed);
        let tree = Tree::make(&base.join(format!("t{seed}")), &mut random);
        compare(&tree, &mut workers, &mut random, &mut tally, seed);
        repair(&tree, &mut workers, &mut random, &mut tally, seed);
        tree.remove();
    }
    report(&tally, options.trees);
    if tally.wrong == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn say(text: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{text}").expect("the output can be written");
}

fn report(tally: &Tally, trees: u64) {
    let total: u64 = tally.answers.values().sum();
    say(&format!("{total} answers about {trees} trees"));
    for (kind, count) in &tally.answers {
        say(&format!("  {count:>8} {kind}"));
    }
    say(&format!(
        "{} not judged, {} fixes applied, {} wrong",
        tally.unknown, tally.fixes, tally.wrong
    ));
}

/// Who runs the program, and how it is told whom the question is about.
enum Asker<'a> {
    /// Root, with the options that name somebody.
    Root,
    /// Root, with the number of a process.
    RootAbout(u32),
    /// Whoever it is about, without any option.
    Itself,
    /// Somebody else, who cannot look everywhere.
    Stranger(&'a Identity),
}

/// Asks the program about several paths at once.
fn ask(
    program: &Path,
    identity: &Identity,
    action: &str,
    paths: &[PathBuf],
    asker: &Asker<'_>,
) -> Vec<Value> {
    let mut command = match asker {
        Asker::Root | Asker::RootAbout(_) => Command::new(program),
        Asker::Itself => identity.command(program),
        Asker::Stranger(stranger) => stranger.command(program),
    };
    command.args([action, "--json"]);
    match asker {
        Asker::RootAbout(pid) => {
            command.args(["--pid", &pid.to_string()]);
        }
        Asker::Itself => {}
        Asker::Root | Asker::Stranger(_) => {
            command.args(&identity.options);
        }
    }
    let output = command
        .arg("--")
        .args(paths)
        .output()
        .expect("the program runs");
    let text = String::from_utf8(output.stdout).expect("the output is text");
    let answers: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("every line is an object"))
        .collect();
    assert_eq!(
        answers.len(),
        paths.len(),
        "{action} for {identity:?} gave {}",
        String::from_utf8_lossy(&output.stderr)
    );
    answers
}

fn compare(tree: &Tree, workers: &mut [Worker], random: &mut Random, tally: &mut Tally, seed: u64) {
    let identities = worker::identities();
    let strangers: Vec<&Identity> = identities
        .iter()
        .filter(|identity| identity.uid != 0 && !identity.options.is_empty())
        .collect();
    for worker in workers {
        for action in ACTIONS {
            let paths: Vec<PathBuf> = (0..PATHS_PER_CALL)
                .map(|_| tree.random_path(random, action == "create"))
                .collect();
            let is_account = !worker.identity.options.is_empty();
            let asker = match random.below(5) {
                0 | 1 if is_account => Asker::Root,
                2 if is_account => Asker::Itself,
                3 if is_account => Asker::Stranger(strangers[random.below(strangers.len())]),
                _ => Asker::RootAbout(worker.pid()),
            };
            // Root sees everything here, and a sandbox is always possible on macOS.
            let may_be_unknown = match asker {
                Asker::Root => false,
                Asker::RootAbout(_) => cfg!(target_os = "macos"),
                Asker::Itself | Asker::Stranger(_) => true,
            };
            let answers = ask(&tree.program(), &worker.identity, action, &paths, &asker);
            for (path, answer) in paths.iter().zip(&answers) {
                let real = tree.attempt(worker, action, path);
                let attempt = Attempt {
                    identity: &worker.identity,
                    action,
                    path,
                    real,
                    may_be_unknown,
                };
                check(tally, &attempt, answer, seed);
            }
        }
    }
}

/// What somebody really tried.
struct Attempt<'a> {
    identity: &'a Identity,
    action: &'a str,
    path: &'a Path,
    /// The name of the error, or `done`.
    real: String,
    may_be_unknown: bool,
}

/// Counts one answer, and tells about it when the kernel does something else.
fn check(tally: &mut Tally, attempt: &Attempt<'_>, answer: &Value, seed: u64) {
    let Attempt {
        identity,
        action,
        path,
        real,
        may_be_unknown,
    } = attempt;
    let verdict = answer["verdict"].as_str().expect("there is a verdict");
    let is_right = match verdict {
        "allowed" => real == "done",
        // Removing `..` is always refused, and macOS first asks who may do it.
        "denied" if cfg!(target_os = "macos") && answer["blockers"][0]["rule"] == "no-name" => {
            real != "done"
        }
        // Every rule in these trees is known, so the kernel never has to step in.
        "denied" => {
            let first = &answer["blockers"][0];
            first["error"] == *real && first["rule"] != "unexplained"
        }
        _ => {
            tally.unknown += 1;
            *may_be_unknown
        }
    };
    let kind = if verdict == "denied" {
        format!(
            "{action} denied by {}",
            answer["blockers"][0]["rule"].as_str().unwrap_or("nothing")
        )
    } else {
        let reason = answer["unjudged"][0]["what"].as_str();
        format!("{action} {verdict} {}", reason.unwrap_or_default())
    };
    *tally.answers.entry(kind).or_default() += 1;
    if !is_right {
        tally.wrong += 1;
        if tally.wrong <= 10 {
            let _ = Command::new("ls")
                .args([
                    "-ld",
                    if cfg!(target_os = "macos") {
                        "-e"
                    } else {
                        "-n"
                    },
                ])
                .args(
                    answer["steps"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|step| step["path"].as_str()),
                )
                .status();
            say(&format!(
                "WRONG in tree {seed}: {} {action} {}\n  kernel: {real}\n  answer: {verdict} {}\n  last step: {}",
                identity.name,
                path.display(),
                answer["blockers"],
                answer["steps"]
                    .as_array()
                    .and_then(|steps| steps.last())
                    .unwrap_or(&Value::Null)
            ));
        }
    }
}

/// Runs the commands that the program suggests, and checks that they are enough,
/// and that nobody else gained or lost anything.
fn repair(tree: &Tree, workers: &mut [Worker], random: &mut Random, tally: &mut Tally, seed: u64) {
    const REPAIRS: usize = 6;
    for _ in 0..REPAIRS {
        let chosen = random.below(workers.len());
        let action = ACTIONS[random.below(ACTIONS.len())];
        let path = tree.random_path(random, action == "create");
        let identity = workers[chosen].identity.clone();
        if identity.options.is_empty() {
            continue;
        }
        let answer = ask(
            &tree.program(),
            &identity,
            action,
            std::slice::from_ref(&path),
            &Asker::Root,
        )
        .remove(0);
        let fixes = answer["fixes"].as_array().expect("there is a list");
        let commands: Vec<Vec<&str>> = fixes
            .iter()
            .filter_map(|fix| fix["command"].as_array())
            .map(|words| words.iter().filter_map(Value::as_str).collect())
            .collect();
        let is_whole = commands.len() == fixes.len() && !commands.is_empty();
        let blockers = answer["blockers"].as_array().expect("there is a list");
        let can_be_fixed = blockers.iter().all(|blocker| {
            matches!(
                blocker["rule"].as_str(),
                Some(
                    "mode"
                        | "access-list"
                        | "immutable"
                        | "append-only"
                        | "no-execute-bit"
                        | "read-only-mount"
                        | "sticky"
                )
            )
        });
        if !is_whole || !can_be_fixed {
            continue;
        }
        let is_for_one = fixes.iter().all(|fix| fix["opens_to"].is_null());
        let had = tree.survey_one(&mut workers[chosen]);
        let before = is_for_one.then(|| tree.survey(workers, chosen));
        for command in &commands {
            let status = Command::new(command[0])
                .args(&command[1..])
                .status()
                .expect("the command runs");
            if !status.success() {
                say(&format!("WRONG in tree {seed}: {command:?} failed"));
                tally.wrong += 1;
            }
        }
        tally.fixes += 1;
        let real = tree.attempt(&mut workers[chosen], action, &path);
        if real != "done" {
            tally.wrong += 1;
            say(&format!(
                "WRONG in tree {seed}: {} still gets {real} for {action} {} after {commands:?}",
                identity.name,
                path.display()
            ));
        }
        let has = tree.survey_one(&mut workers[chosen]);
        for (known, now) in had.iter().zip(&has) {
            if known.lost(now) {
                tally.wrong += 1;
                say(&format!(
                    "WRONG in tree {seed}: {commands:?} took {known:?} and left {now:?}"
                ));
            }
        }
        if let Some(before) = before {
            let after = tree.survey(workers, chosen);
            for (known, now) in before.iter().zip(&after) {
                if known.lost_or_gained(now) {
                    tally.wrong += 1;
                    say(&format!(
                        "WRONG in tree {seed}: {commands:?} changed {known:?} to {now:?}"
                    ));
                }
            }
        }
        tree.restore();
    }
}

/// What one other user can do with one file.
#[derive(Debug, PartialEq, Eq)]
struct Finding {
    user: String,
    path: PathBuf,
    results: Vec<String>,
    /// The empty mask of the list let the bits for others count, which ends with
    /// any entry that is added.
    had_empty_mask: bool,
}

impl Finding {
    fn lost(&self, now: &Self) -> bool {
        self.results
            .iter()
            .zip(&now.results)
            .any(|(old, new)| old == "done" && new != "done")
    }

    fn lost_or_gained(&self, now: &Self) -> bool {
        self.results
            .iter()
            .zip(&now.results)
            .any(|(old, new)| old != new && !(self.had_empty_mask && new != "done"))
    }
}

impl Tree {
    /// Everything that everybody but one user can do.
    fn survey(&self, workers: &mut [Worker], except: usize) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (place, worker) in workers.iter_mut().enumerate() {
            // Whoever may do everything gains the execution of a file as soon as
            // anybody has it.
            if place == except || worker.identity.uid == 0 || worker.identity.options.is_empty() {
                continue;
            }
            findings.extend(self.survey_one(worker));
        }
        findings
    }

    /// Everything that one user can do.
    fn survey_one(&self, worker: &mut Worker) -> Vec<Finding> {
        let mut findings = Vec::new();
        for path in self.paths() {
            findings.push(Finding {
                user: worker.identity.name.clone(),
                results: [Task::AskRead, Task::AskWrite, Task::AskExecute]
                    .into_iter()
                    .map(|task| worker.run(task, &path))
                    .collect(),
                had_empty_mask: self.has_empty_mask(&path),
                path,
            });
        }
        findings
    }
}
