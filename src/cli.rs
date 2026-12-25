//! The command line: arguments in, output and exit code out.

use std::ffi::OsStr;
use std::fmt::Display;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::builder::NonEmptyStringValueParser;
use clap::{Args, CommandFactory, Parser, Subcommand};

use crate::account::{self, Known};
use crate::explain::explain;
use crate::judge::{self, Action, Verdict, World};
use crate::report::{self, Case};
use crate::subject::{Capabilities, Origin, Reach, Subject};
use crate::system::System;
use crate::words::Words;

const DENIED: u8 = 1;
const WRONG_USAGE: u8 = 2;
const UNFINISHED: u8 = 3;

const HELP: &str = "\
Examples:
  pathwhy read /srv/www/index.html --user www-data
  sudo pathwhy write /var/lib/app --pid 812

Exit codes:
  0  allowed
  1  denied, for at least one path
  2  wrong usage
  3  unknown, because something could not be judged or examined";

const QUESTION_HELP: &str = "\
A relative path counts from the root of the file system, so every directory above
it has to let the user through.

With --json every line is one path:
  path      as it was given. path_hex is added when it is not text
  action    read, write, execute, create or delete
  subject   uid, user, groups and pid
  verdict   allowed, denied or unknown
  blockers  every rule that refuses, the one that decides first: path, rule,
            error and text
  fixes     the smallest changes, in this order: command as a list of words,
            shell as a line for sh, opens for everything that it allows, opens_to
            for others who gain, closes when others in the access list lose
            something, warning for what it can break, or advice
  unjudged  what could change the verdict and cannot be judged: what and text
  notes     what is good to know
  steps     every check on the way: path, kind, mode, uid, gid, allowed and text

Exit codes:
  0  allowed
  1  denied, for at least one path
  2  wrong usage
  3  unknown, because something could not be judged or examined";

/// Explains why a user or process can or cannot read, write, execute, create or delete a path
#[derive(Debug, Parser)]
#[command(name = "pathwhy", version, after_help = HELP)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Read a file, or list a directory
    #[command(after_help = QUESTION_HELP)]
    Read(Question),
    /// Write to a file that exists, or make files in a directory
    #[command(after_help = QUESTION_HELP)]
    Write(Question),
    /// Execute a file, or enter a directory
    #[command(after_help = QUESTION_HELP)]
    Execute(Question),
    /// Make a file, or a directory when the path ends in a slash
    #[command(after_help = QUESTION_HELP)]
    Create(Question),
    /// Remove a file, a link or an empty directory
    #[command(after_help = QUESTION_HELP)]
    Delete(Question),
    /// Print the completion script for a shell
    Completions { shell: clap_complete::Shell },
    /// Print the manual page of the program or of one command
    Man {
        #[arg(value_parser = ["read", "write", "execute", "create", "delete"])]
        command: Option<String>,
    },
}

#[derive(Debug, Args)]
struct Question {
    /// The paths to explain
    #[arg(required = true, value_name = "PATH", value_parser = PathParser)]
    paths: Vec<PathBuf>,
    /// Ask for this user, by name or number, instead of for yourself
    #[arg(long, short, value_name = "USER", value_parser = NonEmptyStringValueParser::new())]
    user: Option<String>,
    /// Ask as if the user were also in this group, by name or number. Can be given
    /// more than once
    #[arg(long, short, value_name = "GROUP", value_parser = NonEmptyStringValueParser::new())]
    group: Vec<String>,
    /// Ask for this running process, with its groups and capabilities, and in the
    /// files that it sees
    #[arg(long, short, value_name = "PID", conflicts_with_all = ["user", "group"],
          value_parser = clap::value_parser!(u32).range(1..=0x7fff_ffff))]
    pid: Option<u32>,
    /// Show every check on the way
    #[arg(long, conflicts_with = "json")]
    steps: bool,
    /// Write one JSON object per line
    #[arg(long)]
    json: bool,
    /// Write only errors, and answer with the exit code
    #[arg(long, short, conflicts_with_all = ["json", "steps"])]
    quiet: bool,
}

/// Accepts any path but the two that are mistakes.
#[derive(Clone)]
struct PathParser;

impl clap::builder::TypedValueParser for PathParser {
    type Value = PathBuf;

    fn parse_ref(
        &self,
        command: &clap::Command,
        argument: Option<&clap::Arg>,
        value: &OsStr,
    ) -> Result<PathBuf, clap::Error> {
        let check = |text: &str| match text {
            "-" => {
                Err("paths are not read from standard input. Write ./- for a file with this name")
            }
            "" => Err("a path cannot be empty"),
            _ => Ok(()),
        };
        if value.len() < 2 {
            clap::builder::TypedValueParser::parse_ref(&check, command, argument, value)?;
        }
        Ok(PathBuf::from(value))
    }
}

/// Runs the program with the arguments of the process.
pub fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return refuse(&error),
    };
    let result = match cli.command {
        Command::Read(question) => answer(Action::Read, &question),
        Command::Write(question) => answer(Action::Write, &question),
        Command::Execute(question) => answer(Action::Execute, &question),
        Command::Create(question) => answer(Action::Create, &question),
        Command::Delete(question) => answer(Action::Delete, &question),
        Command::Completions { shell } => print(&completions(shell)),
        Command::Man { command } => manual(command.as_deref()).and_then(|page| print(&page)),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(Failure::Problem(problem)) => {
            complain(&problem);
            ExitCode::from(UNFINISHED)
        }
        Err(Failure::Usage(problem)) => {
            complain(&problem);
            ExitCode::from(WRONG_USAGE)
        }
        Err(Failure::Output(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(Failure::Output(error)) => {
            complain(&format!("cannot write the output: {error}"));
            ExitCode::from(UNFINISHED)
        }
    }
}

enum Failure {
    Problem(String),
    Usage(String),
    Output(io::Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Output(error)
    }
}

impl From<account::Unknown> for Failure {
    fn from(error: account::Unknown) -> Self {
        Self::Problem(crate::quote::printable(error.to_string()))
    }
}

impl From<crate::system::Failure> for Failure {
    fn from(error: crate::system::Failure) -> Self {
        Self::Problem(error.to_string())
    }
}

fn answer(action: Action, question: &Question) -> Result<u8, Failure> {
    let subject = subject(question)?;
    let paths: Vec<PathBuf> = question
        .paths
        .iter()
        .map(|path| absolute(path, question.pid))
        .collect::<Result<_, _>>()?;
    let system = System::new(question.pid);
    let surroundings = System::surroundings(&subject);
    let names = Known::new(system.root());
    let words = Words {
        names: &names,
        subject: &subject,
        platform: system.platform(),
        root: system.root(),
    };
    let mut out = BufWriter::new(io::stdout().lock());
    let mut code = 0;
    for (place, (given, path)) in question.paths.iter().zip(&paths).enumerate() {
        let asked = judge::Question {
            action,
            path,
            given,
        };
        let (judgement, remedies) =
            explain(&system, &subject, asked, &surroundings, || {
                match system.root() {
                    Some(root) => account::groups_of_user_in(root, subject.uid),
                    None => account::groups_of_user(subject.uid),
                }
            });
        match judgement.verdict() {
            Verdict::Allowed => {}
            Verdict::Denied => code = DENIED,
            Verdict::Unknown if code == DENIED => {}
            Verdict::Unknown => code = UNFINISHED,
        }
        let case = Case {
            action,
            path: given,
            judgement: &judgement,
            remedies: &remedies,
        };
        if question.json {
            report::json(&mut out, &words, &case)?;
        } else if !question.quiet {
            if place > 0 {
                writeln!(out)?;
            }
            report::text(&mut out, &words, &case, question.steps)?;
        }
    }
    out.flush()?;
    Ok(code)
}

fn subject(question: &Question) -> Result<Subject, Failure> {
    if let Some(pid) = question.pid {
        return Ok(System::process(pid)?);
    }
    let more: Vec<u32> = question
        .group
        .iter()
        .map(|group| account::find_group(group))
        .collect::<Result<_, _>>()?;
    let Some(user) = &question.user else {
        let mut caller = System::caller()?;
        if !more.is_empty() {
            caller.groups.extend(more);
            caller.origin = Origin::Account;
        }
        return Ok(caller);
    };
    let (uid, mut groups) = match account::find(user) {
        Ok(account) => (account.uid, account.groups),
        Err(account::Unknown::Groups(uid)) if !more.is_empty() => (uid, Vec::new()),
        Err(unknown) => return Err(unknown.into()),
    };
    groups.extend(more);
    let capabilities: Capabilities = System::capabilities_of(uid);
    Ok(Subject {
        uid,
        groups,
        capabilities,
        capabilities_after_execution: capabilities,
        reach: Reach::Everybody,
        origin: Origin::Account,
        unit: None,
    })
}

fn absolute(path: &Path, process: Option<u32>) -> Result<PathBuf, Failure> {
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if process.is_some() {
        return Err(Failure::Usage(format!(
            "{} is relative, and with --pid a path has to start with /",
            crate::quote::escape(path)
        )));
    }
    let directory = std::env::current_dir()
        .map_err(|error| Failure::Problem(format!("cannot find the current directory: {error}")))?;
    Ok(directory.join(path))
}

/// Prints help and version to stdout, and wrong usage to stderr with the usage
/// line, which the parser leaves out for some errors.
fn refuse(error: &clap::Error) -> ExitCode {
    let message = error.to_string();
    if !error.use_stderr() {
        return match io::stdout().write_all(message.as_bytes()) {
            Err(error) if error.kind() != io::ErrorKind::BrokenPipe => ExitCode::from(UNFINISHED),
            _ => ExitCode::SUCCESS,
        };
    }
    let mut stderr = io::stderr();
    let _ = stderr.write_all(message.as_bytes());
    if !message.contains("Usage: ") {
        let _ = writeln!(stderr, "\n{}", usage());
    }
    ExitCode::from(WRONG_USAGE)
}

/// The usage line of the command that was given, or of the program.
fn usage() -> clap::builder::StyledStr {
    let mut program = Cli::command();
    program.build();
    let name = std::env::args_os().nth(1).unwrap_or_default();
    match program.find_subcommand_mut(name) {
        Some(command) => command.render_usage(),
        None => program.render_usage(),
    }
}

/// Writes a message to stderr. There is nowhere to report a failure to do so.
fn complain(message: &impl Display) {
    let _ = writeln!(io::stderr(), "pathwhy: {message}");
}

fn print(content: &[u8]) -> Result<u8, Failure> {
    io::stdout().write_all(content)?;
    Ok(0)
}

fn completions(shell: clap_complete::Shell) -> Vec<u8> {
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut Cli::command(), "pathwhy", &mut script);
    script
}

fn manual(name: Option<&str>) -> Result<Vec<u8>, Failure> {
    let mut program = Cli::command().disable_help_subcommand(true);
    program.build();
    let command = match name.and_then(|name| program.find_subcommand(name)) {
        Some(command) => command.clone(),
        None => program,
    };
    let mut page = Vec::new();
    clap_mangen::Man::new(command).render(&mut page)?;
    Ok(page)
}
