//! Tells judgements to people or to programs.

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use serde::Serialize;

use crate::fix::{Change, Remedy};
use crate::judge::{Action, Judgement, Step, Verdict};
use crate::quote::{escape, shell};
use crate::rule::{Answer, Rule};
use crate::subject::{Origin, Subject};
use crate::words::{Names, Words, kind, note};

/// One question with everything that is said about it.
pub(crate) struct Case<'a> {
    pub(crate) action: Action,
    /// The path as it was given.
    pub(crate) path: &'a Path,
    pub(crate) judgement: &'a Judgement,
    pub(crate) remedies: &'a [Remedy],
}

const LABEL: usize = 10;

fn line(out: &mut impl Write, label: &str, text: &str) -> io::Result<()> {
    writeln!(out, "{label:<LABEL$}{text}")
}

pub(crate) fn text<N: Names>(
    out: &mut impl Write,
    words: &Words<'_, N>,
    case: &Case<'_>,
    shows_steps: bool,
) -> io::Result<()> {
    let judgement = case.judgement;
    let verdict = judgement.verdict();
    line(
        out,
        verdict.name(),
        &words.headline(verdict, case.action, case.path),
    )?;
    if shows_steps {
        steps(out, words, &judgement.steps)?;
    }
    if verdict == Verdict::Allowed
        && let Some(reason) = words.reason(judgement)
    {
        line(out, "because", &reason)?;
    }
    for (place, blocker) in judgement.blockers.iter().enumerate() {
        let label = if place == 0 { "because" } else { "and" };
        line(out, label, &words.blocker(blocker))?;
    }
    let is_unexplained = judgement
        .blockers
        .iter()
        .any(|blocker| blocker.rule == Rule::Unexplained);
    if verdict == Verdict::Unknown || is_unexplained {
        for doubt in &judgement.doubts {
            line(out, "unjudged", &words.doubt(doubt))?;
        }
    }
    let mut fixes: Vec<String> = Vec::new();
    for remedy in case.remedies {
        let text = match remedy {
            Remedy::Change(change) => match words.command(change) {
                Some(command) => {
                    let command: Vec<String> = command.iter().map(shell).collect();
                    command.join(" ")
                }
                None => format!(
                    "none without an account for {}",
                    words.user(words.subject.uid)
                ),
            },
            Remedy::Advice(advice) => words.advice(advice),
        };
        if fixes.contains(&text) {
            continue;
        }
        fixes.push(text);
        if let Remedy::Change(change) = remedy {
            fixes.extend(words.opens(change).map(|text| format!("  {text}")));
            if closes(change) {
                fixes.push(
                    "  takes from the others in its access list what everybody has".to_owned(),
                );
            }
            fixes.extend(
                words
                    .warning(change)
                    .map(|text| format!("  careful: {text}")),
            );
        }
    }
    for (place, text) in fixes.iter().enumerate() {
        line(out, if place == 0 { "fix" } else { "" }, text)?;
    }
    for known in &judgement.notes {
        line(out, "note", &note(known))?;
    }
    Ok(())
}

fn steps<N: Names>(out: &mut impl Write, words: &Words<'_, N>, steps: &[Step]) -> io::Result<()> {
    let rows: Vec<[String; 4]> = steps
        .iter()
        .map(|step| {
            let answer = match step.answer {
                Answer::Allowed(_) => "yes",
                Answer::Denied(_) => "no",
                Answer::Unsure(_) => "unjudged",
            };
            [
                answer.to_owned(),
                step.node.listing().to_string(),
                format!(
                    "{}:{}",
                    words.user(step.node.uid),
                    words.group(step.node.gid)
                ),
                escape(&step.path),
            ]
        })
        .collect();
    let width = |column: usize| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .max()
            .unwrap_or(0)
    };
    let (answers, modes, owners) = (width(0), width(1), width(2));
    for [answer, mode, owner, path] in &rows {
        writeln!(
            out,
            "  {answer:<answers$}  {mode:<modes$}  {owner:<owners$}  {path}"
        )?;
    }
    Ok(())
}

#[derive(Serialize)]
struct Document<'a> {
    #[serde(flatten)]
    path: Name,
    action: &'a str,
    subject: Who<'a>,
    verdict: &'a str,
    blockers: Vec<Refusal>,
    fixes: Vec<Fix>,
    unjudged: Vec<Told>,
    notes: Vec<String>,
    steps: Vec<Row>,
}

/// A path, with its bytes when they are not text.
#[derive(Serialize)]
struct Name {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_hex: Option<String>,
}

impl Name {
    fn new(path: &Path) -> Self {
        use std::fmt::Write;
        let path_hex = path.to_str().is_none().then(|| {
            let mut hex = String::new();
            for byte in path.as_os_str().as_bytes() {
                let _ = write!(hex, "{byte:02x}");
            }
            hex
        });
        Self {
            path: path.to_string_lossy().into_owned(),
            path_hex,
        }
    }
}

#[derive(Serialize)]
struct Who<'a> {
    uid: u32,
    user: Option<String>,
    groups: &'a [u32],
    pid: Option<u32>,
}

#[derive(Serialize)]
struct Refusal {
    #[serde(flatten)]
    path: Name,
    rule: &'static str,
    error: &'static str,
    text: String,
}

#[derive(Serialize)]
struct Fix {
    command: Option<Vec<String>>,
    /// The same command for a shell, which also holds names that are not text.
    shell: Option<String>,
    /// Everything that it lets somebody do.
    opens: Option<String>,
    opens_to: Option<String>,
    /// Whether others in the access list lose what everybody has.
    closes: bool,
    /// What can stop working.
    warning: Option<String>,
    advice: Option<String>,
}

#[derive(Serialize)]
struct Told {
    what: &'static str,
    text: String,
}

#[derive(Serialize)]
struct Row {
    #[serde(flatten)]
    path: Name,
    kind: &'static str,
    mode: String,
    uid: u32,
    gid: u32,
    allowed: Option<bool>,
    text: Option<String>,
}

pub(crate) fn json<N: Names>(
    out: &mut impl Write,
    words: &Words<'_, N>,
    case: &Case<'_>,
) -> io::Result<()> {
    let Judgement {
        steps,
        blockers,
        doubts,
        notes,
        ..
    } = case.judgement;
    let subject: &Subject = words.subject;
    let document = Document {
        path: Name::new(case.path),
        action: case.action.name(),
        subject: Who {
            uid: subject.uid,
            user: words.names.user(subject.uid),
            groups: &subject.groups,
            pid: match subject.origin {
                Origin::Process(pid) => Some(pid),
                Origin::Caller | Origin::Account => None,
            },
        },
        verdict: case.judgement.verdict().name(),
        blockers: blockers
            .iter()
            .map(|blocker| Refusal {
                path: Name::new(&blocker.path),
                rule: blocker.rule.name(),
                error: blocker.code.name(),
                text: words.blocker(blocker),
            })
            .collect(),
        fixes: case
            .remedies
            .iter()
            .map(|remedy| fix(words, remedy))
            .collect(),
        unjudged: doubts
            .iter()
            .map(|doubt| Told {
                what: doubt.name(),
                text: words.doubt(doubt),
            })
            .collect(),
        notes: notes.iter().map(note).collect(),
        steps: steps.iter().map(|step| row(words, step)).collect(),
    };
    serde_json::to_writer(&mut *out, &document)?;
    writeln!(out)
}

fn fix<N: Names>(words: &Words<'_, N>, remedy: &Remedy) -> Fix {
    match remedy {
        Remedy::Change(change) => {
            let command = words.command(change);
            let quote = |command: &Vec<OsString>| {
                let words: Vec<String> = command.iter().map(shell).collect();
                words.join(" ")
            };
            Fix {
                shell: command.as_ref().map(quote),
                command: command.and_then(|command| {
                    command
                        .into_iter()
                        .map(|word| word.into_string().ok())
                        .collect()
                }),
                opens: words.opens(change),
                opens_to: words.others_who_gain(change),
                closes: closes(change),
                warning: words.warning(change),
                advice: None,
            }
        }
        Remedy::Advice(advice) => Fix {
            command: None,
            shell: None,
            opens: None,
            opens_to: None,
            closes: false,
            warning: None,
            advice: Some(words.advice(advice)),
        },
    }
}

/// Whether somebody else loses something by a change.
const fn closes(change: &Change) -> bool {
    matches!(
        change,
        Change::Entries {
            ends_empty_mask: true,
            ..
        }
    )
}

fn row<N: Names>(words: &Words<'_, N>, step: &Step) -> Row {
    Row {
        path: Name::new(&step.path),
        kind: kind(&step.node),
        mode: format!("{:04o}", step.node.mode),
        uid: step.node.uid,
        gid: step.node.gid,
        allowed: match step.answer {
            Answer::Allowed(_) => Some(true),
            Answer::Denied(_) => Some(false),
            Answer::Unsure(_) => None,
        },
        text: words.step(step),
    }
}
