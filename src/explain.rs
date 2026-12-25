//! Puts a judgement together with what would change it.

use crate::fix::{Advice, Remedy, remedies};
use crate::judge::{Judgement, Question, Verdict, World, judge};
use crate::subject::{Origin, Subject};
use crate::system::Surroundings;

/// Judges one path and finds the remedies. `account` gives the groups that the
/// account of the subject is in now.
pub fn explain(
    world: &impl World,
    subject: &Subject,
    question: Question<'_>,
    surroundings: &Surroundings,
    account: impl FnOnce() -> Vec<u32>,
) -> (Judgement, Vec<Remedy>) {
    let mut judgement = judge(world, subject, question, &surroundings.doubts);
    let remedies = if judgement.verdict() == Verdict::Denied {
        match joined_later(world, subject, question, account) {
            Some(advice) => vec![Remedy::Advice(advice)],
            None => remedies(
                &judgement,
                subject,
                world.platform(),
                world.root().is_some(),
            ),
        }
    } else {
        judgement.notes.extend(surroundings.notes.iter().cloned());
        Vec::new()
    };
    (judgement, remedies)
}

/// A process keeps the groups it started with. When its account has joined one
/// since then that allows the access, nothing has to be opened.
fn joined_later(
    world: &impl World,
    subject: &Subject,
    question: Question<'_>,
    account: impl FnOnce() -> Vec<u32>,
) -> Option<Advice> {
    if subject.origin == Origin::Account {
        return None;
    }
    let mut groups = account();
    groups.retain(|group| !subject.is_in(*group));
    let suffices = |more: &[u32]| {
        let mut renewed = subject.clone();
        renewed.groups.extend_from_slice(more);
        // The kernel would answer for the groups of today.
        renewed.origin = Origin::Account;
        judge(world, &renewed, question, &[]).verdict() != Verdict::Denied
    };
    if groups.is_empty() || !suffices(&groups) {
        return None;
    }
    let mut kept = groups.clone();
    for group in groups {
        let fewer: Vec<u32> = kept
            .iter()
            .copied()
            .filter(|other| *other != group)
            .collect();
        if suffices(&fewer) {
            kept = fewer;
        }
    }
    (!kept.is_empty()).then_some(Advice::NewSession { groups: kept })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use crate::judge::{Action, Note};
    use crate::sample::{ANN, BOB, DEV, LINUX, Machine, OPS, user};

    fn machine() -> Machine {
        let mut machine = Machine::new(LINUX);
        machine.directory("/srv/dev", 0o750, ANN, DEV);
        machine.file("/srv/dev/f", 0o640, ANN, OPS);
        machine
    }

    fn read(path: &str) -> Question<'_> {
        Question {
            action: Action::Read,
            path: Path::new(path),
            given: Path::new(path),
        }
    }

    fn ask(origin: Origin, account: &[u32]) -> Vec<Remedy> {
        let subject = Subject {
            origin,
            ..user(BOB, &[BOB])
        };
        let question = read("/srv/dev/f");
        let around = Surroundings::default();
        let account = || account.to_vec();
        explain(&machine(), &subject, question, &around, account).1
    }

    #[test]
    fn a_group_joined_later_only_takes_a_new_session() {
        let expected = Remedy::Advice(Advice::NewSession {
            groups: vec![DEV, OPS],
        });
        for origin in [Origin::Caller, Origin::Process(812)] {
            assert_eq!(
                ask(origin, &[BOB, 77, DEV, OPS]),
                std::slice::from_ref(&expected)
            );
        }
    }

    #[test]
    fn a_group_that_is_not_enough_is_not_mentioned() {
        for (origin, account) in [
            (Origin::Caller, &[BOB, DEV][..]),
            (Origin::Caller, &[BOB]),
            (Origin::Account, &[BOB, DEV, OPS]),
        ] {
            let remedies = ask(origin, account);
            assert!(
                matches!(remedies[..], [Remedy::Change(_), ..]),
                "{remedies:?}"
            );
        }
    }

    #[test]
    fn notes_about_the_system_come_with_an_answer_that_is_not_no() {
        let surroundings = Surroundings {
            notes: vec![Note::Profiles],
            ..Surroundings::default()
        };
        for (path, expected) in [("/srv", 1), ("/srv/dev/f", 0)] {
            let (judgement, _) = explain(
                &machine(),
                &user(BOB, &[]),
                read(path),
                &surroundings,
                Vec::new,
            );
            assert_eq!(judgement.notes.len(), expected, "{path}");
        }
    }
}
