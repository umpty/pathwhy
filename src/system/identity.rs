//! Asks something with the identity of somebody else.

use rustix::process::{Gid, Uid};
use rustix::thread;

use crate::subject::{Capabilities, Reach, Subject};

/// Runs `ask` in a thread that takes the identity of the subject, which only root
/// can. Nothing when it cannot be taken in full.
///
/// Linux keeps an identity per thread, so nothing else changes, and the thread ends
/// with the answer.
pub(crate) fn ask_as<T: Send>(
    subject: &Subject,
    ask: impl FnOnce() -> Option<T> + Send,
) -> Option<T> {
    if subject.reach != Reach::Everybody && subject.capabilities != Capabilities::NONE {
        return None;
    }
    std::thread::scope(|scope| {
        let asking = std::thread::Builder::new().spawn_scoped(scope, || {
            become_subject(subject).ok()?;
            ask()
        });
        asking.ok()?.join().ok()?
    })
}

fn become_subject(subject: &Subject) -> rustix::io::Result<()> {
    let groups: Vec<Gid> = subject
        .groups
        .iter()
        .map(|gid| Gid::from_raw(*gid))
        .collect();
    let group = groups.first().copied().unwrap_or(Gid::ROOT);
    let user = Uid::from_raw(subject.uid);
    let own = thread::capabilities(None)?;
    let wanted =
        own.permitted & thread::CapabilitySet::from_bits_retain(subject.capabilities.bits());
    thread::set_thread_groups(&groups)?;
    thread::set_thread_res_gid(group, group, group)?;
    // Without this a user other than root loses them with the change.
    thread::set_keep_capabilities(true)?;
    thread::set_thread_res_uid(user, user, user)?;
    thread::set_capabilities(
        None,
        thread::CapabilitySets {
            effective: wanted,
            permitted: wanted,
            inheritable: thread::CapabilitySet::empty(),
        },
    )
}
