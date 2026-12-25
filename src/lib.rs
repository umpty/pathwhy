#![deny(unsafe_code)]

//! Explains why a user or process can or cannot use a path.
//!
//! [`judge::judge`] walks a path the way the kernel does and applies [`rules`] to
//! the files it is shown by a [`judge::World`]. [`system::System`] is the real
//! one. [`fix::remedies`] finds the smallest change that would lift what refuses.
//! Only [`cli`] prints, and nothing here changes a file.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("pathwhy supports Linux and macOS");

pub mod account;
pub mod acl;
pub mod cli;
pub mod explain;
pub mod fix;
pub mod judge;
pub mod node;
pub mod perm;
mod quote;
mod report;
pub mod rule;
pub mod rules;
#[cfg(test)]
mod sample;
pub mod script;
pub mod subject;
pub mod system;
mod words;

pub use words::Names;
