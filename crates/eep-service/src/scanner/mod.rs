//! On-download file watcher, signature/hash scan engine, and quarantine vault.

pub mod archive;
pub mod engine;
pub mod fanotify;
pub mod quarantine;
pub mod watcher;
pub mod yara;
