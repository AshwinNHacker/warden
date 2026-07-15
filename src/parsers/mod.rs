pub mod auditd;
pub mod sshd;
pub mod sudo;
pub mod syslog_header;
pub mod useradd;

use crate::event::Event;

/// Tries every known parser against a raw log line and returns the first
/// match. Order matters only in that it's a cheap way to short-circuit;
/// the underlying formats don't overlap so there's no real ambiguity.
pub fn parse_line(line: &str) -> Option<Event> {
    let line = line.trim_end();
    if line.is_empty() {
        return None;
    }
    auditd::parse(line)
        .or_else(|| sshd::parse(line))
        .or_else(|| sudo::parse(line))
        .or_else(|| useradd::parse(line))
}
