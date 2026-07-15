use super::syslog_header::parse_syslog_header;
use crate::event::Event;
use lazy_static::lazy_static;
use regex::Regex;

lazy_static! {
    static ref FAILED_PW: Regex = Regex::new(
        r"^Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
    ).unwrap();
    static ref INVALID_USER: Regex = Regex::new(
        r"^Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
    ).unwrap();
    static ref ACCEPTED: Regex = Regex::new(
        r"^Accepted (password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
    ).unwrap();
    static ref DISCONNECT_ABUSE: Regex = Regex::new(
        r"^Disconnecting.*(too many authentication failures|Too many authentication failures) for (?P<user>\S+)"
    ).unwrap();
}

/// Parses OpenSSH daemon log lines (auth.log / secure) for authentication
/// events. Handles both password and public-key auth, and the "invalid
/// user" variant OpenSSH emits for usernames that don't exist on the box.
pub fn parse(line: &str) -> Option<Event> {
    let (ts, host, prog, msg) = parse_syslog_header(line)?;
    if prog != "sshd" {
        return None;
    }

    if let Some(c) = FAILED_PW.captures(&msg) {
        return Some(
            Event::new("sshd", "auth_failure", ts, line)
                .with_host(host)
                .with_user(&c["user"])
                .with_src_ip(&c["ip"]),
        );
    }
    if let Some(c) = INVALID_USER.captures(&msg) {
        return Some(
            Event::new("sshd", "auth_failure", ts, line)
                .with_host(host)
                .with_user(&c["user"])
                .with_src_ip(&c["ip"])
                .with_field("reason", "invalid_user"),
        );
    }
    if let Some(c) = ACCEPTED.captures(&msg) {
        return Some(
            Event::new("sshd", "auth_success", ts, line)
                .with_host(host)
                .with_user(&c["user"])
                .with_src_ip(&c["ip"]),
        );
    }
    if let Some(c) = DISCONNECT_ABUSE.captures(&msg) {
        return Some(
            Event::new("sshd", "auth_abuse_disconnect", ts, line)
                .with_host(host)
                .with_user(&c["user"]),
        );
    }
    None
}
