use super::syslog_header::parse_syslog_header;
use crate::event::Event;
use lazy_static::lazy_static;
use regex::Regex;

lazy_static! {
    // bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/visudo
    static ref SUDO_CMD: Regex = Regex::new(
        r"^(?P<user>\S+)\s*:.*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"
    ).unwrap();

    // bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/su
    static ref SUDO_FAIL: Regex = Regex::new(
        r"^(?P<user>\S+)\s*:\s*\d+\s+incorrect password attempts?"
    ).unwrap();
}

/// Parses `sudo` audit lines. Every successful `sudo` invocation is logged
/// by the sudo plugin with the invoking user, the user it escalated to,
/// and the full command line — which is exactly what we need to spot
/// privilege-escalation abuse.
pub fn parse(line: &str) -> Option<Event> {
    let (ts, host, prog, msg) = parse_syslog_header(line)?;
    if prog != "sudo" {
        return None;
    }

    if let Some(c) = SUDO_CMD.captures(&msg) {
        return Some(
            Event::new("sudo", "exec", ts, line)
                .with_host(host)
                .with_user(&c["user"])
                .with_command(&c["cmd"])
                .with_field("target_user", &c["target"]),
        );
    }
    if let Some(c) = SUDO_FAIL.captures(&msg) {
        return Some(
            Event::new("sudo", "auth_failure", ts, line)
                .with_host(host)
                .with_user(&c["user"]),
        );
    }
    None
}
