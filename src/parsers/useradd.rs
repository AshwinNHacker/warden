use super::syslog_header::parse_syslog_header;
use crate::event::Event;
use lazy_static::lazy_static;
use regex::Regex;

lazy_static! {
    // new user: name=hacker, UID=1001, GID=1001, home=/home/hacker, shell=/bin/bash
    static ref NEW_USER: Regex = Regex::new(r"^new user: name=(?P<name>[^,]+),").unwrap();
    // add 'bob' to group 'sudo'
    static ref GROUP_ADD: Regex =
        Regex::new(r"^add '(?P<name>[^']+)' to group '(?P<group>[^']+)'").unwrap();
}

/// Parses `useradd`/`usermod` account-management log lines. Attackers who
/// gain a foothold frequently create a persistence account or add
/// themselves to an admin group, so these lines are high-value signal.
pub fn parse(line: &str) -> Option<Event> {
    let (ts, host, prog, msg) = parse_syslog_header(line)?;

    if prog == "useradd" {
        if let Some(c) = NEW_USER.captures(&msg) {
            return Some(
                Event::new("useradd", "account_created", ts, line)
                    .with_host(host)
                    .with_user(&c["name"]),
            );
        }
    }

    if prog == "usermod" {
        if let Some(c) = GROUP_ADD.captures(&msg) {
            // The target group is also mirrored into `command` so rules can
            // filter on it via the same `command_regex` mechanism used
            // elsewhere, rather than inventing a separate matcher just for
            // this one field.
            return Some(
                Event::new("usermod", "account_modified", ts, line)
                    .with_host(host)
                    .with_user(&c["name"])
                    .with_command(&c["group"])
                    .with_field("group", &c["group"]),
            );
        }
    }

    None
}
