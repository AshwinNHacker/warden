use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use lazy_static::lazy_static;
use regex::Regex;

lazy_static! {
    /// Classic RFC3164-ish syslog header:
    /// "Jan 15 10:23:45 hostname sshd[1234]: message..."
    static ref SYSLOG_HEADER: Regex = Regex::new(
        r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<prog>[^:\[\s]+)(\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
    ).unwrap();
}

/// Parses a standard syslog-style header off the front of a line.
/// Syslog traditionally omits the year, so we assume the current year;
/// this is the same assumption most log shippers (rsyslog, syslog-ng) make
/// unless the source explicitly provides RFC3339 timestamps.
pub fn parse_syslog_header(line: &str) -> Option<(DateTime<Utc>, String, String, String)> {
    let caps = SYSLOG_HEADER.captures(line)?;
    let mon = &caps["mon"];
    let day: u32 = caps["day"].parse().ok()?;
    let time = &caps["time"];
    let host = caps["host"].to_string();
    let prog = caps["prog"].to_string();
    let msg = caps["msg"].to_string();

    let month = month_num(mon)?;
    let year = Utc::now().year();
    let time_parts: Vec<&str> = time.split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let (h, m, s): (u32, u32, u32) = (
        time_parts[0].parse().ok()?,
        time_parts[1].parse().ok()?,
        time_parts[2].parse().ok()?,
    );
    let naive_date = NaiveDate::from_ymd_opt(year, month, day)?;
    let naive_dt = naive_date.and_hms_opt(h, m, s)?;
    let dt = Utc.from_utc_datetime(&naive_dt);
    Some((dt, host, prog, msg))
}

fn month_num(mon: &str) -> Option<u32> {
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    months.iter().position(|m| *m == mon).map(|p| p as u32 + 1)
}
