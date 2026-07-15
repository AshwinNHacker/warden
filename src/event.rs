use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A normalized event produced by a parser from a single (or logical) log line.
/// Every parser in `parsers/` converts source-specific log formats into this
/// common shape so the rule engine never has to know about raw log syntax.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    /// Where the event came from: "sshd", "sudo", "useradd", "auditd", "generic"
    pub source: String,
    /// Normalized event type: "auth_failure", "auth_success", "exec",
    /// "account_created", "log_truncated", "unknown"
    pub event_type: String,
    pub host: Option<String>,
    pub user: Option<String>,
    pub src_ip: Option<String>,
    pub command: Option<String>,
    pub raw: String,
    /// Anything parser-specific that doesn't deserve its own field.
    #[serde(default)]
    pub fields: HashMap<String, String>,
}

impl Event {
    pub fn new(source: &str, event_type: &str, timestamp: DateTime<Utc>, raw: &str) -> Self {
        Event {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp,
            source: source.to_string(),
            event_type: event_type.to_string(),
            host: None,
            user: None,
            src_ip: None,
            command: None,
            raw: raw.to_string(),
            fields: HashMap::new(),
        }
    }

    pub fn with_user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    pub fn with_src_ip(mut self, ip: impl Into<String>) -> Self {
        self.src_ip = Some(ip.into());
        self
    }

    pub fn with_command(mut self, cmd: impl Into<String>) -> Self {
        self.command = Some(cmd.into());
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn with_field(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.fields.insert(key.into(), val.into());
        self
    }
}
