use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Mitre {
    pub tactic: String,
    pub technique: String,
    pub technique_name: String,
}

/// The static conditions an event must satisfy to be considered for this
/// rule. `command_regex` / `user_regex` are compiled once at load time by
/// the engine (see `engine::CompiledRule`) rather than on every event.
#[derive(Debug, Clone, Deserialize)]
pub struct MatchCriteria {
    pub source: Option<String>,
    pub event_type: Option<String>,
    #[serde(default)]
    pub command_regex: Option<String>,
    #[serde(default)]
    pub user_regex: Option<String>,
}

/// If present, this rule doesn't fire on a single event — it counts
/// matching events grouped by some event field within a sliding time
/// window, and only fires once the count reaches `threshold`.
#[derive(Debug, Clone, Deserialize)]
pub struct Correlate {
    /// One of: "src_ip", "user", "host"
    pub group_by: String,
    pub window_seconds: i64,
    pub threshold: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    pub mitre: Mitre,
    #[serde(rename = "match")]
    pub match_: MatchCriteria,
    #[serde(default)]
    pub correlate: Option<Correlate>,
}
