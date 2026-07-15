use crate::event::Event;
use crate::rules::rule::{Rule, Severity};
use chrono::{DateTime, Utc};
use colored::*;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub seq: usize,
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub mitre_tactic: String,
    pub mitre_technique: String,
    pub mitre_technique_name: String,
    pub summary: String,
    pub event_ids: Vec<String>,
}

impl Alert {
    pub fn from_single_event(rule: &Rule, event: &Event, seq: usize) -> Self {
        let mut parts = vec![format!("source={}", event.source)];
        if let Some(u) = &event.user {
            parts.push(format!("user={u}"));
        }
        if let Some(ip) = &event.src_ip {
            parts.push(format!("src_ip={ip}"));
        }
        if let Some(cmd) = &event.command {
            parts.push(format!("command=\"{cmd}\""));
        }
        Alert {
            seq,
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: event.timestamp,
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            severity: rule.severity,
            mitre_tactic: rule.mitre.tactic.clone(),
            mitre_technique: rule.mitre.technique.clone(),
            mitre_technique_name: rule.mitre.technique_name.clone(),
            summary: format!("{} ({})", rule.name, parts.join(", ")),
            event_ids: vec![event.id.clone()],
        }
    }

    pub fn from_correlation(
        rule: &Rule,
        latest_event: &Event,
        group_key: &str,
        count: usize,
        window_seconds: i64,
        event_ids: Vec<String>,
        seq: usize,
    ) -> Self {
        let summary = format!(
            "{}: {} matching events for '{}' within {}s",
            rule.name, count, group_key, window_seconds
        );
        Alert {
            seq,
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: latest_event.timestamp,
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            severity: rule.severity,
            mitre_tactic: rule.mitre.tactic.clone(),
            mitre_technique: rule.mitre.technique.clone(),
            mitre_technique_name: rule.mitre.technique_name.clone(),
            summary,
            event_ids,
        }
    }

    pub fn print_console(&self) {
        let sev_str = self.severity.to_string();
        let sev_colored = match self.severity {
            Severity::Low => sev_str.blue(),
            Severity::Medium => sev_str.yellow(),
            Severity::High => sev_str.truecolor(255, 140, 0),
            Severity::Critical => sev_str.red().bold(),
        };
        println!(
            "[{}] {:<8} {} {}",
            self.timestamp.format("%Y-%m-%d %H:%M:%S"),
            sev_colored,
            format!("{}/{}", self.mitre_technique, self.mitre_tactic).dimmed(),
            self.summary.bold()
        );
    }

    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}
