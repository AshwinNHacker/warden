use super::rule::{Correlate, MatchCriteria, Rule};
use crate::alert::Alert;
use crate::event::Event;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use std::collections::{HashMap, VecDeque};
use std::path::Path;

/// A rule with its optional regexes pre-compiled, so hot-path evaluation
/// never pays for regex compilation.
struct CompiledRule {
    rule: Rule,
    command_re: Option<Regex>,
    user_re: Option<Regex>,
}

/// Sliding-window bookkeeping for one (rule, group_key) pair used by
/// correlated rules (e.g. "5 failed logins from the same IP in 60s").
type Window = VecDeque<(DateTime<Utc>, String)>;

pub struct Engine {
    rules: Vec<CompiledRule>,
    windows: HashMap<(String, String), Window>,
    // Monotonically increasing counter used purely to give alerts a stable
    // ordering / short human-friendly sequence number.
    fired_count: usize,
}

impl Engine {
    /// Loads every `*.yaml` / `*.yml` file in `rules_dir` as a detection
    /// rule. Returns an error listing the offending file if any rule fails
    /// to parse, so a typo doesn't silently disable detection.
    pub fn load(rules_dir: &Path) -> Result<Self> {
        let mut rules = Vec::new();
        let entries = std::fs::read_dir(rules_dir)
            .with_context(|| format!("reading rules directory {}", rules_dir.display()))?;

        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext != "yaml" && ext != "yml" {
                continue;
            }
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading rule file {}", path.display()))?;
            let rule: Rule = serde_yaml::from_str(&text)
                .with_context(|| format!("parsing rule file {}", path.display()))?;

            let command_re = rule
                .match_
                .command_regex
                .as_ref()
                .map(|p| Regex::new(p))
                .transpose()
                .with_context(|| format!("compiling command_regex in {}", path.display()))?;
            let user_re = rule
                .match_
                .user_regex
                .as_ref()
                .map(|p| Regex::new(p))
                .transpose()
                .with_context(|| format!("compiling user_regex in {}", path.display()))?;

            rules.push(CompiledRule {
                rule,
                command_re,
                user_re,
            });
        }

        rules.sort_by(|a, b| a.rule.id.cmp(&b.rule.id));

        Ok(Engine {
            rules,
            windows: HashMap::new(),
            fired_count: 0,
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().map(|c| &c.rule)
    }

    /// Feeds one event through every loaded rule, returning zero or more
    /// alerts. Immediate rules can fire at most once per event; correlated
    /// rules fire once per time the threshold is crossed.
    pub fn evaluate(&mut self, event: &Event) -> Vec<Alert> {
        let mut alerts = Vec::new();

        for compiled in &self.rules {
            if !matches_criteria(event, &compiled.rule.match_, &compiled.command_re, &compiled.user_re) {
                continue;
            }

            match &compiled.rule.correlate {
                None => {
                    self.fired_count += 1;
                    alerts.push(Alert::from_single_event(&compiled.rule, event, self.fired_count));
                }
                Some(corr) => {
                    if let Some(alert) = correlate(
                        &mut self.windows,
                        &mut self.fired_count,
                        &compiled.rule,
                        corr,
                        event,
                    ) {
                        alerts.push(alert);
                    }
                }
            }
        }

        alerts
    }
}

/// Free function (rather than a method) so its `&mut` access to `windows`
/// and `fired_count` is a disjoint field borrow from the `&self.rules`
/// iterator the caller is holding — a method taking `&mut self` couldn't
/// be called there without the borrow checker seeing a conflict.
fn correlate(
    windows: &mut HashMap<(String, String), Window>,
    fired_count: &mut usize,
    rule: &Rule,
    corr: &Correlate,
    event: &Event,
) -> Option<Alert> {
    let group_key = extract_group_key(event, &corr.group_by)?;
    let key = (rule.id.clone(), group_key.clone());
    let window = windows.entry(key).or_insert_with(VecDeque::new);

    window.push_back((event.timestamp, event.id.clone()));

    // Drop anything that's aged out of the correlation window.
    let cutoff = event.timestamp
        - chrono::Duration::try_seconds(corr.window_seconds).unwrap_or_default();
    while let Some((ts, _)) = window.front() {
        if *ts < cutoff {
            window.pop_front();
        } else {
            break;
        }
    }

    if window.len() as u32 >= corr.threshold {
        let event_ids: Vec<String> = window.iter().map(|(_, id)| id.clone()).collect();
        *fired_count += 1;
        let alert = Alert::from_correlation(
            rule,
            event,
            &group_key,
            window.len(),
            corr.window_seconds,
            event_ids,
            *fired_count,
        );
        // Reset so we don't fire again on every subsequent event until a
        // fresh burst crosses the threshold again.
        window.clear();
        return Some(alert);
    }

    None
}

fn matches_criteria(
    event: &Event,
    m: &MatchCriteria,
    command_re: &Option<Regex>,
    user_re: &Option<Regex>,
) -> bool {
    if let Some(src) = &m.source {
        if &event.source != src {
            return false;
        }
    }
    if let Some(et) = &m.event_type {
        if &event.event_type != et {
            return false;
        }
    }
    if let Some(re) = command_re {
        match &event.command {
            Some(cmd) if re.is_match(cmd) => {}
            _ => return false,
        }
    }
    if let Some(re) = user_re {
        match &event.user {
            Some(user) if re.is_match(user) => {}
            _ => return false,
        }
    }
    true
}

fn extract_group_key(event: &Event, group_by: &str) -> Option<String> {
    match group_by {
        "src_ip" => event.src_ip.clone(),
        "user" => event.user.clone(),
        "host" => event.host.clone(),
        other => event.fields.get(other).cloned(),
    }
}
