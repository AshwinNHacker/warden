mod alert;
mod cli;
mod event;
mod parsers;
mod rules;
mod store;
mod watch;

use anyhow::{Context, Result};
use clap::Parser;
use cli::{Cli, Command, RulesAction};
use colored::*;
use rules::engine::Engine;
use std::io::{BufRead, BufReader};
use std::time::Duration;
use store::Store;

fn main() -> Result<()> {
    // Rust ignores SIGPIPE by default, which turns `warden ... | head` into
    // a panic on write instead of a quiet, expected early exit. Restore the
    // normal Unix behavior before doing anything else.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let cli = Cli::parse();

    match cli.command {
        Command::Analyze {
            file,
            rules_dir,
            db,
            json,
        } => analyze(&file, &rules_dir, &db, json),
        Command::Watch {
            file,
            rules_dir,
            db,
            json,
            interval_ms,
        } => {
            let mut engine = Engine::load(&rules_dir)
                .with_context(|| format!("loading rules from {}", rules_dir.display()))?;
            let store = Store::open(&db)?;
            watch::run(&file, &mut engine, &store, json, Duration::from_millis(interval_ms))
        }
        Command::Rules { action } => match action {
            RulesAction::List { rules_dir } => list_rules(&rules_dir),
        },
        Command::Stats { db } => print_stats(&db),
    }
}

fn analyze(file: &std::path::Path, rules_dir: &std::path::Path, db: &std::path::Path, json: bool) -> Result<()> {
    let mut engine = Engine::load(rules_dir)
        .with_context(|| format!("loading rules from {}", rules_dir.display()))?;
    let store = Store::open(db)?;

    let f = std::fs::File::open(file).with_context(|| format!("opening {}", file.display()))?;
    let reader = BufReader::new(f);

    let mut lines_total = 0usize;
    let mut lines_parsed = 0usize;
    let mut alerts_total = 0usize;

    if !json {
        println!(
            "{} rules loaded from {} — analyzing {}\n",
            engine.rule_count(),
            rules_dir.display(),
            file.display()
        );
    }

    for line in reader.lines() {
        let line = line?;
        lines_total += 1;
        if let Some(ev) = parsers::parse_line(&line) {
            lines_parsed += 1;
            store.insert_event(&ev)?;
            let alerts = engine.evaluate(&ev);
            for alert in &alerts {
                store.insert_alert(alert)?;
                alerts_total += 1;
                if json {
                    println!("{}", alert.to_json_line());
                } else {
                    alert.print_console();
                }
            }
        }
    }

    if !json {
        println!(
            "\n{} {} lines read, {} parsed into events, {} alerts fired. DB: {}",
            "done —".dimmed(),
            lines_total,
            lines_parsed,
            alerts_total,
            db.display()
        );
    }

    Ok(())
}

fn list_rules(rules_dir: &std::path::Path) -> Result<()> {
    let engine = Engine::load(rules_dir)?;
    println!("{} rules in {}:\n", engine.rule_count(), rules_dir.display());
    for rule in engine.rules() {
        let corr = match &rule.correlate {
            Some(c) => format!(" [correlated: {}+ per {}s, grouped by {}]", c.threshold, c.window_seconds, c.group_by),
            None => String::new(),
        };
        println!(
            "  {:<24} {:<9} {} — {}{}",
            rule.id.bold(),
            rule.severity.to_string(),
            format!("{}/{}", rule.mitre.technique, rule.mitre.tactic).dimmed(),
            rule.name,
            corr.dimmed()
        );
    }
    Ok(())
}

fn print_stats(db: &std::path::Path) -> Result<()> {
    let store = Store::open(db)?;
    let events = store.event_count()?;
    let alerts = store.alert_count()?;
    println!("events: {events}   alerts: {alerts}\n");

    let by_sev = store.alerts_by_severity()?;
    if !by_sev.is_empty() {
        println!("{}", "alerts by severity".bold());
        print_bars(&by_sev);
        println!();
    }

    let by_rule = store.alerts_by_rule()?;
    if !by_rule.is_empty() {
        println!("{}", "alerts by rule".bold());
        print_bars(&by_rule);
        println!();
    }

    let top_ips = store.top_src_ips(5)?;
    if !top_ips.is_empty() {
        println!("{}", "top source IPs (by event count)".bold());
        print_bars(&top_ips);
    }

    Ok(())
}

fn print_bars(rows: &[(String, i64)]) {
    let max = rows.iter().map(|(_, c)| *c).max().unwrap_or(1).max(1);
    let max_label = rows.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    for (label, count) in rows {
        let bar_len = ((*count as f64 / max as f64) * 30.0).round() as usize;
        let bar = "#".repeat(bar_len.max(1));
        println!("  {:<width$}  {:<4} {}", label, count, bar.cyan(), width = max_label);
    }
}
