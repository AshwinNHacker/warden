use crate::alert::Alert;
use crate::event::Event;
use crate::parsers::parse_line;
use crate::rules::engine::Engine;
use crate::store::Store;
use anyhow::{Context, Result};
use chrono::Utc;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

/// Tails `path` for new lines, forever, feeding each parsed event through
/// the rule engine as it arrives.
///
/// Deliberately polling-based (stat the file every `interval`) rather than
/// inotify-based: inotify is unavailable or heavily restricted inside many
/// containers/sandboxes and behaves inconsistently across network
/// filesystems, whereas polling a file's length is portable everywhere at
/// the cost of a small, bounded detection latency. That tradeoff also gives
/// us log-truncation detection for free — a shrinking file size between
/// polls is itself a strong indicator of an attacker clearing logs
/// (MITRE T1070.002), which a pure inotify watch wouldn't surface as
/// naturally.
pub fn run(path: &Path, engine: &mut Engine, store: &Store, json: bool, interval: Duration) -> Result<()> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut pos = file.seek(SeekFrom::End(0))?;

    println!(
        "watching {} ({} rules loaded) — Ctrl+C to stop",
        path.display(),
        engine.rule_count()
    );

    loop {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("stat-ing {}", path.display()))?;
        let len = metadata.len();

        if len < pos {
            // File shrank since we last read it: truncated, rotated, or
            // cleared out from under us. Emit a synthetic tamper event.
            let ev = Event::new("watcher", "log_truncated", Utc::now(), "")
                .with_field("path", path.display().to_string());
            handle_event(engine, store, &ev, json)?;
            file = File::open(path).with_context(|| format!("reopening {}", path.display()))?;
            pos = 0;
        }

        if len > pos {
            file.seek(SeekFrom::Start(pos))?;
            let reader = BufReader::new(&mut file);
            for line in reader.lines() {
                let line = line?;
                if let Some(ev) = parse_line(&line) {
                    handle_event(engine, store, &ev, json)?;
                }
            }
            pos = file.stream_position()?;
        }

        std::thread::sleep(interval);
    }
}

fn handle_event(engine: &mut Engine, store: &Store, ev: &Event, json: bool) -> Result<()> {
    store.insert_event(ev)?;
    let alerts: Vec<Alert> = engine.evaluate(ev);
    for alert in &alerts {
        store.insert_alert(alert)?;
        emit(alert, json);
    }
    Ok(())
}

fn emit(alert: &Alert, json: bool) {
    if json {
        println!("{}", alert.to_json_line());
    } else {
        alert.print_console();
    }
}
