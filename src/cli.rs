use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "warden",
    version,
    about = "Warden — a Rust log analysis & threat detection engine (SIEM-lite) for Linux",
    long_about = "Warden ingests Linux log sources (sshd, sudo, useradd/usermod, normalized \
auditd exec records), normalizes them into a common event model, and evaluates them against \
YAML detection rules mapped to MITRE ATT&CK. Supports one-shot batch analysis of a log file \
and continuous live watching."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run all rules once over an existing log file and exit.
    Analyze {
        /// Path to the log file to analyze.
        file: PathBuf,
        /// Directory containing *.yaml detection rules.
        #[arg(long, default_value = "rules")]
        rules_dir: PathBuf,
        /// SQLite database file to persist events + alerts into.
        #[arg(long, default_value = "warden.db")]
        db: PathBuf,
        /// Emit alerts as JSON lines instead of colored console output.
        #[arg(long)]
        json: bool,
    },
    /// Continuously tail a log file, alerting on new events as they arrive.
    Watch {
        /// Path to the log file to tail.
        file: PathBuf,
        #[arg(long, default_value = "rules")]
        rules_dir: PathBuf,
        #[arg(long, default_value = "warden.db")]
        db: PathBuf,
        #[arg(long)]
        json: bool,
        /// Poll interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
    },
    /// Rule management.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Summarize alerts and events stored in the database.
    Stats {
        #[arg(long, default_value = "warden.db")]
        db: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum RulesAction {
    /// List every loaded detection rule and its MITRE ATT&CK mapping.
    List {
        #[arg(long, default_value = "rules")]
        rules_dir: PathBuf,
    },
}
