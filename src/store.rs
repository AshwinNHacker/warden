use crate::alert::Alert;
use crate::event::Event;
use anyhow::Result;
use rusqlite::{params, Connection};
use std::path::Path;

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS events (
                id          TEXT PRIMARY KEY,
                timestamp   TEXT NOT NULL,
                source      TEXT NOT NULL,
                event_type  TEXT NOT NULL,
                user        TEXT,
                src_ip      TEXT,
                command     TEXT,
                raw         TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);

            CREATE TABLE IF NOT EXISTS alerts (
                id                  TEXT PRIMARY KEY,
                seq                 INTEGER NOT NULL,
                timestamp           TEXT NOT NULL,
                rule_id             TEXT NOT NULL,
                rule_name           TEXT NOT NULL,
                severity            TEXT NOT NULL,
                mitre_tactic        TEXT NOT NULL,
                mitre_technique     TEXT NOT NULL,
                mitre_technique_name TEXT NOT NULL,
                summary             TEXT NOT NULL,
                event_ids           TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
            "#,
        )?;
        Ok(Store { conn })
    }

    pub fn insert_event(&self, e: &Event) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO events (id, timestamp, source, event_type, user, src_ip, command, raw)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                e.id,
                e.timestamp.to_rfc3339(),
                e.source,
                e.event_type,
                e.user,
                e.src_ip,
                e.command,
                e.raw,
            ],
        )?;
        Ok(())
    }

    pub fn insert_alert(&self, a: &Alert) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO alerts (id, seq, timestamp, rule_id, rule_name, severity,
                mitre_tactic, mitre_technique, mitre_technique_name, summary, event_ids)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                a.id,
                a.seq as i64,
                a.timestamp.to_rfc3339(),
                a.rule_id,
                a.rule_name,
                a.severity.to_string(),
                a.mitre_tactic,
                a.mitre_technique,
                a.mitre_technique_name,
                a.summary,
                serde_json::to_string(&a.event_ids).unwrap_or_default(),
            ],
        )?;
        Ok(())
    }

    pub fn event_count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?)
    }

    pub fn alert_count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?)
    }

    /// Returns (severity, count) pairs for the `stats` command's bar chart.
    pub fn alerts_by_severity(&self) -> Result<Vec<(String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT severity, COUNT(*) FROM alerts GROUP BY severity ORDER BY COUNT(*) DESC")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Returns (rule_name, count) pairs for the `stats` command.
    pub fn alerts_by_rule(&self) -> Result<Vec<(String, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT rule_name, COUNT(*) FROM alerts GROUP BY rule_name ORDER BY COUNT(*) DESC",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn top_src_ips(&self, limit: i64) -> Result<Vec<(String, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT src_ip, COUNT(*) FROM events WHERE src_ip IS NOT NULL
             GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
