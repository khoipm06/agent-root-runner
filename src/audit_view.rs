use serde_json::Value;
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub seq: usize,
    pub record_key: String,
    pub raw: String,
    pub parsed: Option<Value>,
    pub time_short: String,
    pub event_type: String,
    pub status_badge: String,
    pub uid_pid: String,
    pub command: String,
    pub severity: Severity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Success,
    Danger,
    Warning,
    Info,
    Neutral,
}

pub fn parse_entries(lines: Vec<String>) -> Vec<AuditEntry> {
    // Assign record keys in chronological (oldest-first) order so prepending
    // newer records on reload preserves the identity of every older entry.
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut chronological: Vec<AuditEntry> = lines
        .into_iter()
        .map(|raw| {
            let occ = seen.entry(raw.clone()).or_insert(0);
            let key = format!("{raw}#{occ}");
            *occ += 1;
            let mut entry = parse_single_entry(raw);
            entry.record_key = key;
            entry
        })
        .collect();
    chronological.reverse();
    for (seq, entry) in chronological.iter_mut().enumerate() {
        entry.seq = seq;
    }
    chronological
}

pub fn parse_single_entry(raw: String) -> AuditEntry {
    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
        let ts = val["timestamp"].as_str().unwrap_or("").to_string();
        let time_short = if ts.chars().count() >= 19 {
            ts.chars().take(19).collect::<String>().replace('T', " ")
        } else {
            ts.clone()
        };
        let event_type = val["event_type"].as_str().unwrap_or("UNKNOWN").to_string();
        let uid = val["uid"]
            .as_u64()
            .map(|u| u.to_string())
            .unwrap_or_else(|| "-".into());
        let pid = val["pid"]
            .as_i64()
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into());
        let uid_pid = format!("{uid}/{pid}");
        let command = val["command"].as_str().unwrap_or("").to_string();
        let decision = val["decision"].as_str();
        let exit_code = val["exit_code"].as_i64();

        let status_badge = if let Some(code) = exit_code {
            format!("exit {code}")
        } else if let Some(dec) = decision {
            dec.to_string()
        } else if event_type == "ARM" {
            if val["forever"].as_bool() == Some(true) {
                "forever".into()
            } else if let Some(d) = val["duration_seconds"].as_u64() {
                format!("{d}s")
            } else {
                "-".into()
            }
        } else if event_type == "ARM_EXTEND" {
            let s = val["extension_seconds"].as_u64().unwrap_or(0);
            let q = val["extension_quota"].as_u64().unwrap_or(0);
            match (s > 0, q > 0) {
                (true, true) => format!("+{s}s, +{q}q"),
                (true, false) => format!("+{s}s"),
                (false, true) => format!("+{q} cmd"),
                _ => "extended".into(),
            }
        } else if event_type == "GUARDRAILS_UPDATED" {
            if val["danger_mode"].as_bool() == Some(true) {
                "DANGER (all off)".into()
            } else if let Some(arr) = val["disabled_categories"].as_array() {
                if arr.is_empty() {
                    "protected".into()
                } else {
                    format!("{} off", arr.len())
                }
            } else {
                "updated".into()
            }
        } else if let Some(r) = val["reason"].as_str() {
            r.to_string()
        } else {
            "-".into()
        };

        let severity = if event_type.contains("BLOCK")
            || event_type.contains("FAIL")
            || event_type.contains("REJECT")
            || decision == Some("BLOCKED")
            || decision == Some("DENIED")
            || exit_code.is_some_and(|c| c != 0)
            || (event_type == "GUARDRAILS_UPDATED" && val["danger_mode"].as_bool() == Some(true))
        {
            Severity::Danger
        } else if event_type == "EXEC_RESULT" && exit_code == Some(0)
            || decision == Some("ALLOWED")
            || (event_type == "GUARDRAILS_UPDATED"
                && val["danger_mode"].as_bool() != Some(true)
                && val["disabled_categories"]
                    .as_array()
                    .is_some_and(Vec::is_empty))
        {
            Severity::Success
        } else if event_type == "ARM"
            || event_type == "ARM_EXTEND"
            || event_type == "GUARDRAILS_UPDATED"
            || event_type == "EXEC_ABORTED"
        {
            Severity::Warning
        } else if matches!(
            event_type.as_str(),
            "DISARM"
                | "TIMEOUT_LOCK"
                | "QUOTA_LOCK"
                | "QUOTA_REFUND"
                | "DAEMON_START"
                | "DAEMON_STOP"
        ) {
            Severity::Info
        } else {
            Severity::Neutral
        };

        AuditEntry {
            seq: 0,
            record_key: raw.clone(),
            raw,
            parsed: Some(val),
            time_short,
            event_type,
            status_badge,
            uid_pid,
            command,
            severity,
        }
    } else {
        AuditEntry {
            seq: 0,
            record_key: raw.clone(),
            raw: raw.clone(),
            parsed: None,
            time_short: "-".into(),
            event_type: "RAW".into(),
            status_badge: "-".into(),
            uid_pid: "-".into(),
            command: raw,
            severity: Severity::Neutral,
        }
    }
}

pub fn format_raw_line(line: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(line) {
        let ts = val["timestamp"].as_str().unwrap_or("");
        let event = val["event_type"].as_str().unwrap_or("UNKNOWN");
        let cmd = val["command"].as_str().unwrap_or("");
        let exit_code = val["exit_code"].as_i64();
        let decision = val["decision"].as_str();

        let mut details = String::new();
        if !cmd.is_empty() {
            details.push_str(&format!(" cmd={cmd}"));
        }
        if let Some(dec) = decision {
            details.push_str(&format!(" decision={dec}"));
        }
        if let Some(code) = exit_code {
            details.push_str(&format!(" exit={code}"));
        }
        if val["danger_mode"].as_bool() == Some(true) {
            details.push_str(" danger_mode=true");
        }
        format!("[{ts}] {event}{details}")
    } else {
        line.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_entries_highlights_severity_and_reverses_order() {
        let lines = vec![
            r#"{"timestamp":"2026-11-11T05:00:00.000Z","event_type":"ARM","uid":0,"pid":10,"duration_seconds":900}"#.to_string(),
            r#"{"timestamp":"2026-11-11T05:01:00.000Z","event_type":"EXEC_RESULT","uid":1000,"pid":20,"command":"ls -la","exit_code":0}"#.to_string(),
            r#"{"timestamp":"2026-11-11T05:02:00.000Z","event_type":"GUARDRAIL_BLOCKED","uid":1000,"pid":30,"command":"rm -rf /","decision":"BLOCKED"}"#.to_string(),
        ];
        let entries = parse_entries(lines);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].event_type, "GUARDRAIL_BLOCKED");
        assert_eq!(entries[0].severity, Severity::Danger);
        assert_eq!(entries[1].event_type, "EXEC_RESULT");
        assert_eq!(entries[1].severity, Severity::Success);
        assert_eq!(entries[2].event_type, "ARM");
        assert_eq!(entries[2].severity, Severity::Warning);
    }

    #[test]
    fn format_raw_line_formats_json_and_preserves_unparsed() {
        let json_line = r#"{"timestamp":"2026-11-11T05:01:00Z","event_type":"EXEC_ALLOWED","command":"id","decision":"ALLOWED","exit_code":0}"#;
        assert_eq!(
            format_raw_line(json_line),
            "[2026-11-11T05:01:00Z] EXEC_ALLOWED cmd=id decision=ALLOWED exit=0"
        );
        assert_eq!(format_raw_line("plain text"), "plain text");
        let non_ascii_ts = parse_single_entry(
            r#"{"timestamp":"2026-12-06T10:00:0éZ","event_type":"ARM"}"#.to_string(),
        );
        assert_eq!(non_ascii_ts.time_short, "2026-12-06 10:00:0é");
    }
}
