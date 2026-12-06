use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap},
};
use serde_json::Map;
use std::{
    io,
    path::Path,
    time::{Duration, Instant},
};

use crate::audit_view::{AuditEntry, Severity, parse_entries};
use crate::rpc::rpc;

// Restrained terminal palette: neutral ink carries structure; semantic color only encodes risk/outcome.
const TUI_BORDER: Color = Color::DarkGray;
const TUI_MUTED: Color = Color::DarkGray;
const TUI_SECONDARY: Color = Color::Gray;

fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Danger => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        Severity::Warning => Style::default().fg(Color::Yellow),
        Severity::Success => Style::default().fg(Color::Reset),
        Severity::Info | Severity::Neutral => Style::default().fg(TUI_SECONDARY),
    }
}

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn fetch_logs(socket: &Path, limit: usize) -> Result<Vec<AuditEntry>, String> {
    let mut params = Map::new();
    params.insert("limit".into(), serde_json::json!(limit));
    let resp = rpc(socket, "logs", params, Duration::from_secs(5))?;
    if let Some(err) = resp.get("error") {
        let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
        return Err(msg.to_string());
    }
    let lines = resp["result"]["lines"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    Ok(parse_entries(lines))
}

fn fetch_protection_tag(socket: &Path) -> Option<(&'static str, Style)> {
    let Ok(resp) = rpc(
        socket,
        "guardrails_status",
        Map::new(),
        Duration::from_secs(2),
    ) else {
        return Some(("Policy unavailable", Style::default().fg(Color::Yellow)));
    };
    let Some(res) = resp.get("result") else {
        return Some(("Policy unavailable", Style::default().fg(Color::Yellow)));
    };
    if !res["is_armed"].as_bool().unwrap_or(false) {
        return Some(("Disarmed", Style::default().fg(TUI_MUTED)));
    }
    if res["danger_mode"].as_bool().unwrap_or(false) {
        Some((
            "Armed · Dangerous Mode",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ))
    } else if res["partial_bypass"].as_bool().unwrap_or(false) {
        Some(("Armed · Bypass", Style::default().fg(Color::Yellow)))
    } else {
        Some(("Armed · Protected", Style::default().fg(TUI_SECONDARY)))
    }
}

pub fn run_log_viewer(socket: &Path, limit: usize) -> Result<i32, String> {
    let mut entries = fetch_logs(socket, limit)?;
    let mut protection_tag = fetch_protection_tag(socket);
    let mut last_policy_check = Instant::now();
    let mut status_msg = format!("{} entries (newest first)", entries.len());

    enable_raw_mode().map_err(|e| format!("Failed to enable raw mode: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| format!("Failed to enter alternate screen: {e}"))?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal =
        Terminal::new(backend).map_err(|e| format!("Failed to init terminal: {e}"))?;

    let mut table_state = TableState::default();
    if !entries.is_empty() {
        table_state.select(Some(0));
    }

    loop {
        if last_policy_check.elapsed() >= Duration::from_secs(2) {
            protection_tag = fetch_protection_tag(socket);
            last_policy_check = Instant::now();
        }
        terminal
            .draw(|f| draw_ui(f, &entries, &mut table_state, &status_msg, protection_tag))
            .map_err(|e| format!("Draw error: {e}"))?;

        if event::poll(Duration::from_millis(250)).map_err(|e| e.to_string())?
            && let Event::Key(key) = event::read().map_err(|e| e.to_string())?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Down | KeyCode::Char('j') => {
                    if !entries.is_empty() {
                        let i = match table_state.selected() {
                            Some(i) if i + 1 < entries.len() => i + 1,
                            Some(i) => i,
                            None => 0,
                        };
                        table_state.select(Some(i));
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    if !entries.is_empty() {
                        let i = match table_state.selected() {
                            Some(i) if i > 0 => i - 1,
                            _ => 0,
                        };
                        table_state.select(Some(i));
                    }
                }
                KeyCode::PageDown => {
                    if !entries.is_empty() {
                        let i = table_state.selected().unwrap_or(0);
                        let next = (i + 10).min(entries.len() - 1);
                        table_state.select(Some(next));
                    }
                }
                KeyCode::PageUp => {
                    if !entries.is_empty() {
                        let i = table_state.selected().unwrap_or(0);
                        table_state.select(Some(i.saturating_sub(10)));
                    }
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    if !entries.is_empty() {
                        table_state.select(Some(0));
                    }
                }
                KeyCode::End | KeyCode::Char('G') => {
                    if !entries.is_empty() {
                        table_state.select(Some(entries.len() - 1));
                    }
                }
                KeyCode::Char('r') => {
                    protection_tag = fetch_protection_tag(socket);
                    last_policy_check = Instant::now();
                    match fetch_logs(socket, limit) {
                        Ok(new_entries) => {
                            entries = new_entries;
                            status_msg = format!("Refreshed · {} entries", entries.len());
                            if entries.is_empty() {
                                table_state.select(None);
                            } else {
                                let cur = table_state.selected().unwrap_or(0);
                                table_state.select(Some(cur.min(entries.len() - 1)));
                            }
                        }
                        Err(e) => {
                            status_msg = format!("Refresh failed: {e}");
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(0)
}

fn neutral_block(title: Option<&'static str>) -> Block<'static> {
    let b = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(TUI_BORDER));
    if let Some(t) = title {
        b.title(Span::styled(
            t,
            Style::default().add_modifier(Modifier::BOLD),
        ))
    } else {
        b
    }
}

fn draw_ui(
    f: &mut Frame,
    entries: &[AuditEntry],
    table_state: &mut TableState,
    status_msg: &str,
    protection_tag: Option<(&'static str, Style)>,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(55),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(f.area());

    let mut header_spans = vec![Span::styled(
        " Agent Root Runner · Audit Log ",
        Style::default().add_modifier(Modifier::BOLD),
    )];
    if let Some((label, style)) = protection_tag {
        header_spans.push(Span::styled("· ", Style::default().fg(TUI_MUTED)));
        header_spans.push(Span::styled(label, style));
        header_spans.push(Span::raw(" "));
    }
    header_spans.push(Span::styled("· ", Style::default().fg(TUI_MUTED)));
    header_spans.push(Span::styled(status_msg, Style::default().fg(TUI_SECONDARY)));
    let header = Paragraph::new(Line::from(header_spans)).block(neutral_block(None));
    f.render_widget(header, chunks[0]);

    let header_cells = ["Timestamp (UTC)", "Event", "Outcome", "UID/PID", "Command"]
        .into_iter()
        .map(|h| {
            Cell::from(h).style(
                Style::default()
                    .fg(TUI_SECONDARY)
                    .add_modifier(Modifier::BOLD),
            )
        });
    let table_header = Row::new(header_cells).height(1).bottom_margin(1);

    let rows = entries.iter().map(|item| {
        let sev = severity_style(item.severity);
        let cmd_preview = if item.command.is_empty() {
            "-".to_string()
        } else {
            item.command.replace('\n', " ")
        };
        Row::new(vec![
            Cell::from(item.time_short.as_str()).style(Style::default().fg(TUI_MUTED)),
            Cell::from(item.event_type.as_str()).style(sev),
            Cell::from(item.status_badge.as_str()).style(sev),
            Cell::from(item.uid_pid.as_str()).style(Style::default().fg(TUI_SECONDARY)),
            Cell::from(cmd_preview),
        ])
    });

    let widths = [
        Constraint::Length(20),
        Constraint::Length(20),
        Constraint::Length(14),
        Constraint::Length(12),
        Constraint::Min(20),
    ];

    let table = Table::new(rows, widths)
        .header(table_header)
        .block(neutral_block(Some(" Events ")))
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("› ");

    f.render_stateful_widget(table, chunks[1], table_state);

    let detail_lines = if let Some(idx) = table_state.selected() {
        if let Some(entry) = entries.get(idx) {
            format_entry_details(entry)
        } else {
            vec![Line::from("No event selected.")]
        }
    } else {
        vec![Line::from("No audit events available.")]
    };

    let detail = Paragraph::new(detail_lines)
        .block(neutral_block(Some(" Selected Record ")))
        .wrap(Wrap { trim: false });
    f.render_widget(detail, chunks[2]);

    let key_style = Style::default().add_modifier(Modifier::BOLD);
    let desc_style = Style::default().fg(TUI_SECONDARY);
    let footer = Paragraph::new(Line::from(vec![
        Span::styled(" j/k ↑/↓ ", key_style),
        Span::styled("Navigate   ", desc_style),
        Span::styled("PgUp/PgDn ", key_style),
        Span::styled("Page   ", desc_style),
        Span::styled("r ", key_style),
        Span::styled("Refresh   ", desc_style),
        Span::styled("q/Esc ", key_style),
        Span::styled("Quit", desc_style),
    ]));
    f.render_widget(footer, chunks[3]);
}

fn format_entry_details(entry: &AuditEntry) -> Vec<Line<'static>> {
    let Some(val) = &entry.parsed else {
        return vec![Line::from(entry.raw.clone())];
    };
    let mut lines = Vec::new();
    let sev = severity_style(entry.severity);

    let kv = |label: &str, v: String, val_style: Style| {
        Line::from(vec![
            Span::styled(format!("{label:<14} "), Style::default().fg(TUI_MUTED)),
            Span::styled(v, val_style),
        ])
    };

    lines.push(kv(
        "Event",
        format!(
            "{} ({})",
            entry.event_type,
            val["event_id"].as_str().unwrap_or("-")
        ),
        sev,
    ));
    lines.push(kv(
        "Timestamp",
        val["timestamp"].as_str().unwrap_or("-").to_string(),
        Style::default(),
    ));
    if let Some(sid) = val["session_id"].as_str() {
        lines.push(kv(
            "Session ID",
            sid.to_string(),
            Style::default().fg(TUI_SECONDARY),
        ));
    }
    lines.push(kv(
        "Caller",
        format!(
            "uid={} gid={} pid={} comm={}",
            val["uid"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            val["gid"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            val["pid"]
                .as_i64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            val["comm"].as_str().unwrap_or("-"),
        ),
        Style::default(),
    ));

    if !entry.command.is_empty() {
        lines.push(kv("Command", entry.command.clone(), Style::default()));
    }
    if let Some(dec) = val["decision"].as_str() {
        lines.push(kv("Decision", dec.to_string(), sev));
    }
    if let Some(code) = val["exit_code"].as_i64() {
        lines.push(kv("Exit Code", code.to_string(), sev));
    }
    if let Some(rule) = val["rule"].as_str().or_else(|| val["reason"].as_str()) {
        lines.push(kv("Rule / Reason", rule.to_string(), sev));
    }
    if let Some(ms) = val["duration_ms"].as_f64() {
        let formatted = if ms.fract().abs() < 0.005 {
            format!("{ms:.0} ms")
        } else {
            format!("{ms:.2} ms")
        };
        lines.push(kv(
            "Duration",
            formatted,
            Style::default().fg(TUI_SECONDARY),
        ));
    }
    if let Some(err) = val["error"].as_str() {
        lines.push(kv(
            "Error",
            err.to_string(),
            Style::default().fg(Color::Red),
        ));
    }

    lines.push(Line::from(Span::styled(
        "Raw JSON",
        Style::default().fg(TUI_MUTED),
    )));
    if let Ok(pretty) = serde_json::to_string_pretty(val) {
        for p in pretty.lines() {
            lines.push(Line::from(Span::styled(
                p.to_string(),
                Style::default().fg(TUI_MUTED),
            )));
        }
    }

    lines
}
