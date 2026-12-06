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
use std::{io, path::Path, time::Duration};

use crate::audit_view::{AuditEntry, Severity, parse_entries};
use crate::rpc::rpc;

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Success => Color::Green,
        Severity::Danger => Color::Red,
        Severity::Warning => Color::Yellow,
        Severity::Info => Color::Cyan,
        Severity::Neutral => Color::Gray,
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

pub fn run_log_viewer(socket: &Path, limit: usize) -> Result<i32, String> {
    let mut entries = fetch_logs(socket, limit)?;
    let mut status_msg = format!("Loaded {} audit entries (newest first)", entries.len());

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
        terminal
            .draw(|f| draw_ui(f, &entries, &mut table_state, &status_msg))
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
                KeyCode::Char('r') => match fetch_logs(socket, limit) {
                    Ok(new_entries) => {
                        entries = new_entries;
                        status_msg = format!("Refreshed: {} entries", entries.len());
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
                },
                _ => {}
            }
        }
    }

    Ok(0)
}

fn draw_ui(f: &mut Frame, entries: &[AuditEntry], table_state: &mut TableState, status_msg: &str) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(55),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(f.area());

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " Agent Root Runner — Audit Inspector ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" | "),
        Span::styled(status_msg, Style::default().fg(Color::DarkGray)),
    ]))
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(header, chunks[0]);

    let header_cells = [
        "Timestamp (UTC)",
        "Event Type",
        "Result",
        "UID/PID",
        "Command",
    ]
    .into_iter()
    .map(|h| {
        Cell::from(h).style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    });
    let table_header = Row::new(header_cells).height(1).bottom_margin(1);

    let rows = entries.iter().map(|item| {
        let color = severity_color(item.severity);
        let cmd_preview = if item.command.is_empty() {
            "-".to_string()
        } else {
            item.command.replace('\n', " ")
        };
        Row::new(vec![
            Cell::from(item.time_short.as_str()).style(Style::default().fg(Color::DarkGray)),
            Cell::from(item.event_type.as_str())
                .style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Cell::from(item.status_badge.as_str()).style(Style::default().fg(color)),
            Cell::from(item.uid_pid.as_str()),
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
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Audit Events "),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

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
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Event Details "),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(detail, chunks[2]);

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(
            " ↑/↓, j/k ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("Navigate  "),
        Span::styled(
            " PgUp/PgDn ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("Page  "),
        Span::styled(
            " r ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("Refresh  "),
        Span::styled(
            " q/Esc ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("Quit"),
    ]));
    f.render_widget(footer, chunks[3]);
}

fn format_entry_details(entry: &AuditEntry) -> Vec<Line<'static>> {
    let Some(val) = &entry.parsed else {
        return vec![Line::from(entry.raw.clone())];
    };
    let mut lines = Vec::new();
    let color = severity_color(entry.severity);

    let kv = |label: &str, v: String, val_color: Color| {
        Line::from(vec![
            Span::styled(
                format!("{label:<14}: "),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(v, Style::default().fg(val_color)),
        ])
    };

    lines.push(kv(
        "Event Type",
        format!(
            "{} ({})",
            entry.event_type,
            val["event_id"].as_str().unwrap_or("-")
        ),
        color,
    ));
    lines.push(kv(
        "Timestamp",
        val["timestamp"].as_str().unwrap_or("-").to_string(),
        Color::White,
    ));
    if let Some(sid) = val["session_id"].as_str() {
        lines.push(kv("Session ID", sid.to_string(), Color::Cyan));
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
        Color::White,
    ));

    if !entry.command.is_empty() {
        lines.push(kv("Command", entry.command.clone(), Color::LightGreen));
    }
    if let Some(dec) = val["decision"].as_str() {
        lines.push(kv("Decision", dec.to_string(), color));
    }
    if let Some(code) = val["exit_code"].as_i64() {
        lines.push(kv("Exit Code", code.to_string(), color));
    }
    if let Some(rule) = val["rule"].as_str().or_else(|| val["reason"].as_str()) {
        lines.push(kv("Reason/Rule", rule.to_string(), color));
    }
    if let Some(ms) = val["duration_ms"].as_u64() {
        lines.push(kv("Duration", format!("{ms} ms"), Color::Gray));
    }
    if let Some(err) = val["error"].as_str() {
        lines.push(kv("Error", err.to_string(), Color::Red));
    }

    lines.push(Line::from(Span::styled(
        "--- Raw Payload ---",
        Style::default().fg(Color::DarkGray),
    )));
    if let Ok(pretty) = serde_json::to_string_pretty(val) {
        for p in pretty.lines() {
            lines.push(Line::from(Span::styled(
                p.to_string(),
                Style::default().fg(Color::DarkGray),
            )));
        }
    }

    lines
}
