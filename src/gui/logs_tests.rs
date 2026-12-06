use super::*;

fn sample_entries() -> Vec<AuditEntry> {
    parse_entries(vec![
        r#"{"timestamp":"2026-12-01T10:00:00Z","event_type":"ARM","session_id":"sess-alpha","duration_seconds":900,"uid":1000,"pid":101}"#.into(),
        r#"{"timestamp":"2026-12-01T10:01:00Z","event_type":"EXEC_RESULT","session_id":"sess-alpha","exit_code":0,"command":"systemctl status sshd","uid":1000,"pid":102}"#.into(),
        r#"{"timestamp":"2026-12-01T10:02:00Z","event_type":"GUARDRAIL_BLOCKED","session_id":"sess-alpha","decision":"BLOCKED","rule":"destructive_rm","command":"rm -rf /","uid":1000,"pid":103}"#.into(),
        r#"{"timestamp":"2026-12-01T10:03:00Z","event_type":"EXEC_RESULT","session_id":"sess-beta","exit_code":0,"danger_mode":true,"command":"id","uid":1000,"pid":104}"#.into(),
        r#"{"timestamp":"2026-12-01T10:04:00Z","event_type":"TIMEOUT_LOCK","session_id":"sess-beta","reason":"TIMEOUT_EXPIRED","uid":0,"pid":1}"#.into(),
    ])
}

#[test]
fn category_filtering_counts_and_export_jsonl() {
    use LogFilterMode::*;
    let mut e = sample_entries();
    let extra = parse_entries(vec![
        r#"{"timestamp":"2026-12-01T10:05:00Z","event_type":"GUARDRAILS_UPDATED","session_id":"sess-beta","disabled_categories":["package_manager"],"uid":1000,"pid":105}"#.into(),
        "unparsed raw line".into(),
    ]);
    let (cnt, m) = (compute_category_counts, entry_matches_filter);
    assert_eq!(cnt(&e, "", ""), [5, 2, 1, 1, 2]);
    assert_eq!(cnt(&e, "sess-alpha", ""), [3, 1, 1, 0, 1]);
    assert_eq!(cnt(&e, "", "SYSTEMCTL"), [1, 1, 0, 0, 0]);
    assert!(m(&e[2], BlockedOrError, "alpha", "rm -rf"));
    assert!(!m(&e[2], BlockedOrError, "beta", ""));
    assert!(m(&e[1], DangerOrBypass, "", ""));
    assert!(m(&e[0], SessionOrPolicy, "beta", ""));
    assert!(m(&extra[1], DangerOrBypass, "beta", "package_manager"));
    assert!(m(&extra[1], SessionOrPolicy, "beta", ""));
    assert_eq!(pretty_json(&extra[0]), "unparsed raw line");
    assert!(pretty_json(&e[0]).contains('\n'));
    e.extend(extra);

    let dir = std::env::temp_dir().join(format!("arr-log-dir-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let tmp = dir.join("export.jsonl");
    assert_eq!(export_filtered_jsonl(&[&e[2], &e[1]], &tmp).unwrap(), 2);
    assert_eq!(std::fs::read_to_string(&tmp).unwrap().lines().count(), 2);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&tmp)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "audit export must be owner-only (0600)");
        // Pre-existing wider-mode file must have contents replaced and mode tightened to 0600.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(export_filtered_jsonl(&[&e[0]], &tmp).unwrap(), 1);
        assert_eq!(std::fs::read_to_string(&tmp).unwrap().lines().count(), 1);
        let tightened = std::fs::symlink_metadata(&tmp)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            tightened, 0o600,
            "existing export must be tightened to 0600"
        );
    }

    // Exporting onto the active live audit log (directly or via hardlink) must be rejected without truncation.
    let live_audit = dir.join("live-audit.log");
    std::fs::write(&live_audit, "original-record-1\noriginal-record-2\n").unwrap();
    let err =
        export_filtered_jsonl_excluding(&[&e[0]], &live_audit, Some(&live_audit)).unwrap_err();
    assert!(err.contains("live audit log"));
    assert_eq!(
        std::fs::read_to_string(&live_audit).unwrap(),
        "original-record-1\noriginal-record-2\n"
    );
    let hardlink = dir.join("audit-hardlink.jsonl");
    std::fs::hard_link(&live_audit, &hardlink).unwrap();
    let err2 = export_filtered_jsonl_excluding(&[&e[0]], &hardlink, Some(&live_audit)).unwrap_err();
    assert!(err2.contains("live audit log"));
    assert_eq!(
        std::fs::read_to_string(&live_audit).unwrap(),
        "original-record-1\noriginal-record-2\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn logs_async_data_scopes_completions_and_errors_to_source_socket_and_generation() {
    let sock_a = PathBuf::from("/tmp/daemon-a.sock");
    let sock_b = PathBuf::from("/tmp/daemon-b.sock");
    let mut data = LogsAsyncData::default();
    let gen_a1 = data.begin_request(&sock_a).expect("first A request");
    assert!(
        data.begin_request(&sock_a).is_none(),
        "concurrent request on same socket while loading must be suppressed"
    );
    assert!(data.finish_for_socket(
        &sock_a,
        gen_a1,
        Ok(Some(LogsQueryResult {
            lines: vec![
                r#"{"timestamp":"2026-12-01T10:00:00Z","event_type":"ARM","session_id":"sess-a"}"#
                    .into(),
            ],
            audit_log_path: Some(PathBuf::from("/tmp/a.log")),
        })),
    ));
    assert_eq!(data.entries.len(), 1);
    assert_eq!(
        data.audit_log_path.as_deref(),
        Some(Path::new("/tmp/a.log"))
    );

    // Start a second request on A, switch away to B, then switch back to A and start a newer request.
    let gen_a2_stale = data.begin_request(&sock_a).expect("second A request");
    data.switch_socket(&sock_b);
    assert!(data.entries.is_empty());
    assert!(data.audit_log_path.is_none());
    assert!(!data.finish_for_socket(
        &sock_a,
        gen_a2_stale,
        Ok(Some(LogsQueryResult {
            lines: vec![
                r#"{"timestamp":"2026-12-01T10:01:00Z","event_type":"DISARM","session_id":"sess-a"}"#
                    .into(),
            ],
            audit_log_path: Some(PathBuf::from("/tmp/a.log")),
        })),
    ));
    assert!(
        data.entries.is_empty(),
        "stale worker completion from old socket must be discarded"
    );

    // Reselecting A advances generation: stale in-flight gen_a2 must neither clear `loading`
    // nor overwrite records loaded by gen_a3.
    let gen_a3_current = data.begin_request(&sock_a).expect("reselected A request");
    assert_ne!(gen_a2_stale, gen_a3_current);
    assert!(data.loading);
    assert!(!data.finish_for_socket(
        &sock_a,
        gen_a2_stale,
        Ok(Some(LogsQueryResult {
            lines: vec![
                r#"{"timestamp":"2026-12-01T10:01:00Z","event_type":"DISARM","session_id":"stale"}"#
                    .into(),
            ],
            audit_log_path: Some(PathBuf::from("/tmp/stale.log")),
        })),
    ));
    assert!(
        data.loading,
        "stale same-socket completion must not clear loading for a newer request"
    );
    assert!(data.entries.is_empty());

    assert!(data.finish_for_socket(
        &sock_a,
        gen_a3_current,
        Ok(Some(LogsQueryResult {
            lines: vec![
                r#"{"timestamp":"2026-12-01T10:02:00Z","event_type":"ARM","session_id":"fresh"}"#
                    .into(),
            ],
            audit_log_path: Some(PathBuf::from("/tmp/fresh.log")),
        })),
    ));
    assert!(!data.loading);
    assert_eq!(
        data.audit_log_path.as_deref(),
        Some(Path::new("/tmp/fresh.log"))
    );
    assert_eq!(data.entries.len(), 1);

    // A late superseded completion arriving after gen_a3 must not overwrite fresh records.
    assert!(!data.finish_for_socket(
        &sock_a,
        gen_a2_stale,
        Ok(Some(LogsQueryResult {
            lines: vec![
                r#"{"timestamp":"2026-12-01T10:00:30Z","event_type":"DISARM","session_id":"stale-late"}"#
                    .into(),
            ],
            audit_log_path: Some(PathBuf::from("/tmp/stale-late.log")),
        })),
    ));
    assert_eq!(
        data.audit_log_path.as_deref(),
        Some(Path::new("/tmp/fresh.log"))
    );
}

#[test]
fn step_selection_navigates_clamps_and_handles_edges() {
    let entries = sample_entries();
    let f: Vec<&AuditEntry> = entries.iter().collect();
    let (a, b, z) = (
        f[0].record_key.as_str(),
        f[1].record_key.as_str(),
        f[f.len() - 1].record_key.as_str(),
    );
    assert_eq!(step_selection(&[], None, 1), None);
    assert_eq!(step_selection(&f, None, 1).as_deref(), Some(a));
    assert_eq!(step_selection(&f, None, -1).as_deref(), Some(z));
    assert_eq!(step_selection(&f, Some(a), -1).as_deref(), Some(a));
    assert_eq!(step_selection(&f, Some(a), 1).as_deref(), Some(b));
    assert_eq!(
        step_selection(&f, Some(f[2].record_key.as_str()), -1).as_deref(),
        Some(b)
    );
    assert_eq!(step_selection(&f, Some(z), 1).as_deref(), Some(z));
    assert_eq!(step_selection(&f, Some("missing#0"), 1).as_deref(), Some(a));

    // Prepending a newer record on reload keeps older record keys stable.
    let mut raw_lines: Vec<String> = entries.iter().rev().map(|e| e.raw.clone()).collect();
    raw_lines.push(r#"{"timestamp":"2026-12-01T10:06:00Z","event_type":"DISARM","session_id":"sess-beta","uid":0,"pid":1}"#.into());
    let reloaded = parse_entries(raw_lines);
    assert_eq!(reloaded[1].record_key, entries[0].record_key);
    assert_eq!(reloaded[2].record_key, entries[1].record_key);
}

#[test]
fn clock_preview_and_id_helpers_format_records() {
    let (e, prev) = (sample_entries(), entry_preview_line);
    assert_eq!(short_clock_time(&e[0]), "10:04:00");
    assert_eq!(prev(&e[0]).as_deref(), Some("TIMEOUT_EXPIRED"));
    assert_eq!(prev(&e[2]).as_deref(), Some("rm -rf /"));
    assert_eq!(prev(&e[4]).as_deref(), Some("session sess-alpha"));
    assert_eq!(compact_id("arm_1796583823_e02a9b", 12), "arm_1796583…");
}
