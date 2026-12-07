use super::*;

#[test]
fn executable_scanner_checks_path_and_user_tool_directories() {
    let dir = std::env::temp_dir().join(format!("arr-agent-scan-{}", uuid::Uuid::new_v4()));
    let opencode_dir = dir.join(".opencode/bin");
    std::fs::create_dir_all(&opencode_dir).unwrap();
    let fake_bin = opencode_dir.join("opencode");
    std::fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let search = candidate_search_dirs(Some(&dir), Some("/nonexistent/bin"));
    assert_eq!(find_executable_in_dirs("opencode", &search), Some(fake_bin));
    assert_eq!(find_executable_in_dirs("missing-cli", &search), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_handshake_verifier_validates_initialize_and_tools_list_stdio_stream() {
    let dir = std::env::temp_dir().join(format!("arr-mcp-probe-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("mock-arr-mcp.sh");
    // Strictly verify request order: initialize -> notifications/initialized -> tools/list.
    std::fs::write(
        &script,
        concat!(
            "#!/bin/sh\n",
            "read -r line1 || exit 1\n",
            "case \"$line1\" in *'\"method\":\"initialize\"'*) ;; *) exit 2 ;; esac\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
            "\n",
            "read -r line2 || exit 3\n",
            "case \"$line2\" in *'\"method\":\"notifications/initialized\"'*) ;; *) exit 4 ;; esac\n",
            "read -r line3 || exit 5\n",
            "case \"$line3\" in *'\"method\":\"tools/list\"'*) ;; *) exit 6 ;; esac\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"run_privileged_command","inputSchema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}]}}'"#,
            "\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let msg = verify_mcp_handshake_with_exe(&script, Path::new("/tmp/unused.sock")).unwrap();
    assert!(msg.contains("v1.2.1"));
    assert!(msg.contains("run_privileged_command"));

    // Missing protocolVersion must be rejected at initialize even if fixture stays open.
    let bad = dir.join("mock-arr-mcp-bad.sh");
    std::fs::write(
        &bad,
        concat!(
            "#!/bin/sh\n",
            "read -r _line1 || exit 1\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
            "\n",
            "read -r _line2 || exit 0\n",
            "read -r _line3 || exit 0\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"run_privileged_command","inputSchema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}]}}'"#,
            "\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
    let bad_err = verify_mcp_handshake_with_exe(&bad, Path::new("/tmp/unused.sock")).unwrap_err();
    assert!(
        bad_err.contains("initialize") && bad_err.contains("protocolVersion"),
        "expected initialize protocolVersion error, got: {bad_err}"
    );

    // Trailing non-JSON stdout after tools/list must be rejected.
    let trailing = dir.join("mock-arr-mcp-trailing.sh");
    std::fs::write(
        &trailing,
        concat!(
            "#!/bin/sh\n",
            "read -r _line1 || exit 1\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
            "\n",
            "read -r _line2 || exit 1\n",
            "read -r _line3 || exit 1\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"run_privileged_command","inputSchema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}]}}'"#,
            "\n",
            "printf 'unexpected debug log\\n'\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&trailing, std::fs::Permissions::from_mode(0o755)).unwrap();
    let trailing_err =
        verify_mcp_handshake_with_exe(&trailing, Path::new("/tmp/unused.sock")).unwrap_err();
    assert!(
        trailing_err.contains("trailing stdout"),
        "expected trailing stdout rejection, got: {trailing_err}"
    );

    // Missing jsonrpc 2.0 envelope must be rejected.
    let bad_env = dir.join("mock-arr-mcp-env.sh");
    std::fs::write(
        &bad_env,
        concat!(
            "#!/bin/sh\n",
            "read -r _line1 || exit 1\n",
            r#"printf '%s\n' '{"id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
            "\n",
            "read -r _line2 || exit 0\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bad_env, std::fs::Permissions::from_mode(0o755)).unwrap();
    let env_err =
        verify_mcp_handshake_with_exe(&bad_env, Path::new("/tmp/unused.sock")).unwrap_err();
    assert!(
        env_err.contains("jsonrpc"),
        "expected jsonrpc envelope error, got: {env_err}"
    );

    // Name-only tool without valid object inputSchema and required string `command` must be rejected.
    let no_schema = dir.join("mock-arr-mcp-noschema.sh");
    std::fs::write(
        &no_schema,
        concat!(
            "#!/bin/sh\n",
            "read -r _line1 || exit 1\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
            "\n",
            "read -r _line2 || exit 1\n",
            "read -r _line3 || exit 1\n",
            r#"printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"run_privileged_command"}]}}'"#,
            "\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&no_schema, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        verify_mcp_handshake_with_exe(&no_schema, Path::new("/tmp/unused.sock")).is_err(),
        "tool without inputSchema must be rejected"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn registration_args_target_user_global_configs_and_include_custom_socket() {
    let default_sock = Path::new(crate::rpc::DEFAULT_SOCKET);
    let custom_sock = Path::new("/tmp/custom-arr.sock");
    let opencode = KNOWN_AGENTS.iter().find(|a| a.id == "opencode").unwrap();
    assert_eq!(
        agent_registration_args(*opencode, default_sock),
        vec![
            "mcp",
            "add",
            "--global",
            "agent-root-runner",
            "--",
            BIN_PATH,
            "mcp"
        ]
    );
    assert_eq!(
        agent_registration_args(*opencode, custom_sock),
        vec![
            "mcp",
            "add",
            "--global",
            "agent-root-runner",
            "--",
            BIN_PATH,
            "--socket",
            "/tmp/custom-arr.sock",
            "mcp"
        ]
    );
    let claude = KNOWN_AGENTS.iter().find(|a| a.id == "claude").unwrap();
    assert_eq!(
        agent_registration_args(*claude, default_sock),
        vec![
            "mcp",
            "add",
            "--scope",
            "user",
            "agent-root-runner",
            "--",
            BIN_PATH,
            "mcp"
        ]
    );
    let default_json: Value = serde_json::from_str(&mcp_json_config_snippet(default_sock)).unwrap();
    assert_eq!(
        default_json["mcpServers"]["agent-root-runner"]["args"],
        serde_json::json!(["mcp"])
    );
    let custom_json: Value = serde_json::from_str(&mcp_json_config_snippet(custom_sock)).unwrap();
    assert_eq!(
        custom_json["mcpServers"]["agent-root-runner"]["args"],
        serde_json::json!(["--socket", "/tmp/custom-arr.sock", "mcp"])
    );
    let spaced_cli = format_agent_cli_command(*opencode, Path::new("/tmp/control center.sock"));
    assert!(
        spaced_cli.contains("'/tmp/control center.sock'"),
        "Copy CLI must shell-quote paths containing spaces: {spaced_cli}"
    );
}

#[test]
fn augmented_tool_path_includes_mise_shims_and_binary_parent() {
    let dir = std::env::temp_dir().join(format!("arr-path-aug-{}", uuid::Uuid::new_v4()));
    let mise_shims = dir.join(".local/share/mise/shims");
    let bin_dir = dir.join(".bun/bin");
    std::fs::create_dir_all(&mise_shims).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake_bin = bin_dir.join("claude");

    let joined = build_augmented_tool_path(Some(&dir), Some("/usr/bin"), Some(&fake_bin));
    let entries: Vec<PathBuf> = std::env::split_paths(&joined).collect();
    assert!(entries.contains(&bin_dir));
    assert!(entries.contains(&mise_shims));
    let _ = std::fs::remove_dir_all(&dir);
}
