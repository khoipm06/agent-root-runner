use super::*;
use crate::audit::AuditLogger;
use crate::state::StateMachine;
use serde_json::json;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

/// An `Executor` wired to a throwaway audit log; nothing here spawns
/// the daemon or touches its production socket.
fn test_executor() -> Executor {
    let audit = std::env::temp_dir().join(format!(
        "arr-executor-unit-{}-{}.log",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let logger = Arc::new(AuditLogger::open(audit.to_str(), true).unwrap());
    // The logger keeps an open fd, so the path can go away immediately.
    let _ = fs::remove_file(&audit);
    let pgid = Arc::new(AtomicI32::new(0));
    let state = Arc::new(StateMachine::new(logger, pgid.clone(), false));
    Executor::new(pgid, state, true)
}

#[test]
fn env_blacklist_rejects_tool_and_interpreter_hooks() {
    let executor = test_executor();
    for name in [
        "PAGER",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "LOCPATH",
        "NLSPATH",
        "CURL_HOME",
        "WGETRC",
        "SSH_ASKPASS",
        "SUDO_ASKPASS",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "PERL5LIB",
        "RUBYOPT",
        "NODE_OPTIONS",
    ] {
        let env = json!({ name: "/tmp/controlled-by-client" });
        assert!(
            matches!(
                executor.environment(Some(&env)),
                Err(ExecError::InvalidEnv(_))
            ),
            "{name} must be rejected before the child is spawned"
        );
    }
}

#[test]
fn env_blacklist_matches_git_and_bash_func_prefixes_case_sensitively() {
    let executor = test_executor();
    for name in [
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "BASH_FUNC_exec",
    ] {
        let env = json!({ name: "x" });
        assert!(
            matches!(
                executor.environment(Some(&env)),
                Err(ExecError::InvalidEnv(_))
            ),
            "prefix match must reject {name}"
        );
    }
    // Case-sensitivity: lowercase look-alikes are inert on Linux and
    // must keep flowing through to the child.
    for name in ["git_config_global", "bash_func_exec", "pager", "ld_preload"] {
        let env = json!({ name: "x" });
        assert!(
            executor.environment(Some(&env)).is_ok(),
            "{name} must not match the case-sensitive blacklist"
        );
    }
    // Exact names must not over-match neighboring spellings.
    let env = json!({"PAGERR":"x","MYGIT_VALUE":"x","XNODE_OPTIONS":"x"});
    assert!(executor.environment(Some(&env)).is_ok());
}

#[test]
fn unusable_workdir_is_rejected_as_invalid_params_not_internal() {
    if unsafe { libc::geteuid() } == 0 {
        // Root bypasses DAC checks, so a mode-000 directory stays
        // usable for it and this probe cannot fail.
        return;
    }
    let base = std::env::temp_dir().join(format!(
        "arr-workdir-unit-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&base).unwrap();
    let locked = base.join("mode-000");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let executor = test_executor();
    let outcome = executor.resolve_workdir(locked.to_str());
    // Restore permissions before asserting so cleanup works even on failure.
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    match outcome {
        Err(e @ ExecError::InvalidWorkdir(_)) => {
            let (code, _message, data) = error(e);
            assert_eq!(code, -32602);
            assert_eq!(data["reason"], "INVALID_PARAMS");
        }
        Err(ExecError::InvalidEnv(m))
        | Err(ExecError::AdmissionInvalid(m))
        | Err(ExecError::Internal(m)) => {
            panic!("expected InvalidWorkdir, got another error class: {m}")
        }
        Ok(_) => panic!("workdir validation accepted an unreadable directory"),
    }
    // A usable directory must keep resolving.
    assert!(executor.resolve_workdir(base.to_str()).is_ok());
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn cpu_rlimits_track_the_effective_timeout() {
    // Sub-second budgets get at least the old 60 s grace...
    assert_eq!(cpu_rlimits_for(Duration::from_secs(0)), (60, 120));
    assert_eq!(cpu_rlimits_for(Duration::from_millis(500)), (61, 121));
    // ...while long commands are no longer killed at a fixed 60 s:
    assert_eq!(cpu_rlimits_for(Duration::from_secs(60)), (120, 180));
    assert_eq!(
        cpu_rlimits_for(Duration::from_secs(600)),
        (660, 720),
        "a 600 s command must not die at the old 60 s CPU cap"
    );
    // The RPC ceiling (3600 s) plus grace caps the budget.
    assert_eq!(cpu_rlimits_for(Duration::from_secs(3600)), (3660, 3720));
    assert_eq!(cpu_rlimits_for(Duration::from_secs(9000)), (3660, 3720));
}

#[test]
fn wait_errors_are_retried_only_for_plain_interruption() {
    assert!(wait_error_is_retryable(&std::io::Error::new(
        std::io::ErrorKind::Interrupted,
        "EINTR from a handler without SA_RESTART"
    )));
    for fatal in [
        std::io::Error::from_raw_os_error(libc::ECHILD),
        std::io::Error::from_raw_os_error(libc::EINVAL),
    ] {
        assert!(
            !wait_error_is_retryable(&fatal),
            "non-EINTR wait errors must stay fatal"
        );
    }
}

#[test]
fn uid_task_count_sees_this_test_runner_and_no_impossible_uid() {
    let uid = unsafe { libc::getuid() };
    let ambient = uid_task_count(uid);
    assert!(
        ambient >= 1,
        "the test process itself must be counted for its own uid"
    );
    assert_eq!(
        uid_task_count(libc::uid_t::MAX),
        0,
        "no live task can be owned by UID_MAX"
    );
}

fn pipe_pair() -> (fs::File, fs::File) {
    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
}

#[test]
fn drain_keeps_buffered_data_but_gives_up_on_idle_shutdown() {
    // Data plus EOF are honored even when shutdown was already set.
    let (reader, writer) = pipe_pair();
    let mut writer = writer;
    writer.write_all(b"payload").unwrap();
    drop(writer);
    let shutdown = AtomicBool::new(true);
    let drained = drain(reader, &shutdown);
    assert_eq!(drained.data, b"payload".to_vec());
    assert!(!drained.capped);
    assert!(!drained.abandoned);

    // An idle pipe whose write end is still held open (the wedged
    // descendant case) makes the reader give up once shutdown is set.
    let (reader, writer) = pipe_pair();
    let shutdown = AtomicBool::new(true);
    let began = Instant::now();
    let drained = drain(reader, &shutdown);
    drop(writer);
    assert!(drained.abandoned, "reader must observe the shutdown flag");
    assert!(drained.data.is_empty());
    assert!(
        began.elapsed() <= Duration::from_secs(2),
        "reader took too long to give up: {:?}",
        began.elapsed()
    );

    // Data written before the shutdown request is preserved even
    // without EOF: the reader drains what is buffered and only then
    // declares the stream abandoned.
    let (reader, writer) = pipe_pair();
    let mut writer = writer;
    writer.write_all(b"partial").unwrap();
    let shutdown = AtomicBool::new(true);
    let drained = drain(reader, &shutdown);
    drop(writer);
    assert_eq!(drained.data, b"partial".to_vec());
    assert!(drained.abandoned);
}

#[test]
fn danger_mode_bypasses_env_blacklist_while_preserving_syntax_and_nul_safety() {
    let executor = test_executor();
    let danger = GuardrailPolicy {
        disable_all: true,
        disabled_categories: std::collections::BTreeSet::new(),
    };
    let env = json!({
        "PATH": "/custom/bin:/usr/bin:/bin",
        "LD_LIBRARY_PATH": "/opt/custom/lib",
        "LD_PRELOAD": "/opt/custom/hook.so",
        "PYTHONPATH": "/opt/py",
        "NODE_OPTIONS": "--max-old-space-size=8192",
        "GIT_SSH_COMMAND": "ssh -i /tmp/key"
    });
    let resolved = executor.validate_environment(Some(&env), &danger).unwrap();
    assert_eq!(resolved["PATH"], "/custom/bin:/usr/bin:/bin");
    assert_eq!(resolved["LD_LIBRARY_PATH"], "/opt/custom/lib");
    assert_eq!(resolved["LD_PRELOAD"], "/opt/custom/hook.so");

    // Malformed identifiers and NUL bytes remain rejected even in Dangerous Mode.
    assert!(matches!(
        executor.validate_environment(Some(&json!({"1INVALID": "x"})), &danger),
        Err(ExecError::InvalidEnv(_))
    ));
    assert!(matches!(
        executor.validate_environment(Some(&json!({"VALID_KEY": "bad\0val"})), &danger),
        Err(ExecError::InvalidEnv(_))
    ));
}

#[test]
fn partial_policy_still_rejects_path_and_shell_startup_env_overrides() {
    let executor = test_executor();
    let partial = GuardrailPolicy {
        disable_all: false,
        disabled_categories: ["evasion".to_string(), "linker".to_string()]
            .into_iter()
            .collect(),
    };
    assert!(partial.bypasses_env_blacklist());
    assert!(
        executor
            .validate_environment(Some(&json!({"LD_PRELOAD": "/opt/custom.so"})), &partial)
            .is_ok()
    );
    for key in ["PATH", "BASH_ENV", "ENV"] {
        assert!(
            matches!(
                executor.validate_environment(Some(&json!({ key: "/tmp/custom" })), &partial),
                Err(ExecError::InvalidEnv(_))
            ),
            "{key} must remain blocked under partial policies while AST analysis is active"
        );
    }
}
