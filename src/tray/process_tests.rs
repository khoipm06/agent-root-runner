use super::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;

#[test]
fn spawn_reaped_reaps_short_lived_child_without_zombie() {
    let marker = std::env::temp_dir().join(format!(
        "arr-reap-{}-{}.pid",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let tmp_marker = marker.with_extension("pid.tmp");
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c").arg(format!(
        "printf '%s' \"$$\" > {} && mv {} {}",
        tmp_marker.display(),
        tmp_marker.display(),
        marker.display()
    ));
    spawn_reaped(&mut cmd).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let pid: i32 = loop {
        if let Ok(txt) = fs::read_to_string(&marker)
            && let Ok(parsed) = txt.trim().parse::<i32>()
        {
            break parsed;
        }
        assert!(
            Instant::now() < deadline,
            "child did not publish PID marker within deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let _ = fs::remove_file(&marker);

    while Instant::now() < deadline {
        if !Path::new(&format!("/proc/{pid}")).exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("child pid {pid} remained un-reaped in /proc");
}

#[test]
fn supplementary_group_lookup_includes_current_user_primary_gid() {
    let uid = unsafe { libc::getuid() };
    if let Some(pw) = get_user_by_uid(uid) {
        let groups = supplementary_groups_for_user(&pw.name, pw.gid);
        assert!(
            groups.contains(&pw.gid),
            "group list for {} should include primary gid {}",
            pw.name,
            pw.gid
        );
    }
}

#[test]
fn tray_cmdline_matcher_accepts_tray_daemon_and_rejects_other_modes() {
    assert!(is_tray_cmdline(b"/usr/local/bin/agent-root-runner\0tray\0"));
    assert!(is_tray_cmdline(b"agent-root-runner\0tray"));
    assert!(is_tray_cmdline(
        b"/var/usrlocal/bin/agent-root-runner\0--socket\0/tmp/s.sock\0tray\0"
    ));
    assert!(is_tray_cmdline(
        b"/usr/local/bin/agent-root-runner\0tray\0--socket=/tmp/s.sock\0"
    ));
    assert_eq!(
        parse_tray_cmdline(b"/usr/local/bin/agent-root-runner\0--socket\0/tmp/a.sock\0tray\0"),
        Some(Some(OsString::from("/tmp/a.sock")))
    );
    assert_eq!(
        parse_tray_cmdline(b"/usr/local/bin/agent-root-runner\0tray\0--socket=/tmp/b.sock\0"),
        Some(Some(OsString::from("/tmp/b.sock")))
    );
    assert_eq!(
        parse_tray_cmdline(b"/usr/local/bin/agent-root-runner\0tray\0"),
        Some(None)
    );

    assert!(!is_tray_cmdline(
        b"/usr/local/bin/agent-root-runner\0tray\0--stop\0"
    ));
    assert!(!is_tray_cmdline(
        b"/usr/local/bin/agent-root-runner\0tray\0--status\0"
    ));
    assert!(!is_tray_cmdline(
        b"/usr/local/bin/agent-root-runner\0tray\0--help\0"
    ));
    assert!(!is_tray_cmdline(b"/usr/local/bin/agent-root-runner\0mcp\0"));
    assert!(!is_tray_cmdline(b"/usr/local/bin/agent-root-runner\0gui\0"));
    assert!(!is_tray_cmdline(
        b"/usr/local/bin/agent-root-runner\0exec\0--\0agent-root-runner\0tray\0"
    ));
    assert!(!is_tray_cmdline(
        b"/bin/sh\0-c\0/usr/local/bin/agent-root-runner tray\0"
    ));
    assert!(!is_tray_cmdline(b""));
}

#[test]
fn synthetic_proc_scan_filters_by_uid_zombie_state_and_tray_subcommand() {
    let uid = unsafe { libc::getuid() };
    let other_uid = uid.saturating_add(1);
    let root = std::env::temp_dir().join(format!(
        "arr-proc-scan-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();

    let write_proc = |pid: i32, state: &str, proc_uid: u32, cmdline: &[u8]| {
        let pdir = root.join(pid.to_string());
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("status"),
            format!("Name:\tagent-root-runn\nState:\t{state}\nUid:\t{proc_uid}\t{proc_uid}\t{proc_uid}\t{proc_uid}\n"),
        )
        .unwrap();
        fs::write(pdir.join("cmdline"), cmdline).unwrap();
    };

    write_proc(
        4100,
        "S (sleeping)",
        uid,
        b"/usr/local/bin/agent-root-runner\0tray\0",
    );
    write_proc(
        4101,
        "Z (zombie)",
        uid,
        b"/usr/local/bin/agent-root-runner\0tray\0",
    );
    write_proc(
        4102,
        "S (sleeping)",
        other_uid,
        b"/usr/local/bin/agent-root-runner\0tray\0",
    );
    write_proc(
        4103,
        "S (sleeping)",
        uid,
        b"/usr/local/bin/agent-root-runner\0tray\0--stop\0",
    );
    write_proc(
        4104,
        "S (sleeping)",
        uid,
        b"/usr/local/bin/agent-root-runner\0mcp\0",
    );

    assert_eq!(scan_proc_for_tray_pids_at(&root, uid, 9999), vec![4100]);
    assert!(scan_proc_for_tray_pids_at(&root, uid, 4100).is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn desktop_environ_parser_keeps_only_allowlisted_session_variables() {
    let raw = b"PATH=/usr/local/bin:/usr/bin\0DISPLAY=:0\0WAYLAND_DISPLAY=wayland-0\0XDG_DATA_DIRS=/usr/local/share:/usr/share\0LD_PRELOAD=/tmp/bad.so\0SUDO_USER=alice\0XDG_SESSION_ID=c8\0XDG_SESSION_CLASS=user-early\0SECRET_TOKEN=xyz\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\0EMPTY=\0";
    let parsed = parse_desktop_environ(raw);
    assert_eq!(
        parsed,
        vec![
            ("PATH".into(), "/usr/local/bin:/usr/bin".into()),
            ("DISPLAY".into(), ":0".into()),
            ("WAYLAND_DISPLAY".into(), "wayland-0".into()),
            ("XDG_DATA_DIRS".into(), "/usr/local/share:/usr/share".into()),
            (
                "DBUS_SESSION_BUS_ADDRESS".into(),
                "unix:path=/run/user/1000/bus".into()
            ),
        ]
    );
}

#[test]
fn systemd_user_run_args_isolate_session_and_filter_env_overrides() {
    let extra_env = vec![
        ("PATH".into(), "/sbin:/bin".into()),
        ("XDG_SESSION_ID".into(), "c8".into()),
        ("XDG_SESSION_CLASS".into(), "user-early".into()),
        ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
        (
            "DBUS_SESSION_BUS_ADDRESS".into(),
            "unix:path=/run/user/1000/bus".into(),
        ),
        ("WAYLAND_DISPLAY".into(), "wayland-1".into()),
        ("DISPLAY".into(), ":0".into()),
        ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
        ("BAD_NEWLINE".into(), "foo\nbar".into()),
    ];
    let args = build_systemd_user_run_args(
        Path::new("/usr/local/bin/agent-root-runner"),
        &[OsString::from("tray")],
        "Agent Root Runner System Tray",
        &extra_env,
        Some("/tmp/custom.sock"),
    );
    let rendered: Vec<String> = args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

    assert!(rendered.contains(&"--user".to_string()));
    assert!(rendered.contains(&"--quiet".to_string()));
    assert!(rendered.contains(&"--no-block".to_string()));
    assert!(rendered.contains(&"--collect".to_string()));
    assert!(rendered.contains(&"--property=Slice=app.slice".to_string()));
    assert!(rendered.contains(&"--property=KillMode=process".to_string()));
    assert!(rendered.contains(&"--setenv=WAYLAND_DISPLAY=wayland-1".to_string()));
    assert!(rendered.contains(&"--setenv=DISPLAY=:0".to_string()));
    assert!(rendered.contains(&"--setenv=AGENT_ROOT_RUNNER_SOCKET=/tmp/custom.sock".to_string()));

    assert!(!rendered.iter().any(|a| a.contains("XDG_SESSION_ID")));
    assert!(!rendered.iter().any(|a| a.contains("XDG_SESSION_CLASS")));
    assert!(!rendered.iter().any(|a| a.contains("--setenv=PATH=")));
    assert!(
        !rendered
            .iter()
            .any(|a| a.contains("--setenv=XDG_RUNTIME_DIR="))
    );
    assert!(!rendered.iter().any(|a| a.contains("LD_PRELOAD")));

    let sep = rendered.iter().position(|a| a == "--").unwrap();
    assert_eq!(
        &rendered[sep + 1..],
        &["/usr/local/bin/agent-root-runner", "tray"]
    );
}

#[test]
fn custom_runtime_dir_override_disables_host_systemd_user_delegation() {
    let standard = Path::new("/run/user/1000");
    assert!(!has_custom_runtime_dir_override(
        standard,
        &[("XDG_RUNTIME_DIR".into(), "/run/user/1000".into())],
        Some(OsStr::new("/run/user/1000")),
        1000,
    ));
    assert!(has_custom_runtime_dir_override(
        standard,
        &[("XDG_RUNTIME_DIR".into(), "/tmp/test-runtime".into())],
        None,
        0,
    ));
    assert!(has_custom_runtime_dir_override(
        standard,
        &[],
        Some(OsStr::new("/tmp/test-runtime")),
        1000,
    ));
    assert!(!has_custom_runtime_dir_override(
        standard,
        &[],
        Some(OsStr::new("/run/user/0")),
        0,
    ));
}

#[test]
fn tray_lock_roundtrip_acquires_blocks_second_holder_and_releases_on_drop() {
    let dir = std::env::temp_dir().join(format!(
        "arr-tray-lock-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&dir).unwrap();
    let lock_path = dir.join("agent-root-runner-tray.lock");

    let guard = try_acquire_tray_lock_at(&lock_path)
        .unwrap()
        .expect("first lock should succeed");
    assert!(is_lock_held(&lock_path));
    assert!(try_acquire_tray_lock_at(&lock_path).unwrap().is_none());
    let recorded_pid: u32 = fs::read_to_string(&lock_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(recorded_pid, std::process::id());

    drop(guard);
    assert!(!is_lock_held(&lock_path));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zero_byte_legacy_lockfile_resolves_pid_via_proc_fallback() {
    let uid = unsafe { libc::getuid() };
    let dir = std::env::temp_dir().join(format!(
        "arr-legacy-lock-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let proc_root = dir.join("proc");
    let pdir = proc_root.join("5361");
    fs::create_dir_all(&pdir).unwrap();
    fs::write(
        pdir.join("status"),
        format!("Name:\tagent-root-runn\nState:\tS (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    fs::write(
        pdir.join("cmdline"),
        b"/usr/local/bin/agent-root-runner\0tray\0",
    )
    .unwrap();

    let lock_path = dir.join("agent-root-runner-tray.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&lock_path)
        .unwrap();
    assert_eq!(lock_file.metadata().unwrap().len(), 0);
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    assert_eq!(
        resolve_tray_pid_at(&lock_path, &proc_root, uid, 9999),
        Some(5361)
    );

    unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
    drop(lock_file);
    assert_eq!(resolve_tray_pid_at(&lock_path, &proc_root, uid, 9999), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_reused_pid_in_lockfile_is_ignored_and_readonly_lock_probe_works() {
    use std::os::unix::fs::PermissionsExt;

    let uid = unsafe { libc::getuid() };
    let dir = std::env::temp_dir().join(format!(
        "arr-stale-lock-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let proc_root = dir.join("proc");

    // PID 5000 in lockfile was reused by an unrelated process (`gui`), while PID 8123 is `tray`.
    let reused_dir = proc_root.join("5000");
    fs::create_dir_all(&reused_dir).unwrap();
    fs::write(
        reused_dir.join("status"),
        format!("Name:\tagent-root-runn\nState:\tS (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    fs::write(
        reused_dir.join("cmdline"),
        b"/usr/local/bin/agent-root-runner\0gui\0",
    )
    .unwrap();

    let tray_dir = proc_root.join("8123");
    fs::create_dir_all(&tray_dir).unwrap();
    fs::write(
        tray_dir.join("status"),
        format!("Name:\tagent-root-runn\nState:\tS (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    fs::write(
        tray_dir.join("cmdline"),
        b"/usr/local/bin/agent-root-runner\0tray\0",
    )
    .unwrap();

    let lock_path = dir.join("agent-root-runner-tray.lock");
    let mut lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&lock_path)
        .unwrap();
    writeln!(lock_file, "5000").unwrap();
    lock_file.flush().unwrap();
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    // Make lockfile read-only (0444) to verify `is_lock_held` requires no write access.
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o444)).unwrap();

    assert!(is_lock_held(&lock_path));
    assert_eq!(
        resolve_tray_pid_at(&lock_path, &proc_root, uid, 9999),
        Some(8123)
    );

    unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
    drop(lock_file);
    assert!(!is_lock_held(&lock_path));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fifo_probe_subprocess_entry() {
    if let Some(path) = std::env::var_os("ARR_FIFO_PROBE_PATH") {
        assert!(!is_lock_held(Path::new(&path)));
        println!("FIFO_PROBE_OK");
    }
}

#[test]
fn tray_lock_rejects_symlinks_and_nonblocking_fifo_probe() {
    let dir = std::env::temp_dir().join(format!(
        "arr-tray-sec-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&dir).unwrap();

    // Symlink target must not be truncated or opened by try_acquire_tray_lock_at.
    let victim = dir.join("victim.txt");
    fs::write(&victim, "preserve").unwrap();
    let symlink_lock = dir.join("tray.lock");
    std::os::unix::fs::symlink(&victim, &symlink_lock).unwrap();
    assert!(try_acquire_tray_lock_at(&symlink_lock).is_err());
    assert_eq!(fs::read_to_string(&victim).unwrap(), "preserve");
    assert!(!is_lock_held(&symlink_lock));

    // Search-only (0311) fallback directory owned by current UID must repair cleanly to 0700.
    {
        use std::os::unix::fs::PermissionsExt;
        let search_only = dir.join("search-only-runtime");
        fs::create_dir(&search_only).unwrap();
        fs::set_permissions(&search_only, fs::Permissions::from_mode(0o311)).unwrap();
        ensure_private_dir_at_for_uid(&search_only, unsafe { libc::geteuid() }).unwrap();
        assert_eq!(
            fs::symlink_metadata(&search_only)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    // FIFO lock path must return false promptly; run inside a bounded subprocess
    // so a blocking-open regression fails on timeout instead of hanging the suite.
    let fifo = dir.join("fifo.lock");
    let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    let mut probe = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tray::process::tests::fifo_probe_subprocess_entry",
            "--nocapture",
        ])
        .env("ARR_FIFO_PROBE_PATH", &fifo)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        match probe.try_wait().unwrap() {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = probe.kill();
                let _ = probe.wait();
                panic!("is_lock_held blocked on FIFO past 3s deadline");
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    };
    assert!(status.success(), "FIFO probe subprocess failed: {status}");
    let mut stdout_txt = String::new();
    if let Some(mut out) = probe.stdout.take() {
        let _ = std::io::Read::read_to_string(&mut out, &mut stdout_txt);
    }
    assert!(
        stdout_txt.contains("FIFO_PROBE_OK"),
        "FIFO probe subprocess exited without executing probe: {stdout_txt:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tray_readiness_requires_ready_marker_and_resolves_relative_socket() {
    let dir = std::env::temp_dir().join(format!(
        "arr-tray-ready-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let proc_root = dir.join("proc");
    fs::create_dir_all(&proc_root).unwrap();
    let uid = unsafe { libc::getuid() };
    let pid = std::process::id() as i32;
    let fake_self = pid + 100_000;
    let tray_dir = proc_root.join(pid.to_string());
    fs::create_dir_all(&tray_dir).unwrap();
    fs::write(
        tray_dir.join("status"),
        format!("Name:\tagent-root-runn\nState:\tS (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    fs::write(
        tray_dir.join("cmdline"),
        b"/usr/local/bin/agent-root-runner\0tray\0",
    )
    .unwrap();

    let lock_path = dir.join("tray.lock");
    let mut lock = try_acquire_tray_lock_at(&lock_path).unwrap().unwrap();
    // Pre-spawn lock holds PID without readiness marker: not ready yet.
    assert_eq!(
        resolve_tray_pid_at(&lock_path, &proc_root, uid, fake_self),
        Some(pid)
    );
    assert_eq!(
        resolve_ready_tray_pid_at(&lock_path, &proc_root, uid, fake_self),
        None
    );

    // After tray.spawn() calls mark_ready(), restart readiness check succeeds.
    lock.mark_ready();
    assert_eq!(
        resolve_ready_tray_pid_at(&lock_path, &proc_root, uid, fake_self),
        Some(pid)
    );
    drop(lock);

    assert_eq!(
        resolve_captured_socket_arg(
            OsString::from("dev/runner.sock"),
            Some(Path::new("/var/tmp"))
        ),
        OsString::from("/var/tmp/dev/runner.sock")
    );
    assert_eq!(
        resolve_captured_socket_arg(
            OsString::from("/run/custom.sock"),
            Some(Path::new("/var/tmp"))
        ),
        OsString::from("/run/custom.sock")
    );
    assert_eq!(
        resolve_captured_env_sockets(
            vec![
                ("DISPLAY".into(), ":0".into()),
                ("AGENT_ROOT_RUNNER_SOCKET".into(), "dev/runner.sock".into()),
            ],
            Some(Path::new("/var/tmp")),
        ),
        (
            vec![
                ("DISPLAY".into(), ":0".into()),
                (
                    "AGENT_ROOT_RUNNER_SOCKET".into(),
                    "/var/tmp/dev/runner.sock".into()
                ),
            ],
            None,
        )
    );

    // Non-UTF-8 cwd + relative AGENT_ROOT_RUNNER_SOCKET must preserve exact raw bytes
    // via `socket_arg` instead of corrupting them with `to_string_lossy()`, while
    // keeping explicit CLI `--socket` precedence.
    let non_utf8_cwd = PathBuf::from(OsString::from_vec(b"/var/tmp/dir-\xff".to_vec()));
    let expected_non_utf8 = OsString::from_vec(b"/var/tmp/dir-\xff/dev/runner.sock".to_vec());
    let raw_env = b"DISPLAY=:0\0AGENT_ROOT_RUNNER_SOCKET=dev/runner.sock\0";
    let ctx_env_only = build_tray_restart_context(
        Some(raw_env),
        Some(b"/usr/local/bin/agent-root-runner\0tray\0"),
        Some(&non_utf8_cwd),
    );
    assert_eq!(ctx_env_only.env, vec![("DISPLAY".into(), ":0".into())]);
    assert_eq!(ctx_env_only.socket_arg, Some(expected_non_utf8.clone()));

    let ctx_cli_wins = build_tray_restart_context(
        Some(raw_env),
        Some(b"/usr/local/bin/agent-root-runner\0--socket\0/run/explicit.sock\0tray\0"),
        Some(&non_utf8_cwd),
    );
    assert_eq!(ctx_cli_wins.env, vec![("DISPLAY".into(), ":0".into())]);
    assert_eq!(
        ctx_cli_wins.socket_arg,
        Some(OsString::from("/run/explicit.sock"))
    );

    // Non-UTF-8 raw AGENT_ROOT_RUNNER_SOCKET in environ must also survive losslessly.
    let raw_non_utf8_env = b"DISPLAY=:0\0AGENT_ROOT_RUNNER_SOCKET=/var/tmp/dir-\xfe/runner.sock\0";
    let ctx_raw_env = build_tray_restart_context(
        Some(raw_non_utf8_env),
        Some(b"/usr/local/bin/agent-root-runner\0tray\0"),
        Some(Path::new("/var/tmp")),
    );
    assert_eq!(ctx_raw_env.env, vec![("DISPLAY".into(), ":0".into())]);
    assert_eq!(
        ctx_raw_env.socket_arg,
        Some(OsString::from_vec(
            b"/var/tmp/dir-\xfe/runner.sock".to_vec()
        ))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pidfd_handle_signals_bound_process_and_detects_exit() {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let handle = ValidatedProcHandle::open_for_test_pid(child.id() as i32)
        .expect("pidfd_open should succeed on Linux");
    assert!(!handle.has_exited());
    assert!(handle.send_signal(SIGTERM).unwrap());
    let _ = child.wait();
    assert!(handle.has_exited());
    // Signaling after exit reports Ok(false) (ESRCH), never signaling a recycled PID.
    assert!(!handle.send_signal(SIGTERM).unwrap());
}

#[test]
fn custom_duration_parser_rejects_invalid_strings_instead_of_mapping_to_unlimited() {
    use crate::tray::dialogs::parse_custom_duration_minutes;
    assert_eq!(parse_custom_duration_minutes(""), Ok(0));
    assert_eq!(parse_custom_duration_minutes("0"), Ok(0));
    assert_eq!(parse_custom_duration_minutes("15"), Ok(900));
    assert!(parse_custom_duration_minutes("15m").is_err());
    assert!(parse_custom_duration_minutes("-5").is_err());
    assert!(parse_custom_duration_minutes("abc").is_err());
    assert!(parse_custom_duration_minutes("99999").is_err());
}
