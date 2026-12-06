#![allow(dead_code)]

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const BIN: &str = env!("CARGO_BIN_EXE_agent-root-runner");

pub fn spawn_daemon_at(socket: &Path, audit: &Path, allow_user_arm: bool) -> Child {
    let mut c = Command::new(BIN);
    c.arg("daemon")
        .arg("--socket")
        .arg(socket)
        .arg("--audit-log")
        .arg(audit)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if allow_user_arm && unsafe { libc::geteuid() } != 0 {
        c.arg("--allow-user-arm");
    }
    c.spawn().unwrap()
}

pub struct Harness {
    pub dir: PathBuf,
    pub socket: PathBuf,
    pub audit: PathBuf,
    pub child: Child,
}
fn harness_base_dir() -> PathBuf {
    // Under root, `/tmp` is world-writable and fails root mutation ancestor
    // guardrails; use root-owned `/run` so normal root probes stay executable.
    if unsafe { libc::geteuid() } == 0
        && let Ok(meta) = fs::symlink_metadata("/run")
        && meta.is_dir()
        && meta.uid() == 0
        && (meta.permissions().mode() & 0o022) == 0
    {
        return PathBuf::from("/run");
    }
    std::env::temp_dir()
}

impl Harness {
    pub fn start(allow_user_arm: bool) -> Self {
        let dir = harness_base_dir().join(format!(
            "arr-native-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.join("runner.sock");
        let audit = dir.join("audit.log");
        let child = spawn_daemon_at(&socket, &audit, allow_user_arm);
        let mut h = Self {
            dir,
            socket,
            audit,
            child,
        };
        let until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < until {
            if h.child.try_wait().unwrap().is_some() {
                panic!("native daemon exited before becoming ready")
            }
            if h.socket.exists() && call(&h.socket, "ping", json!({})).is_ok() {
                return h;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("native daemon socket did not become ready")
    }
    pub fn arm(&self, duration: u64, quota: Option<u64>) -> Value {
        let p = match quota {
            Some(q) => json!({"quota": q}),
            None => json!({"duration_seconds": duration}),
        };
        let r = call(&self.socket, "arm", p).unwrap();
        assert!(r.get("error").is_none(), "arm failed: {r}");
        r["result"].clone()
    }
    pub fn arm_forever(&self) -> Value {
        let r = call(&self.socket, "arm", json!({"forever": true})).unwrap();
        assert!(r.get("error").is_none(), "arm forever failed: {r}");
        r["result"].clone()
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(self.child.id() as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if self.child.try_wait().ok().flatten().is_some() {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}
pub fn call(socket: &Path, method: &str, params: Value) -> Result<Value, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    writeln!(
        s,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})
    )
    .map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(s)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&line).map_err(|e| e.to_string())
}
