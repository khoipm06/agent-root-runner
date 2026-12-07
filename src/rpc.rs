use serde_json::{Map, Value, json};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_SOCKET: &str = "/run/agent-root-runner/runner.sock";
pub const MAX_BUFFER: usize = 10 * 1024 * 1024;
// A valid result can contain two 10 MiB streams, with JSON escaping expanding
// control bytes by up to 6x. Bound client-side response reads accordingly.
pub const MAX_RESPONSE: usize = 128 * 1024 * 1024;

fn default_user_socket() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_RUNTIME_DIR")
        && !x.is_empty()
    {
        return PathBuf::from(x).join("agent-root-runner/runner.sock");
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".local/state/agent-root-runner/runner.sock"))
        .unwrap_or_else(|| PathBuf::from("/tmp/agent-root-runner/runner.sock"))
}

fn select_client_socket(sys_socket: &Path, user_socket: &Path) -> PathBuf {
    if sys_socket.exists() {
        return sys_socket.to_path_buf();
    }
    if user_socket.exists() {
        return user_socket.to_path_buf();
    }
    sys_socket.to_path_buf()
}

pub fn resolve_daemon_socket(override_path: Option<&Path>) -> PathBuf {
    if let Some(p) = override_path {
        return absolute(p);
    }
    if let Ok(p) = std::env::var("AGENT_ROOT_RUNNER_SOCKET")
        && !p.is_empty()
    {
        return absolute(Path::new(&p));
    }
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from(DEFAULT_SOCKET);
    }
    default_user_socket()
}

pub fn resolve_socket(override_path: Option<&Path>) -> PathBuf {
    if let Some(p) = override_path {
        return absolute(p);
    }
    if let Ok(p) = std::env::var("AGENT_ROOT_RUNNER_SOCKET")
        && !p.is_empty()
    {
        return absolute(Path::new(&p));
    }
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from(DEFAULT_SOCKET);
    }
    select_client_socket(Path::new(DEFAULT_SOCKET), &default_user_socket())
}

pub fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.into()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    }
}

pub fn rpc(
    socket: &Path,
    method: &str,
    params: Map<String, Value>,
    timeout: Duration,
) -> Result<Value, String> {
    let mut client = RpcClient::new(socket.to_path_buf());
    client.call(method, params, timeout)
}

/// Persistent Unix-socket JSON-RPC client that reuses an open stream across
/// polls and transparently reconnects once when an idle or restarted peer
/// closes the socket.
pub struct RpcClient {
    socket: PathBuf,
    discover_default: bool,
    stream: Option<UnixStream>,
    next_id: u64,
}

fn method_is_idempotent_read(method: &str) -> bool {
    matches!(method, "ping" | "status" | "guardrails_status" | "logs")
}

/// Non-blocking check whether a cached Unix stream has already been closed or
/// errored by the peer before any bytes of a new request are written.
fn cached_stream_looks_dead(stream: &UnixStream) -> bool {
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN | libc::POLLRDHUP,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc > 0
        && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL | libc::POLLRDHUP)) != 0
}

impl RpcClient {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            discover_default: false,
            stream: None,
            next_id: 1,
        }
    }

    /// Create a client that pins explicit overrides (`--socket` or
    /// `AGENT_ROOT_RUNNER_SOCKET`), or re-discovers the default daemon socket on
    /// reconnect when running unprivileged without an override.
    pub fn from_override(override_path: Option<&Path>) -> Self {
        let explicit = override_path.is_some()
            || std::env::var("AGENT_ROOT_RUNNER_SOCKET").is_ok_and(|p| !p.is_empty())
            || unsafe { libc::geteuid() } == 0;
        Self {
            socket: resolve_socket(override_path),
            discover_default: !explicit,
            stream: None,
            next_id: 1,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    pub fn call(
        &mut self,
        method: &str,
        params: Map<String, Value>,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let req = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});

        if let Some(ref stream) = self.stream
            && cached_stream_looks_dead(stream)
        {
            self.stream = None;
        }

        if self.stream.is_some() {
            match self.exchange(&req, timeout) {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    self.stream = None;
                    // Never replay a state-changing request that may already
                    // have been accepted by the previous daemon (especially
                    // when reconnect could discover a different socket).
                    if !method_is_idempotent_read(method) {
                        return Err(format!("{err} (request outcome uncertain; not replayed)"));
                    }
                }
            }
        }

        self.connect()?;
        match self.exchange(&req, timeout) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                self.stream = None;
                if !method_is_idempotent_read(method) {
                    Err(format!("{err} (request outcome uncertain; not replayed)"))
                } else {
                    Err(err)
                }
            }
        }
    }

    fn connect(&mut self) -> Result<(), String> {
        if self.discover_default {
            self.socket = resolve_socket(None);
        }
        let s = UnixStream::connect(&self.socket).map_err(|e| {
            format!(
                "Cannot connect to daemon at {}. Is it running? ({e})",
                self.socket.display()
            )
        })?;
        self.stream = Some(s);
        Ok(())
    }

    fn exchange(&mut self, req: &Value, timeout: Duration) -> Result<Value, String> {
        let s = self
            .stream
            .as_mut()
            .ok_or_else(|| "Socket stream is not connected".to_string())?;
        s.set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        send_json_line(s, req).map_err(|e| format!("Daemon communication failed: {e}"))?;
        let mut line = Vec::new();
        BufReader::new(&*s)
            .take((MAX_RESPONSE + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?;
        if line.is_empty() {
            return Err("Daemon closed connection unexpectedly.".into());
        }
        if line.len() > MAX_RESPONSE {
            return Err("Response exceeded maximum output buffer limit".into());
        }
        serde_json::from_slice(&line).map_err(|e| format!("Malformed response from daemon: {e}"))
    }
}

/// Map a daemon JSON-RPC error code to the CLI exit status. Invalid params
/// (-32602) is a usage error and exits 2, not the generic internal-error 128.
pub fn daemon_error_exit(code: i64) -> i32 {
    match code {
        -32001 => 125,
        -32002 => 126,
        -32003 => 1,
        -32004 => 124,
        -32602 => 2,
        _ => 128,
    }
}

/// Read a bounded JSON-RPC line for daemon client connections that close
/// immediately on oversized frames (no draining wait for a trailing newline).
pub fn read_limited_line<R: BufRead>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    read_limited_line_mode(reader, MAX_BUFFER, false)
}

/// Read a bounded JSON-RPC line and resynchronize past the trailing newline on
/// overflow so long-lived stdio framing (e.g. MCP) can process subsequent frames.
pub fn read_limited_line_with<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Option<Vec<u8>>> {
    read_limited_line_mode(reader, limit, true)
}

fn read_limited_line_mode<R: BufRead>(
    reader: &mut R,
    limit: usize,
    resync_to_newline: bool,
) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        let n = buf
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(buf.len());
        line.extend_from_slice(&buf[..n]);
        reader.consume(n);
        if line.len() > limit {
            if resync_to_newline && line.last() != Some(&b'\n') {
                let _ = discard_until_newline(reader);
            }
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        if line.last() == Some(&b'\n') {
            return Ok(Some(line));
        }
    }
}

fn discard_until_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        let (n, saw_newline) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if n == 0 {
            return Ok(());
        }
        reader.consume(n);
        if saw_newline {
            return Ok(());
        }
    }
}

/// Write a single newline-delimited JSON message over a Unix stream using
/// `MSG_NOSIGNAL` so a closed peer returns `BrokenPipe` instead of raising
/// `SIGPIPE` when process disposition is `SIG_DFL`.
pub fn send_json_line(stream: &UnixStream, value: &Value) -> io::Result<()> {
    let mut buf = serde_json::to_vec(value).map_err(io::Error::other)?;
    buf.push(b'\n');
    let fd = stream.as_raw_fd();
    let mut written = 0;
    while written < buf.len() {
        let rc = unsafe {
            libc::send(
                fd,
                buf[written..].as_ptr().cast::<libc::c_void>(),
                buf.len() - written,
                libc::MSG_NOSIGNAL,
            )
        };
        if rc > 0 {
            written += rc as usize;
        } else if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "socket write returned 0",
            ));
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

pub fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

pub fn rpc_error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut error = json!({"code":code,"message":message.into()});
    if let Some(d) = data {
        error["data"] = d;
    }
    json!({"jsonrpc":"2.0","id":id,"error":error})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::thread;

    #[test]
    fn invalid_params_maps_to_usage_exit_code_two() {
        assert_eq!(daemon_error_exit(-32602), 2);
        assert_eq!(daemon_error_exit(-32001), 125);
        assert_eq!(daemon_error_exit(-32002), 126);
        assert_eq!(daemon_error_exit(-32003), 1);
        assert_eq!(daemon_error_exit(-32004), 124);
        assert_eq!(daemon_error_exit(-32603), 128);
        assert_eq!(daemon_error_exit(0), 128);
    }

    #[test]
    fn rpc_client_reuses_persistent_stream_and_reconnects_after_drop() {
        let dir = std::env::temp_dir().join(format!(
            "arr-rpc-client-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("runner.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();

        let server = thread::spawn(move || {
            // Connection 1: serve two sequential requests on the same stream, then close.
            let (mut s1, _) = listener.accept().unwrap();
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            for _ in 0..2 {
                let mut line = String::new();
                r1.read_line(&mut line).unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                writeln!(s1, "{}", rpc_result(req["id"].clone(), json!({"seq": 1}))).unwrap();
            }
            drop(r1);
            drop(s1);

            // Connection 2: client transparently reconnects for request 3.
            let (mut s2, _) = listener.accept().unwrap();
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            let mut line = String::new();
            r2.read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            writeln!(s2, "{}", rpc_result(req["id"].clone(), json!({"seq": 2}))).unwrap();
        });

        let mut client = RpcClient::new(sock.clone());
        let first = client
            .call("ping", Map::new(), Duration::from_secs(2))
            .unwrap();
        let second = client
            .call("ping", Map::new(), Duration::from_secs(2))
            .unwrap();
        assert_eq!(first["result"]["seq"], 1);
        assert_eq!(second["result"]["seq"], 1);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let third = client
            .call("ping", Map::new(), Duration::from_secs(2))
            .unwrap();
        assert_eq!(third["result"]["seq"], 2);
        assert_eq!(accepts.load(Ordering::SeqCst), 2);

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn send_json_line_returns_broken_pipe_without_raising_sigpipe() {
        let (a, b) = UnixStream::pair().unwrap();
        drop(b);
        let err = send_json_line(&a, &json!({"ping": true})).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn client_socket_selector_defaults_to_system_socket_unless_user_socket_is_live() {
        let dir = std::env::temp_dir().join(format!(
            "arr-sock-sel-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sys_sock = dir.join("sys-runner.sock");
        let user_sock = dir.join("user-runner.sock");

        // When neither socket exists (daemon stopped or mid-restart), default to system socket.
        assert_eq!(select_client_socket(&sys_sock, &user_sock), sys_sock);

        // When only an unprivileged dev daemon is bound, connect to the user socket.
        let _u = UnixListener::bind(&user_sock).unwrap();
        assert_eq!(select_client_socket(&sys_sock, &user_sock), user_sock);

        // When the system daemon socket exists, prefer it over a leftover user socket.
        let _s = UnixListener::bind(&sys_sock).unwrap();
        assert_eq!(select_client_socket(&sys_sock, &user_sock), sys_sock);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_line_reader_rejects_oversized_without_draining_stream() {
        // Exercise the actual daemon-facing `read_limited_line` (> MAX_BUFFER)
        // to ensure it rejects immediately without draining through the newline.
        let mut big = vec![b'x'; MAX_BUFFER + 128 * 1024];
        big.extend_from_slice(b"TAIL\nnext\n");
        let mut daemon_reader = BufReader::with_capacity(64 * 1024, io::Cursor::new(big));
        let err = read_limited_line(&mut daemon_reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let pos = daemon_reader.get_ref().position() as usize;
        assert!(
            pos < MAX_BUFFER + 128 * 1024,
            "daemon reader drained past MAX_BUFFER toward newline (pos={pos})"
        );
        let mut rest = Vec::new();
        daemon_reader.read_to_end(&mut rest).unwrap();
        assert!(
            rest.ends_with(b"TAIL\nnext\n"),
            "daemon reader unexpectedly drained past the oversized frame's newline"
        );

        let mut data = vec![b'x'; 200];
        data.extend_from_slice(b"TAIL\nnext\n");
        let mut reader2 = BufReader::with_capacity(16, io::Cursor::new(data));
        let err2 = read_limited_line_with(&mut reader2, 64).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        let next = read_limited_line_with(&mut reader2, 64).unwrap().unwrap();
        assert_eq!(next, b"next\n");
    }

    #[test]
    fn rpc_client_does_not_replay_state_changing_call_after_lost_reply() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!(
            "arr-rpc-noreplay-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("runner.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let exec_calls = Arc::new(AtomicUsize::new(0));
        let exec_calls_srv = exec_calls.clone();
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = done.clone();

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            // 1. Answer initial read-only ping cleanly so stream stays cached.
            reader.read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            send_json_line(
                &writer,
                &rpc_result(req["id"].clone(), json!({"pong": true})),
            )
            .unwrap();

            // 2. Receive state-changing exec, count it, and drop without replying.
            line.clear();
            reader.read_line(&mut line).unwrap();
            let req2: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req2["method"], "exec");
            exec_calls_srv.fetch_add(1, Ordering::SeqCst);
            drop(writer);
            drop(reader);

            // 3. Keep listener open to catch any forbidden reconnect/replay attempt
            // and also handle a subsequent fresh-connection mutation test.
            listener.set_nonblocking(true).unwrap();
            let observe_until = std::time::Instant::now() + Duration::from_secs(3);
            while !done_srv.load(Ordering::SeqCst) && std::time::Instant::now() < observe_until {
                if let Ok((s2, _)) = listener.accept() {
                    let _ = s2.set_nonblocking(false);
                    let mut r2 = BufReader::new(s2);
                    let mut l2 = String::new();
                    if r2.read_line(&mut l2).unwrap_or(0) > 0
                        && let Ok(v) = serde_json::from_str::<Value>(&l2)
                        && v["method"] == "exec"
                    {
                        exec_calls_srv.fetch_add(1, Ordering::SeqCst);
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let mut client = RpcClient::new(sock.clone());
        client
            .call("ping", Map::new(), Duration::from_secs(2))
            .unwrap();
        let err = client
            .call("exec", Map::new(), Duration::from_secs(2))
            .unwrap_err();
        assert!(
            err.contains("not replayed"),
            "cached-connection mutation failure must report uncertain outcome: {err}"
        );
        // Wait briefly while listener is still open to verify no second exec arrives.
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            exec_calls.load(Ordering::SeqCst),
            1,
            "state-changing exec must not be replayed on reconnect"
        );

        // Fresh connection losing its reply must also report uncertain outcome.
        let mut fresh = RpcClient::new(sock);
        let fresh_err = fresh
            .call("exec", Map::new(), Duration::from_secs(2))
            .unwrap_err();
        assert!(
            fresh_err.contains("not replayed"),
            "fresh-connection mutation failure must also report uncertain outcome: {fresh_err}"
        );
        done.store(true, Ordering::SeqCst);
        server.join().unwrap();
        assert_eq!(exec_calls.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
