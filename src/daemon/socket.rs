use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::Peer;

pub(super) fn prepare_socket(path: &Path) -> Result<(), String> {
    let parent = path.parent().ok_or("socket path has no parent directory")?;
    prepare_socket_parent(parent, unsafe { libc::geteuid() } == 0)?;
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if !md.file_type().is_socket() {
                return Err(format!(
                    "Path {} exists and is not a socket file.",
                    path.display()
                ));
            }
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(format!(
                        "Active daemon already listening on {}",
                        path.display()
                    ));
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ECONNREFUSED) | Some(libc::ENOENT)
                    ) =>
                {
                    fs::remove_file(path).map_err(|e| {
                        format!("Cannot remove stale socket {}: {e}", path.display())
                    })?
                }
                Err(e) => {
                    return Err(format!(
                        "Cannot verify existing socket {}: {e}",
                        path.display()
                    ));
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Cannot inspect socket path {}: {e}",
                path.display()
            ));
        }
    }
    Ok(())
}

pub(super) fn bind_socket(path: &Path) -> Result<UnixListener, String> {
    bind_socket_with_mode(path, unsafe { libc::geteuid() } == 0)
}

pub(crate) fn bind_socket_with_mode(
    path: &Path,
    root_daemon: bool,
) -> Result<UnixListener, String> {
    // Non-root sockets stay owner-only (0600) so an existing 0750 parent never
    // grants another group member connect/management access. Root system
    // sockets keep 0660 for the configured management group.
    let umask = UmaskGuard::set(if root_daemon { 0o117 } else { 0o177 });
    let listener =
        UnixListener::bind(path).map_err(|e| format!("Cannot bind {}: {e}", path.display()))?;
    drop(umask);
    Ok(listener)
}

struct UmaskGuard(libc::mode_t);
impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        Self(unsafe { libc::umask(mask) })
    }
}
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.0);
        }
    }
}

pub(crate) enum AcceptErrorPolicy {
    Continue,
    Fatal,
}

pub(crate) fn accept_error_policy(error: &io::Error) -> AcceptErrorPolicy {
    match error.raw_os_error() {
        Some(libc::EMFILE)
        | Some(libc::ENFILE)
        | Some(libc::ENOMEM)
        | Some(libc::ENOBUFS)
        | Some(libc::EAGAIN)
        | Some(libc::ECONNABORTED)
        | Some(libc::EINTR) => AcceptErrorPolicy::Continue,
        None => match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => AcceptErrorPolicy::Continue,
            _ => AcceptErrorPolicy::Fatal,
        },
        _ => AcceptErrorPolicy::Fatal,
    }
}

pub(crate) struct ConnectionLimiter {
    active: AtomicUsize,
    max: usize,
}
impl ConnectionLimiter {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max,
        }
    }
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<ConnectionGuard> {
        let previous = self.active.fetch_add(1, Ordering::SeqCst);
        if previous >= self.max {
            self.active.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(ConnectionGuard {
                limiter: self.clone(),
            })
        }
    }
}
pub(crate) struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SocketIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

pub(crate) fn socket_identity(path: &Path) -> io::Result<SocketIdentity> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a socket file",
        ));
    }
    Ok(SocketIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

pub(crate) fn remove_owned_socket(path: &Path, ident: &SocketIdentity) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_socket()
                && metadata.dev() == ident.dev
                && metadata.ino() == ident.ino =>
        {
            fs::remove_file(path).is_ok()
        }
        _ => false,
    }
}

fn validate_existing_non_root_socket_parent(
    parent: &Path,
    metadata: &fs::Metadata,
) -> Result<(), String> {
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "Socket parent must be a real directory: {}",
            parent.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(format!(
            "Socket parent {} must be owned by uid {euid}",
            parent.display()
        ));
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(format!(
            "Existing socket parent {} is group/world writable; refusing to modify permissions",
            parent.display()
        ));
    }
    Ok(())
}

fn fchmod_created_socket_parent(parent: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| format!("Invalid socket directory path: {}", parent.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "Cannot validate created socket directory {}: {}",
            parent.display(),
            io::Error::last_os_error()
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe { libc::fstat(fd, &mut st) };
    let euid = unsafe { libc::geteuid() };
    if stat_rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != euid {
        unsafe { libc::close(fd) };
        return Err(format!(
            "Created socket directory {} failed ownership validation",
            parent.display()
        ));
    }
    let chmod_rc = unsafe { libc::fchmod(fd, 0o700) };
    let err = io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if chmod_rc != 0 {
        return Err(format!(
            "Cannot secure socket directory {}: {err}",
            parent.display()
        ));
    }
    Ok(())
}

pub(crate) fn prepare_socket_parent(parent: &Path, root_daemon: bool) -> Result<(), String> {
    if root_daemon {
        return validate_root_socket_parent(parent);
    }
    match fs::symlink_metadata(parent) {
        Ok(metadata) => validate_existing_non_root_socket_parent(parent, &metadata),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            use std::os::unix::fs::DirBuilderExt;
            if let Some(grandparent) = parent.parent()
                && !grandparent.as_os_str().is_empty()
                && !grandparent.exists()
            {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(grandparent)
                    .map_err(|e| {
                        format!(
                            "Cannot create socket parent ancestor {}: {e}",
                            grandparent.display()
                        )
                    })?;
            }
            match fs::DirBuilder::new().mode(0o700).create(parent) {
                Ok(()) => fchmod_created_socket_parent(parent),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(parent).map_err(|err| {
                        format!(
                            "Cannot inspect socket directory {}: {err}",
                            parent.display()
                        )
                    })?;
                    validate_existing_non_root_socket_parent(parent, &metadata)
                }
                Err(e) => Err(format!(
                    "Cannot create socket directory {}: {e}",
                    parent.display()
                )),
            }
        }
        Err(e) => Err(format!(
            "Cannot inspect socket directory {}: {e}",
            parent.display()
        )),
    }
}

fn validate_root_socket_parent(parent: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "Root daemon requires an existing managed socket directory {}: {e}",
            parent.display()
        )
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "Root daemon socket parent must be a real directory: {}",
            parent.display()
        ));
    }
    if !root_socket_directory_is_safe(metadata.uid(), metadata.permissions().mode()) {
        return Err(format!(
            "Root daemon socket parent must be root-owned and not group/world writable: {}",
            parent.display()
        ));
    }
    let canonical = fs::canonicalize(parent)
        .map_err(|e| format!("Cannot resolve socket parent {}: {e}", parent.display()))?;
    if canonical != parent {
        return Err(format!(
            "Root daemon socket parent must not traverse symlinks or dot segments: {}",
            parent.display()
        ));
    }
    let mut ancestor = canonical.as_path();
    loop {
        let metadata = fs::symlink_metadata(ancestor).map_err(|e| {
            format!(
                "Cannot inspect socket parent ancestor {}: {e}",
                ancestor.display()
            )
        })?;
        let mode = metadata.permissions().mode();
        if !writable_socket_ancestor_is_safe(metadata.uid(), mode) {
            return Err(format!(
                "Root daemon socket path traverses an unsafe writable ancestor: {}",
                ancestor.display()
            ));
        }
        let Some(next) = ancestor.parent() else {
            break;
        };
        if next == ancestor {
            break;
        }
        ancestor = next;
    }
    Ok(())
}

pub(crate) fn root_socket_directory_is_safe(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

pub(crate) fn writable_socket_ancestor_is_safe(uid: u32, mode: u32) -> bool {
    uid == 0 && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

pub(super) fn peer(stream: &UnixStream) -> Peer {
    let mut c = libc::ucred {
        pid: -1,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut c as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || (len as usize) < std::mem::size_of::<libc::ucred>() {
        return Peer {
            pid: -1,
            uid: u32::MAX,
            gid: u32::MAX,
            comm: "[unresolved]".into(),
        };
    }
    let comm = fs::read_to_string(format!("/proc/{}/comm", c.pid))
        .unwrap_or_else(|_| "[exited]".into())
        .trim()
        .to_string();
    Peer {
        pid: c.pid,
        uid: c.uid,
        gid: c.gid,
        comm,
    }
}
