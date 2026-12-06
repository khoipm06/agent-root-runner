use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use ksni::blocking::TrayMethods;
use ksni::menu::*;
use ksni::{Category, Status, ToolTip};
use serde_json::Map;
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};

mod dialogs;
mod lock;
mod process;
use self::dialogs::*;
pub(crate) use self::lock::validate_and_repair_private_dir_0700;
pub use self::lock::{is_tray_running_for_uid, try_acquire_tray_lock};
pub use self::process::*;

#[derive(Clone, Debug)]
pub struct RootRunnerTray {
    socket: PathBuf,
    available: bool,
    armed: bool,
    forever: bool,
    remaining_seconds: Option<u64>,
    quota_remaining: Option<u64>,
    commands_executed: u64,
    policy_known: bool,
    danger_mode: bool,
    disabled_guardrails_count: usize,
}

impl RootRunnerTray {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            available: false,
            armed: false,
            forever: false,
            remaining_seconds: None,
            quota_remaining: None,
            commands_executed: 0,
            policy_known: true,
            danger_mode: false,
            disabled_guardrails_count: 0,
        }
    }
}

impl ksni::Tray for RootRunnerTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "agent-root-runner-tray".into()
    }

    fn category(&self) -> Category {
        Category::SystemServices
    }

    fn title(&self) -> String {
        if !self.available {
            "Agent Root Runner (Offline)".into()
        } else if self.armed {
            let suffix = if !self.policy_known {
                " [POLICY?]"
            } else if self.danger_mode {
                " [DANGER]"
            } else if self.disabled_guardrails_count > 0 {
                " [BYPASS]"
            } else {
                ""
            };
            if self.forever {
                format!("ARMED (Unlimited){suffix}")
            } else if let Some(rem) = self.remaining_seconds {
                format!("ARMED ({rem}s){suffix}")
            } else if let Some(q) = self.quota_remaining {
                format!("ARMED ({q} cmds){suffix}")
            } else {
                format!("ARMED{suffix}")
            }
        } else {
            "DISARMED".into()
        }
    }

    fn icon_name(&self) -> String {
        if self.armed {
            if !self.policy_known {
                "security-medium".into()
            } else if self.danger_mode {
                "dialog-warning".into()
            } else if self.disabled_guardrails_count > 0 {
                "security-medium".into()
            } else {
                "security-high".into()
            }
        } else {
            "security-low".into()
        }
    }

    fn status(&self) -> Status {
        Status::Active
    }

    fn tool_tip(&self) -> ToolTip {
        let description = if !self.available {
            "Daemon is unreachable".into()
        } else if self.armed {
            let limit_str = if self.forever {
                "Unlimited (no time or command limit)".into()
            } else if let Some(rem) = self.remaining_seconds {
                format!("{rem}s remaining\nUnlimited commands")
            } else if let Some(q) = self.quota_remaining {
                format!("{q} commands left\nUnlimited time")
            } else {
                "Active session".into()
            };
            let gr_str = if !self.policy_known {
                "Guardrail policy unavailable".into()
            } else if self.danger_mode {
                "Dangerous Mode: all guardrails skipped".into()
            } else if self.disabled_guardrails_count > 0 {
                format!("{} guardrail(s) disabled", self.disabled_guardrails_count)
            } else {
                "All guardrails active".into()
            };
            format!("Privileged execution enabled\n{limit_str}\n{gr_str}")
        } else {
            "Privileged execution is disabled".into()
        };

        ToolTip {
            icon_name: self.icon_name(),
            icon_pixmap: Vec::new(),
            title: "Agent Root Runner".into(),
            description,
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();

        let status_label = if !self.available {
            "Status: Daemon Offline".to_string()
        } else if self.armed {
            if self.forever {
                "Status: ARMED (Unlimited)".to_string()
            } else if let Some(rem) = self.remaining_seconds {
                format!("Status: ARMED ({rem}s left · Unlimited commands)")
            } else if let Some(q) = self.quota_remaining {
                format!("Status: ARMED ({q} commands left · Unlimited time)")
            } else {
                "Status: ARMED".to_string()
            }
        } else {
            "Status: DISARMED".to_string()
        };

        items.push(
            StandardItem {
                label: status_label,
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        if self.armed {
            let gr_label = if !self.policy_known {
                "Guardrails: Unknown (query failed)".to_string()
            } else if self.danger_mode {
                "Guardrails: Dangerous Mode (All Off)".to_string()
            } else if self.disabled_guardrails_count > 0 {
                format!("Guardrails: {} disabled", self.disabled_guardrails_count)
            } else {
                "Guardrails: Full Protection".to_string()
            };
            items.push(
                StandardItem {
                    label: gr_label,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        let sock_gui = self.socket.clone();
        items.push(
            StandardItem {
                label: "Open Control Center...".into(),
                icon_name: "preferences-system".into(),
                activate: Box::new(move |_| {
                    spawn_gui(&sock_gui);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        if self.armed {
            if self.remaining_seconds.is_some() {
                let sock_5 = self.socket.clone();
                items.push(
                    StandardItem {
                        label: "Extend (+5 minutes)".into(),
                        icon_name: "document-revert".into(),
                        activate: Box::new(move |_| {
                            spawn_extend(&sock_5, &["--seconds", "300"]);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );

                let sock_15 = self.socket.clone();
                items.push(
                    StandardItem {
                        label: "Extend (+15 minutes)".into(),
                        icon_name: "document-revert".into(),
                        activate: Box::new(move |_| {
                            spawn_extend(&sock_15, &["--seconds", "900"]);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );

                let sock_ext_custom = self.socket.clone();
                items.push(
                    StandardItem {
                        label: "Extend (Custom minutes...)".into(),
                        icon_name: "configure".into(),
                        activate: Box::new(move |_| {
                            prompt_custom_extend(sock_ext_custom.clone(), true);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            } else if self.quota_remaining.is_some() {
                let sock_q5 = self.socket.clone();
                items.push(
                    StandardItem {
                        label: "Extend (+5 commands)".into(),
                        icon_name: "list-add".into(),
                        activate: Box::new(move |_| {
                            spawn_extend(&sock_q5, &["--quota", "5"]);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );

                let sock_q10 = self.socket.clone();
                items.push(
                    StandardItem {
                        label: "Extend (+10 commands)".into(),
                        icon_name: "list-add".into(),
                        activate: Box::new(move |_| {
                            spawn_extend(&sock_q10, &["--quota", "10"]);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );

                let sock_ext_custom = self.socket.clone();
                items.push(
                    StandardItem {
                        label: "Extend (Custom commands...)".into(),
                        icon_name: "configure".into(),
                        activate: Box::new(move |_| {
                            prompt_custom_extend(sock_ext_custom.clone(), false);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }

            if self.policy_known {
                if self.danger_mode || self.disabled_guardrails_count > 0 {
                    let sock_restore = self.socket.clone();
                    items.push(
                        StandardItem {
                            label: "Restore All Guardrails".into(),
                            icon_name: "security-high".into(),
                            activate: Box::new(move |_| {
                                spawn_guardrails(&sock_restore, &["reset"]);
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                } else {
                    let sock_danger = self.socket.clone();
                    items.push(
                        StandardItem {
                            label: "Dangerous Mode (Skip All Guardrails)...".into(),
                            icon_name: "dialog-warning".into(),
                            activate: Box::new(move |_| {
                                prompt_tray_danger_mode(sock_danger.clone());
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
            }

            let sock = self.socket.clone();
            items.push(
                StandardItem {
                    label: "Disarm".into(),
                    icon_name: "security-low".into(),
                    activate: Box::new(move |_| {
                        let _ =
                            crate::rpc::rpc(&sock, "disarm", Map::new(), Duration::from_secs(5));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        } else {
            let sock_5 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (5 minutes)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_5, &["--duration", "300"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_15 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (15 minutes)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_15, &["--duration", "900"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_q5 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (5 commands)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_q5, &["--quota", "5"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_q10 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (10 commands)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_q10, &["--quota", "10"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_forever = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (Unlimited)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_forever, &["--forever"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_custom = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (Custom...)".into(),
                    icon_name: "configure".into(),
                    activate: Box::new(move |_| {
                        prompt_custom_arm(sock_custom.clone());
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        items.push(
            StandardItem {
                label: "Quit Tray".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|_| {
                    std::process::exit(0);
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

pub fn run_tray(socket_override: Option<&Path>) -> Result<i32, String> {
    if unsafe { libc::geteuid() } == 0 || unsafe { libc::getuid() } == 0 {
        return Err("System tray indicator cannot run as root.".into());
    }
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let mut lock = match try_acquire_tray_lock()? {
        Some(lock) => lock,
        None => {
            println!("Agent Root Runner tray indicator is already running.");
            return Ok(0);
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let _ = flag::register(SIGTERM, stop.clone());
    let _ = flag::register(SIGINT, stop.clone());

    let mut client = crate::rpc::RpcClient::from_override(socket_override);
    let tray = RootRunnerTray::new(client.socket_path().to_path_buf());

    let handle = tray
        .spawn()
        .map_err(|e| format!("Failed to spawn system tray indicator: {e}"))?;
    lock.mark_ready();
    let _lock = lock;

    println!("Agent Root Runner system tray indicator started.");

    let mut notified_session_id: Option<String> = None;
    let mut notified_expiry = false;

    while !stop.load(Ordering::Relaxed) {
        if handle.is_closed() {
            break;
        }

        let resp = client.call("status", Map::new(), Duration::from_secs(2));
        let status_socket = client.socket_path().to_path_buf();
        let gr_resp = client
            .call("guardrails_status", Map::new(), Duration::from_secs(2))
            .ok();
        let active_socket = client.socket_path().to_path_buf();
        let same_daemon = active_socket == status_socket;

        if same_daemon {
            let mut status_sid: Option<String> = None;
            if let Ok(v) = &resp
                && let Some(res) = v.get("result")
            {
                let is_armed = res["is_armed"].as_bool().unwrap_or(false);
                let session_id = res["session_id"].as_str().map(|s| s.to_string());
                status_sid = session_id.clone();
                if session_id != notified_session_id {
                    notified_session_id = session_id;
                    notified_expiry = false;
                }

                if is_armed
                    && !res["forever"].as_bool().unwrap_or(false)
                    && let Some(rem) = res["remaining_seconds"].as_f64()
                {
                    if rem <= 60.0 && !notified_expiry {
                        send_desktop_notification(
                            "Agent Root Runner: ARM Expiring Soon",
                            "Privileged access will expire in less than 1 minute. Click tray to extend.",
                            "critical",
                        );
                        notified_expiry = true;
                    } else if rem > 60.0 {
                        notified_expiry = false;
                    }
                }
            }

            let verified_policy = gr_resp
                .as_ref()
                .and_then(|v| v.get("result"))
                .and_then(|gr| {
                    let gr_armed = gr["is_armed"].as_bool()?;
                    let gr_sid = gr["session_id"].as_str().map(str::to_string);
                    Some((
                        gr_armed,
                        gr_sid,
                        gr["danger_mode"].as_bool().unwrap_or(false),
                        gr["disabled_categories"]
                            .as_array()
                            .map(Vec::len)
                            .unwrap_or(0),
                    ))
                });

            let updated = handle.update(|tray| {
                tray.socket = active_socket.clone();
                match resp {
                    Ok(v) => {
                        if let Some(res) = v.get("result") {
                            tray.available = true;
                            tray.armed = res["is_armed"].as_bool().unwrap_or(false);
                            tray.forever = res["forever"].as_bool().unwrap_or(false);
                            tray.remaining_seconds =
                                res["remaining_seconds"].as_f64().map(|v| v.round() as u64);
                            tray.quota_remaining = res["quota_remaining"].as_u64();
                            tray.commands_executed = res["commands_executed"].as_u64().unwrap_or(0);
                            if !tray.armed {
                                tray.policy_known = true;
                                tray.danger_mode = false;
                                tray.disabled_guardrails_count = 0;
                            } else if let Some((gr_armed, gr_sid, danger_mode, disabled_count)) =
                                verified_policy.as_ref()
                                && *gr_armed
                                && status_sid.is_some()
                                && *gr_sid == status_sid
                            {
                                tray.policy_known = true;
                                tray.danger_mode = *danger_mode;
                                tray.disabled_guardrails_count = *disabled_count;
                            } else {
                                tray.policy_known = false;
                                tray.danger_mode = false;
                                tray.disabled_guardrails_count = 0;
                            }
                        } else {
                            tray.available = false;
                            tray.armed = false;
                            tray.forever = false;
                            tray.remaining_seconds = None;
                            tray.quota_remaining = None;
                            tray.policy_known = true;
                            tray.danger_mode = false;
                            tray.disabled_guardrails_count = 0;
                        }
                    }
                    Err(_) => {
                        tray.available = false;
                        tray.armed = false;
                        tray.forever = false;
                        tray.remaining_seconds = None;
                        tray.quota_remaining = None;
                        tray.policy_known = true;
                        tray.danger_mode = false;
                        tray.disabled_guardrails_count = 0;
                    }
                }
            });

            if updated.is_none() {
                break;
            }
        } else {
            // Reconnected to a different daemon between status and guardrails_status:
            // discard mixed responses and immediately invalidate old daemon state.
            notified_session_id = None;
            notified_expiry = false;
            let updated = handle.update(|tray| {
                tray.socket = active_socket.clone();
                tray.available = false;
                tray.armed = false;
                tray.forever = false;
                tray.remaining_seconds = None;
                tray.quota_remaining = None;
                tray.policy_known = false;
                tray.danger_mode = false;
                tray.disabled_guardrails_count = 0;
            });
            if updated.is_none() {
                break;
            }
        }

        for _ in 0..20 {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    handle.shutdown().wait();
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksni::Tray;

    #[test]
    fn armed_tray_menu_shows_only_extensions_matching_active_limit_mode() {
        let collect_labels = |tray: &RootRunnerTray| -> Vec<String> {
            tray.menu()
                .into_iter()
                .filter_map(|item| match item {
                    MenuItem::Standard(s) => Some(s.label),
                    _ => None,
                })
                .collect()
        };

        let mut unlimited = RootRunnerTray::new(PathBuf::from("/tmp/arr-test.sock"));
        unlimited.available = true;
        unlimited.armed = true;
        unlimited.forever = true;
        let unlimited_labels = collect_labels(&unlimited);
        assert!(
            !unlimited_labels.iter().any(|l| l.starts_with("Extend")),
            "unlimited session should not expose extend items: {unlimited_labels:?}"
        );

        let mut timed = RootRunnerTray::new(PathBuf::from("/tmp/arr-test.sock"));
        timed.available = true;
        timed.armed = true;
        timed.remaining_seconds = Some(300);
        let timed_ext: Vec<String> = collect_labels(&timed)
            .into_iter()
            .filter(|l| l.starts_with("Extend"))
            .collect();
        assert!(timed_ext.iter().any(|l| l == "Extend (+5 minutes)"));
        assert!(!timed_ext.iter().any(|l| l.contains("commands")));

        let mut quota = RootRunnerTray::new(PathBuf::from("/tmp/arr-test.sock"));
        quota.available = true;
        quota.armed = true;
        quota.quota_remaining = Some(5);
        let quota_ext: Vec<String> = collect_labels(&quota)
            .into_iter()
            .filter(|l| l.starts_with("Extend"))
            .collect();
        assert!(quota_ext.iter().any(|l| l == "Extend (+5 commands)"));
        assert!(!quota_ext.iter().any(|l| l.contains("minutes")));

        let mut unknown = RootRunnerTray::new(PathBuf::from("/tmp/arr-test.sock"));
        unknown.available = true;
        unknown.armed = true;
        unknown.policy_known = false;
        let unknown_labels = collect_labels(&unknown);
        assert!(
            unknown_labels
                .iter()
                .any(|l| l.contains("Guardrails: Unknown")),
            "failed guardrail query must display Unknown, not Full Protection: {unknown_labels:?}"
        );
        assert!(
            !unknown_labels.iter().any(|l| l.contains("Full Protection")
                || l.contains("Dangerous Mode")
                || l.contains("Restore All Guardrails")),
            "failed guardrail query must not pick a guardrail action: {unknown_labels:?}"
        );
    }
}
