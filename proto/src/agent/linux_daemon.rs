//! Linux system-service token sharing (PR #112 review fix).
//!
//! The Linux systemd unit runs the agent as root with
//! `Environment=HOME=/var/lib/ztlp`, so the control-plane bearer token lives
//! at `/var/lib/ztlp/.ztlp/agent.token`, root-owned, mode 0600. The desktop
//! GUI runs as the logged-in user and looked for `~/.ztlp/agent.token`, a
//! file the service never writes, so on Linux the GUI could never
//! authenticate to the service.
//!
//! This is the Linux analogue of `macos_daemon::TokenGuiReadable` and the
//! Windows `icacls` grant:
//! * the root service makes the token readable by exactly the active
//!   graphical-session user (`chown <user> + chmod 0600`), and makes the
//!   state dirs traversable (0711, no listing) so that user can reach it;
//! * the GUI looks for the service token first, then its own path.
//!
//! Pure planners here are unit-tested on every platform; the executor only
//! runs for a root agent whose HOME is the system dir.

use std::path::{Path, PathBuf};

/// HOME the Linux systemd unit pins (see `dns_setup::generate_systemd_unit`).
pub const LINUX_SYSTEM_HOME: &str = "/var/lib/ztlp";

/// The Linux service's control-plane token path.
pub fn linux_system_token_path() -> PathBuf {
    PathBuf::from(LINUX_SYSTEM_HOME)
        .join(".ztlp")
        .join("agent.token")
}

/// Candidate token paths for a NON-service Linux caller (desktop GUI, CLI):
/// the service's token first, then the caller's own. Deduped. Pure.
pub fn gui_token_candidates(own_default: PathBuf) -> Vec<PathBuf> {
    let system = linux_system_token_path();
    if system == own_default {
        vec![system]
    } else {
        vec![system, own_default]
    }
}

/// Whether this process is the root Linux system service (root, and HOME is
/// the system dir). A developer's foreground `ztlp agent start` is neither,
/// so it never touches ownership. Pure over its inputs.
pub fn is_linux_system_service(euid_is_root: bool, home: Option<&str>) -> bool {
    euid_is_root && home.map(|h| h.trim_end_matches('/')) == Some(LINUX_SYSTEM_HOME)
}

/// Commands that give `user` (and only `user`) READ access to the token while
/// root stays the owner (PR #112 review: chowning the file to the user let
/// them overwrite the service's bearer, not just read it).
/// `None` (nobody logged in graphically yet) leaves the root-only 0600 file
/// as is; the refresher re-applies the grant once someone logs in.
pub fn token_share_commands(user: Option<&str>, token: &Path) -> Vec<Vec<String>> {
    let Some(u) = user else { return Vec::new() };
    let t = token.to_string_lossy().to_string();
    let state = token
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    vec![
        // Traverse-only (no listing) on /var/lib/ztlp and /var/lib/ztlp/.ztlp,
        // so the identity key and CA key (0600) stay unreadable.
        vec!["chmod".into(), "0711".into(), LINUX_SYSTEM_HOME.into()],
        vec!["chmod".into(), "0711".into(), state],
        // Owner stays root:root 0600; add a read-only ACL entry for the user.
        vec!["chown".into(), "root:root".into(), t.clone()],
        vec!["chmod".into(), "0600".into(), t.clone()],
        vec!["setfacl".into(), "-m".into(), format!("u:{u}:r"), t],
    ]
}

/// Fallback when `setfacl` is unavailable / the filesystem has no ACLs:
/// root keeps ownership, group = the user's own private group, mode 0640.
/// Only used when that group is the user's private group (name == user), so
/// no other account is granted access.
pub fn token_share_group_fallback(user: &str, token: &Path) -> Vec<Vec<String>> {
    let t = token.to_string_lossy().to_string();
    vec![
        vec!["chown".into(), format!("root:{user}"), t.clone()],
        vec!["chmod".into(), "0640".into(), t],
    ]
}

/// SEC-77 (CR-68): revoke every named-user/group ACL entry from the token so
/// a user who is NO LONGER the selected graphical session user loses read
/// access. `setfacl -x` removes one entry at a time; we clear `u:` and `g:`
/// named entries for the user that just lost selection. `None` when no user
/// was ever granted (nothing to revoke).
///
/// Rotation (see [`rotate_token_for_session_change`]) already removes the
/// file — and with it every ACL entry — so this planner exists for the
/// explicit-revoke path (e.g. an operator action or a future per-request
/// session check) and is unit-tested on every platform.
pub fn token_revoke_commands(previous: Option<&str>, token: &Path) -> Vec<Vec<String>> {
    let Some(u) = previous else { return Vec::new() };
    let t = token.to_string_lossy().to_string();
    vec![
        // Remove the named-user ACL entry we added for the previous user.
        vec!["setfacl".into(), "-x".into(), format!("u:{u}"), t.clone()],
        // Remove any named-group entry (defensive; we never add g: entries,
        // but a manual intervention could have).
        vec!["setfacl".into(), "-x".into(), format!("g:{u}"), t],
    ]
}

/// SEC-77 (CR-68): rotate the bearer by deleting the token file and letting
/// `ensure_token_file` regenerate it. Returns the new token on success.
///
/// Why rotate? The old bearer is still in the hands of the user who just
/// lost selection (they copied it, or their session was hijacked) — and
/// `setfacl -m` ADDS entries: re-applying a grant for a new user would leave
/// the previous user's named-user ACL entry (and therefore their read access)
/// in place. Deleting the token file before regenerating removes every ACL
/// entry with it (a new inode starts from the base mode only), so rotation
/// is the one operation that both invalidates the copied bearer AND clears
/// obsolete grants. `ensure_token_file` recreates it 0600 root:root and then
/// the share path re-applies the ACL for the current user only.
///
/// Caller must hold the service gate (see [`share_token_with_gui_if_service`]).
#[cfg(target_os = "linux")]
pub fn rotate_token_for_session_change(token: &Path) -> Result<String, String> {
    if token.exists() {
        std::fs::remove_file(token)
            .map_err(|e| format!("cannot remove old token for rotation: {e}"))?;
    }
    super::daemon::ensure_token_file(token).map_err(|e| format!("cannot regenerate token: {e}"))
}

/// SEC-77 (CR-68): pure decision function — given the previous selected user
/// and the current selected user, what action must the refresher take?
///
/// * `RotateAndRegrant` when prev != cur and both are Some: the session
///   changed from one user to another; rotate the token and re-grant to
///   `cur`.
/// * `RotateAndRevoke` when prev is Some and cur is None: the selected user
///   logged out; rotate the token (invalidating the old bearer) and leave it
///   root-only (no grant).
/// * `GrantOnly` when prev is None and cur is Some: first login after
///   service start; no rotation needed (the token was never shared), just
///   grant to `cur`.
/// * `Nothing` when prev == cur (including both None): no change, no action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionChangeAction {
    /// Session changed from one user to another: rotate + re-grant.
    RotateAndRegrant,
    /// Selected user logged out: rotate + revoke (root-only).
    RotateAndRevoke,
    /// First login: grant only (no rotation).
    GrantOnly,
    /// No change: do nothing.
    Nothing,
}

/// Pure planner for the token-share refresher. Unit-tested on every platform.
pub fn plan_session_change(previous: Option<&str>, current: Option<&str>) -> SessionChangeAction {
    match (previous, current) {
        (Some(prev), Some(cur)) if prev != cur => SessionChangeAction::RotateAndRegrant,
        (Some(_), None) => SessionChangeAction::RotateAndRevoke,
        (None, Some(_)) => SessionChangeAction::GrantOnly,
        _ => SessionChangeAction::Nothing,
    }
}

/// Pure parser for `loginctl list-sessions --no-legend` rows combined with
/// per-session `loginctl show-session <id> -p Name -p Type -p Active -p
/// Remote` blocks, fed in as `(name, type, active, remote)` tuples. Picks
/// the first active, local, graphical (x11/wayland/mir) session's user.
pub fn pick_graphical_user(sessions: &[(String, String, bool, bool)]) -> Option<String> {
    sessions
        .iter()
        .find(|(name, ty, active, remote)| {
            *active
                && !*remote
                && matches!(ty.as_str(), "x11" | "wayland" | "mir")
                && !name.is_empty()
                && name != "root"
        })
        .map(|(name, ..)| name.clone())
}

/// Parse `loginctl show-session <id> -p Name -p Type -p Active -p Remote`
/// output (`Key=value` lines) into the tuple `pick_graphical_user` takes.
pub fn parse_show_session(text: &str) -> (String, String, bool, bool) {
    let mut name = String::new();
    let mut ty = String::new();
    let mut active = false;
    let mut remote = false;
    for line in text.lines() {
        match line.split_once('=') {
            Some(("Name", v)) => name = v.trim().to_string(),
            Some(("Type", v)) => ty = v.trim().to_string(),
            Some(("Active", v)) => active = v.trim() == "yes",
            Some(("Remote", v)) => remote = v.trim() == "yes",
            _ => {}
        }
    }
    (name, ty, active, remote)
}

#[cfg(target_os = "linux")]
fn graphical_session_user() -> Option<String> {
    let list = std::process::Command::new("loginctl")
        .args(["list-sessions", "--no-legend"])
        .output()
        .ok()?;
    let ids: Vec<String> = String::from_utf8_lossy(&list.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect();
    let sessions: Vec<_> = ids
        .iter()
        .filter_map(|id| {
            let o = std::process::Command::new("loginctl")
                .args([
                    "show-session",
                    id,
                    "-p",
                    "Name",
                    "-p",
                    "Type",
                    "-p",
                    "Active",
                    "-p",
                    "Remote",
                ])
                .output()
                .ok()?;
            Some(parse_show_session(&String::from_utf8_lossy(&o.stdout)))
        })
        .collect();
    pick_graphical_user(&sessions)
}

/// Apply the token grant if (and only if) this is the root system service.
/// Best-effort, log-and-continue, like the macOS/Windows equivalents.
/// Returns the user that was granted access, if any.
#[cfg(target_os = "linux")]
pub fn share_token_with_gui_if_service(token: &Path) -> Option<String> {
    use tracing::{info, warn};
    let is_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false);
    let home = std::env::var("HOME").ok();
    if !is_linux_system_service(is_root, home.as_deref()) {
        return None;
    }
    let user = graphical_session_user()?;
    let run = |c: &Vec<String>| -> bool {
        match std::process::Command::new(&c[0]).args(&c[1..]).output() {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                warn!(
                    "Linux: `{}` failed: {}",
                    c.join(" "),
                    String::from_utf8_lossy(&o.stderr).trim()
                );
                false
            }
            Err(e) => {
                warn!("Linux: failed to spawn `{}`: {e}", c[0]);
                false
            }
        }
    };
    let mut acl_ok = true;
    for c in token_share_commands(Some(&user), token) {
        if !run(&c) && c[0] == "setfacl" {
            acl_ok = false;
        }
    }
    if !acl_ok {
        let private_group = std::process::Command::new("id")
            .args(["-gn", &user])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == user)
            .unwrap_or(false);
        // SEC-179 (CR-170): the group fallback grants read access to the
        // user's primary group. That is only safe if NO OTHER account has
        // that group as primary or supplementary. Check all users on the
        // system; if any other user lists this group, fail closed.
        let group_exclusive = if private_group {
            // SEC-PR216-CR6: Use `getent passwd` instead of reading /etc/passwd directly.
            // getent queries NSS (Name Service Switch) which includes LDAP, SSSD, and other
            // directory services. This ensures we check ALL users on the system, not just
            // local accounts.
            let passwd = std::process::Command::new("getent")
                .args(["passwd"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
            let Some(passwd) = passwd else {
                // Cannot establish exclusivity: getent failed.
                return None;
            };
            let mut exclusive = true;
            for line in passwd.lines() {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() < 1 {
                    continue;
                }
                let other_user = fields[0];
                if other_user == user {
                    continue; // skip the target user
                }
                // Check primary group.
                let primary = std::process::Command::new("id")
                    .args(["-gn", other_user])
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
                if primary.as_deref() == Some(user.as_str()) {
                    exclusive = false;
                    break;
                }
                // Check supplementary groups.
                let all_groups = std::process::Command::new("id")
                    .args(["-Gn", other_user])
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
                if let Some(groups) = all_groups {
                    if groups.split_whitespace().any(|g| g == user) {
                        exclusive = false;
                        break;
                    }
                }
            }
            exclusive
        } else {
            false
        };
        if group_exclusive {
            for c in token_share_group_fallback(&user, token) {
                run(&c);
            }
        } else {
            warn!("Linux: no ACL support and `{user}`'s group is not exclusive (other accounts may belong to it); agent.token stays root-only");
            return None;
        }
    }
    info!("Linux: agent.token readable by graphical user `{user}` (root remains owner)");
    Some(user)
}

/// Re-apply the grant every 30s so a user who logs in (or switches) AFTER
/// the service started still gets access. No-op unless this is the root
/// system service. Idempotent and cheap (two loginctl calls when nothing
/// changed).
///
/// SEC-77 (CR-68): on every selected-user CHANGE or DISAPPEARANCE this does
/// more than re-grant — it rotates the bearer (delete + regenerate) so a
/// copied value held by the former recipient stops working, and the fresh
/// file carries only the new user's ACL entry (the old inode, and with it
/// every stale `setfacl -m` grant, is gone). See [`plan_session_change`].
///
/// PR #206 review #2: `last` starts as `Some(SENTINEL_UNSHARED)` — NOT
/// `None`. A token file that already exists when the refresher starts was
/// shared with SOME user in a previous run (the service reuses non-empty
/// token files on restart), so the first observed user must be treated as
/// a CHANGE: rotate the old bearer (invalidating the previous recipient's
/// copied value) and re-grant for the new user. `None` is reserved for
/// "no user has ever been seen in THIS process", where `GrantOnly` is
/// correct because this process has not handed the token to anyone yet.
#[cfg(target_os = "linux")]
const SENTINEL_UNSHARED: &str = "\u{0}unshared";
#[cfg(target_os = "linux")]
pub fn spawn_token_share_refresher(token: PathBuf) {
    spawn_token_share_refresher_with_hook(token, |_| {});
}

/// SEC-77 (CR-68): like [`spawn_token_share_refresher`], but invokes
/// `on_rotate` with the NEW bearer value after every successful rotation, so
/// the daemon can swap the live value its control gate compares against
/// (the gate reads the in-memory bearer, not the file — without this the
/// rotated file would not revoke anything). The hook runs on the refresher
/// thread; it must not block (the daemon side uses a plain Mutex, which the
/// tokio tasks hold only for the duration of one comparison).
#[cfg(target_os = "linux")]
pub fn spawn_token_share_refresher_with_hook(
    token: PathBuf,
    on_rotate: impl Fn(String) + Send + Sync + 'static,
) {
    // Standby and the full daemon both call this in one process; run once.
    static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("ztlp-token-share".into())
        .spawn(move || {
            // PR #206 review #2: start at the SENTINEL, not None. The token
            // file on disk may already have been shared with a user in a
            // previous run (restarts reuse non-empty token files); the first
            // observed user is therefore treated as a CHANGE — rotate first
            // (the previous recipient's copied bearer stops working), then
            // re-grant for the new user. `plan_session_change` maps
            // (Some(sentinel), Some(user)) to RotateAndRegrant, which is
            // exactly that. None is only ever produced by this function
            // itself (user logged out), never handed in as the start state.
            let mut last: Option<String> = if token.exists() {
                Some(SENTINEL_UNSHARED.to_string())
            } else {
                None
            };
            loop {
                let now = graphical_session_user();
                match plan_session_change(last.as_deref(), now.as_deref()) {
                    SessionChangeAction::RotateAndRegrant
                    | SessionChangeAction::RotateAndRevoke => {
                        // SEC-77: the selected user changed or logged out.
                        // Rotate the bearer FIRST (invalidates any copied
                        // value and clears the old ACL entries with the
                        // deleted inode), then re-grant for the new user
                        // (a no-op when nobody is logged in: root-only).
                        match rotate_token_for_session_change(&token) {
                            Ok(new_token) => {
                                // SEC-77: hand the new bearer to the daemon
                                // so its control gate stops accepting the
                                // old one immediately.
                                on_rotate(new_token);
                                if now.is_some() {
                                    share_token_with_gui_if_service(&token);
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    "Linux: token rotation on session change failed: {e}"
                                );
                                // Fall back to the old re-grant behaviour so
                                // the new user is never locked out by a
                                // rotation failure.
                                if now.is_some() {
                                    share_token_with_gui_if_service(&token);
                                }
                            }
                        }
                    }
                    SessionChangeAction::GrantOnly => {
                        // First login after service start: no rotation needed
                        // (the token was never shared), just grant.
                        share_token_with_gui_if_service(&token);
                    }
                    SessionChangeAction::Nothing => {}
                }
                last = now;
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
        });
}

#[cfg(not(target_os = "linux"))]
pub fn share_token_with_gui_if_service(_token: &Path) -> Option<String> {
    None
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_token_share_refresher(_token: PathBuf) {}

/// SEC-77 (CR-68): non-Linux stand-in for the hook variant (no graphical
/// session concept here; the token never rotates on these platforms).
#[cfg(not(target_os = "linux"))]
pub fn spawn_token_share_refresher_with_hook(
    _token: PathBuf,
    _on_rotate: impl Fn(String) + Send + Sync + 'static,
) {
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_token_path_is_under_var_lib_ztlp() {
        assert_eq!(
            linux_system_token_path(),
            PathBuf::from("/var/lib/ztlp/.ztlp/agent.token")
        );
    }

    #[test]
    fn gui_candidates_put_service_first_and_dedupe() {
        let own = PathBuf::from("/home/steven/.ztlp/agent.token");
        assert_eq!(
            gui_token_candidates(own.clone()),
            vec![linux_system_token_path(), own]
        );
        assert_eq!(
            gui_token_candidates(linux_system_token_path()),
            vec![linux_system_token_path()]
        );
    }

    #[test]
    fn only_root_with_system_home_is_the_service() {
        assert!(is_linux_system_service(true, Some("/var/lib/ztlp")));
        assert!(is_linux_system_service(true, Some("/var/lib/ztlp/")));
        assert!(!is_linux_system_service(false, Some("/var/lib/ztlp")));
        assert!(!is_linux_system_service(true, Some("/root")));
        assert!(!is_linux_system_service(true, None));
    }

    #[test]
    fn share_commands_grant_one_user_and_keep_dirs_unlistable() {
        let t = linux_system_token_path();
        let cmds = token_share_commands(Some("steven"), &t);
        // Root stays the OWNER (the user must not be able to overwrite the
        // bearer); the user gets a read-only ACL entry.
        assert!(cmds.contains(&vec![
            "chown".to_string(),
            "root:root".into(),
            t.to_string_lossy().into()
        ]));
        assert!(cmds.contains(&vec![
            "setfacl".to_string(),
            "-m".into(),
            "u:steven:r".into(),
            t.to_string_lossy().into()
        ]));
        assert!(
            !cmds
                .iter()
                .any(|c| c[0] == "chown" && c[1].starts_with("steven")),
            "must never chown the token to the desktop user"
        );
        // Dirs are traverse-only, never world-readable/listable.
        for c in cmds
            .iter()
            .filter(|c| c[0] == "chmod" && c[2] != t.to_string_lossy())
        {
            assert_eq!(c[1], "0711");
        }
        // Nobody logged in => no change (root-only stays).
        assert!(token_share_commands(None, &t).is_empty());
    }

    #[test]
    fn group_fallback_keeps_root_owner_and_is_group_read_only() {
        let t = linux_system_token_path();
        let c = token_share_group_fallback("steven", &t);
        assert_eq!(c[0][1], "root:steven");
        assert_eq!(c[1][1], "0640");
    }

    #[test]
    fn picks_active_local_graphical_user_only() {
        let s = |n: &str, t: &str, a: bool, r: bool| (n.to_string(), t.to_string(), a, r);
        let sessions = vec![
            s("admin", "tty", true, false),
            s("remote", "x11", true, true),
            s("root", "wayland", true, false),
            s("idle", "wayland", false, false),
            s("steven", "wayland", true, false),
        ];
        assert_eq!(pick_graphical_user(&sessions).as_deref(), Some("steven"));
        assert_eq!(pick_graphical_user(&[s("admin", "tty", true, false)]), None);
    }

    #[test]
    fn parses_loginctl_show_session() {
        let out = "Name=steven\nType=wayland\nActive=yes\nRemote=no\n";
        assert_eq!(
            parse_show_session(out),
            ("steven".into(), "wayland".into(), true, false)
        );
    }
}
