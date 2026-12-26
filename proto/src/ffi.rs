//! C-compatible FFI bindings for the ZTLP Mobile SDK.
//!
//! This module provides a complete C API for integrating ZTLP into iOS and
//! Android applications. All types are opaque pointers, all functions use
//! C calling conventions, and memory ownership is clearly documented.
//!
//! **This is the REAL implementation** — ztlp_connect performs a genuine
//! Noise_XX handshake over UDP, ztlp_send encrypts with ChaCha20-Poly1305,
//! and a background recv loop delivers decrypted data to the recv_callback.

// FFI functions inherently work with raw pointers; callers are responsible for
// passing valid pointers per the documented ownership contracts.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString};
use std::net::SocketAddr;
use std::os::raw::c_char;
use std::os::raw::c_void;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ── iOS console logging via NSLog ────────────────────────────────────────
// println!/eprintln! don't show in Xcode's device console on iOS.
// NSLog is always available from Foundation framework (linked by the app).
// We call it directly via extern "C" — no Swift bridge needed.
#[cfg(target_os = "ios")]
extern "C" {
    // Foundation's NSLog — format string is an NSString (CFStringRef).
    // We use CFStringCreateWithCString to create one from a C string.
    fn CFStringCreateWithCString(
        alloc: *const c_void,
        c_str: *const c_char,
        encoding: u32,
    ) -> *const c_void;
    fn CFRelease(cf: *const c_void);
    fn NSLog(format: *const c_void, ...);
}

#[cfg(target_os = "ios")]
pub(crate) fn ios_log(msg: &str) {
    if let Ok(c) = CString::new(msg) {
        unsafe {
            // kCFStringEncodingUTF8 = 0x08000100
            let cfstr = CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), 0x08000100);
            if !cfstr.is_null() {
                // SEC-191: the message must NEVER be the format string.
                // `msg` can contain untrusted resolver names whose `%`
                // directives would make NSLog consume variadic arguments
                // that were never supplied (invalid native memory access).
                // Use a constant `%@` format and pass the message as the
                // variadic object argument instead.
                let fmt = CFStringCreateWithCString(
                    std::ptr::null(),
                    b"%@\0".as_ptr() as *const c_char,
                    0x08000100,
                );
                if fmt.is_null() {
                    CFRelease(cfstr);
                    return;
                }
                NSLog(fmt, cfstr as *const c_void);
                CFRelease(fmt);
                CFRelease(cfstr);
            }
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) fn ios_log(msg: &str) {
    eprintln!("{}", msg);
}

/// Log to iOS console (NSLog) or stderr on other platforms
#[cfg(feature = "diag")]
macro_rules! diag_log {
    ($($arg:tt)*) => {{
        let msg = format!($($arg)*);
        ios_log(&msg);
    }};
}

#[cfg(not(feature = "diag"))]
macro_rules! diag_log {
    ($($arg:tt)*) => {};
}

#[cfg(feature = "diag")]
macro_rules! trace_debug {
    ($($arg:tt)*) => {
        tracing::debug!($($arg)*);
    };
}

#[cfg(not(feature = "diag"))]
macro_rules! trace_debug {
    ($($arg:tt)*) => {};
}

#[cfg(feature = "diag")]
macro_rules! trace_info {
    ($($arg:tt)*) => {
        tracing::info!($($arg)*);
    };
}

#[cfg(not(feature = "diag"))]
macro_rules! trace_info {
    ($($arg:tt)*) => {};
}

#[cfg(feature = "diag")]
macro_rules! trace_warn {
    ($($arg:tt)*) => {
        tracing::warn!($($arg)*);
    };
}

#[cfg(not(feature = "diag"))]
macro_rules! trace_warn {
    ($($arg:tt)*) => {};
}

// ── Security constants ──────────────────────────────────────────────────

/// Maximum allowed length for target address strings passed via FFI.
/// Prevents unbounded allocations from malicious or buggy callers.
const MAX_FFI_ADDRESS_LEN: usize = 256;

/// Maximum allowed decrypted packet size in the recv loop.
/// Packets larger than this are dropped to prevent memory exhaustion.
/// 65535 is the maximum UDP payload size.
const MAX_RECV_PACKET_SIZE: usize = 65535;

/// Encode a service name into a 16-byte routing hash (sync-only fallback for no-tokio builds).
///
/// **Option C wire decoupling.** Returns a 16-byte truncated SHA-256 of
/// `lowercase(name)` (no zone scope at this FFI layer — zone-aware hashing is
/// performed in the higher-level tunnel module). MUST stay byte-for-byte
/// identical to [`crate::tunnel::encode_service_id`]`(None, name)` so the
/// tokio-runtime build and the ios-sync build agree on the on-wire
/// `dst_svc_hash`. The legacy 16-byte ASCII length cap is gone — long
/// DNS-class names are hashed without error.
///
/// The canonical implementation lives in `tunnel.rs` but that module is
/// gated behind `tokio-runtime`, so we duplicate the hashing here for the
/// `ios-sync` build path.
#[cfg(not(feature = "tokio-runtime"))]
fn encode_service_name(name: &str) -> Result<[u8; 16], String> {
    use sha2::{Digest, Sha256};
    let canon = name.to_ascii_lowercase();
    let canon = canon.trim_end_matches('.');
    let mut h = Sha256::new();
    h.update(canon.as_bytes());
    let out = h.finalize();
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&out[..16]);
    Ok(buf)
}

#[cfg(feature = "tokio-runtime")]
use tokio::sync::RwLock as TokioRwLock;

#[cfg(feature = "tokio-runtime")]
use crate::dns::{VipRegistry, ZtlpDns};
use crate::handshake::{
    HandshakeContext, INITIAL_HANDSHAKE_RETRY_MS, MAX_HANDSHAKE_RETRIES, MAX_HANDSHAKE_RETRY_MS,
};
use crate::identity::{NodeId, NodeIdentity};
use crate::mobile::{
    ConnectionState, HardwareIdentityProvider, IdentityProvider, MobileConfig, PlatformIdentity,
    SoftwareIdentityProvider,
};
use crate::packet::{HandshakeHeader, MsgType, SessionId, HANDSHAKE_HEADER_SIZE};
use crate::reject::RejectFrame;
// SessionState used for future session management features
#[allow(unused_imports)]
use crate::session::SessionState;
#[cfg(feature = "tokio-runtime")]
use crate::transport::TransportNode;
#[cfg(feature = "tokio-runtime")]
use crate::tunnel::encode_service_name;
#[cfg(feature = "tokio-runtime")]
use crate::vip::VipProxy;

// ── Thread-local error storage ──────────────────────────────────────────

std::thread_local! {
    static LAST_ERROR: std::cell::RefCell<Option<CString>> = const { std::cell::RefCell::new(None) };
}

fn set_last_error(msg: &str) {
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = CString::new(msg).ok();
    });
}

// ── Error codes ─────────────────────────────────────────────────────────

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZtlpResult {
    Ok = 0,
    InvalidArgument = -1,
    IdentityError = -2,
    HandshakeError = -3,
    ConnectionError = -4,
    Timeout = -5,
    SessionNotFound = -6,
    EncryptionError = -7,
    NatError = -8,
    AlreadyConnected = -9,
    NotConnected = -10,
    Rejected = -11,
    ReplayRejected = -12,
    InternalError = -99,
}

// ── Callback types ──────────────────────────────────────────────────────

pub type ZtlpConnectCallback = extern "C" fn(*mut c_void, i32, *const c_char);
pub type ZtlpRecvCallback = extern "C" fn(*mut c_void, *const u8, usize, *mut ZtlpSession);
pub type ZtlpDisconnectCallback = extern "C" fn(*mut c_void, *mut ZtlpSession, i32);

/// Callback for sending pre-encrypted ACK packets via Swift's NWConnection.
/// Rust encrypts the ACK into a full ZTLP wire packet, then calls this callback
/// with the raw bytes + destination address. Swift sends via a separate NWConnection
/// on its own dispatch queue, bypassing iOS kernel contention on the main socket.
pub type ZtlpAckSendCallback = extern "C" fn(*mut c_void, *const u8, usize, *const c_char);

/// Callback for iOS fd-engine RouterActions.
/// The callback must synchronously consume/copy `data`; the pointer is only valid
/// for the duration of the callback.
pub type ZtlpIosRouterActionCallback = extern "C" fn(*mut c_void, u8, u32, *const u8, usize);

/// Send-safe wrapper for raw pointers passed across thread boundaries.
/// Safety: The caller guarantees the pointer remains valid for the task's lifetime.
#[derive(Clone, Copy)]
struct SendPtr(*mut c_void);
unsafe impl Send for SendPtr {}

// ── Opaque handle types ─────────────────────────────────────────────────

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[repr(C)]
pub struct ZtlpIosTunnelEngine {
    _private: [u8; 0],
}

#[cfg(feature = "tokio-runtime")]
pub struct ZtlpClient {
    inner: Arc<std::sync::Mutex<ZtlpClientInner>>,
}

#[cfg(feature = "tokio-runtime")]
#[allow(dead_code)]
struct ZtlpClientInner {
    runtime: tokio::runtime::Runtime,
    identity: Box<dyn PlatformIdentity>,
    state: ConnectionState,
    config: MobileConfig,
    active_session: Option<ActiveSession>,
    recv_callback: Option<(ZtlpRecvCallback, *mut c_void)>,
    disconnect_callback: Option<(ZtlpDisconnectCallback, *mut c_void)>,
    ack_send_callback: Option<(ZtlpAckSendCallback, *mut c_void)>,
    /// VIP proxy manager (local TCP → tunnel).
    vip_proxy: Option<VipProxy>,
    /// DNS resolver for *.ztlp domains.
    dns_server: Option<ZtlpDns>,
    /// Shared VIP registry (service name → IP) used by both VIP proxy and DNS.
    vip_registry: VipRegistry,
    /// Packet router for iOS utun interface (raw IPv4 → ZTLP mux streams).
    packet_router: Option<crate::packet_router::PacketRouter>,
}

#[cfg(feature = "tokio-runtime")]
unsafe impl Send for ZtlpClientInner {}

#[cfg(feature = "tokio-runtime")]
/// Active session with real transport state.
#[allow(dead_code)]
struct ActiveSession {
    session_id: SessionId,
    peer_node_id: NodeId,
    peer_addr: SocketAddr,
    /// The real async transport (UDP socket + pipeline).
    transport: Arc<TransportNode>,
    /// Bytes sent counter.
    bytes_sent: Arc<AtomicU64>,
    /// Bytes received counter.
    bytes_received: Arc<AtomicU64>,
    /// Flag to stop the recv loop.
    stop_flag: Arc<AtomicBool>,
    /// Tunnel data sequence counter (for FRAME_DATA framing).
    data_seq: Arc<AtomicU64>,
    /// Channel to feed gateway upload ACKs to the SendController.
    /// Set when VIP proxy starts with congestion-controlled uploads.
    upload_ack_tx: Option<tokio::sync::mpsc::UnboundedSender<u64>>,
    /// Channel for the recv_loop to enqueue frames (e.g., download ACKs)
    /// into the SendController for sequenced, retransmittable sending.
    /// Without this, download ACKs sent directly via transport.send_data()
    /// consume transport seq numbers but aren't retransmitted if lost,
    /// creating permanent gaps in the gateway's recv_window.
    send_enqueue_tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    /// Channel for packet router actions (OpenStream, SendData, CloseStream).
    /// The async router_action_task processes these and sends ZTLP mux frames.
    router_action_tx:
        Option<tokio::sync::mpsc::UnboundedSender<crate::packet_router::RouterAction>>,
    // Cached C strings for accessors
    session_id_str: CString,
    peer_node_id_str: CString,
    peer_addr_str: CString,
}

#[allow(dead_code)]
pub struct ZtlpSession {
    session_id: SessionId,
    peer_node_id: NodeId,
    peer_addr: SocketAddr,
    session_id_str: CString,
    peer_node_id_str: CString,
    peer_addr_str: CString,
}

pub struct ZtlpIdentity {
    provider: Box<dyn PlatformIdentity>,
    node_id_str: CString,
    public_key_str: CString,
}

pub struct ZtlpConfig {
    relay_address: Option<String>,
    stun_server: Option<String>,
    nat_assist: bool,
    timeout_ms: u64,
    service_name: Option<String>,
}

// ── Global lifecycle ────────────────────────────────────────────────────

static INITIALIZED: AtomicBool = AtomicBool::new(false);

#[no_mangle]
pub extern "C" fn ztlp_init() -> i32 {
    INITIALIZED.store(true, Ordering::SeqCst);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    ZtlpResult::Ok as i32
}

#[no_mangle]
pub extern "C" fn ztlp_shutdown() {
    INITIALIZED.store(false, Ordering::SeqCst);
}

// ── Identity functions ──────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn ztlp_identity_generate() -> *mut ZtlpIdentity {
    match SoftwareIdentityProvider::generate() {
        Ok(provider) => {
            let node_id_hex = hex::encode(provider.node_id().as_bytes());
            let pubkey_hex = hex::encode(provider.public_key());
            let identity = ZtlpIdentity {
                node_id_str: CString::new(node_id_hex).unwrap_or_default(),
                public_key_str: CString::new(pubkey_hex).unwrap_or_default(),
                provider: Box::new(provider),
            };
            Box::into_raw(Box::new(identity))
        }
        Err(e) => {
            set_last_error(&format!("identity generation failed: {e}"));
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_identity_from_file(path: *const c_char) -> *mut ZtlpIdentity {
    if path.is_null() {
        set_last_error("path is null");
        return std::ptr::null_mut();
    }
    let path_str = unsafe { CStr::from_ptr(path) };
    let path_str = match path_str.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in path: {e}"));
            return std::ptr::null_mut();
        }
    };
    match NodeIdentity::load(Path::new(path_str)) {
        Ok(node_identity) => {
            // SEC-95 fix: Validate public key length before constructing provider.
            // Return error instead of panicking if the key is malformed.
            let provider = match SoftwareIdentityProvider::new(node_identity) {
                Ok(p) => p,
                Err(e) => {
                    set_last_error(&format!("invalid identity file: {e}"));
                    return std::ptr::null_mut();
                }
            };
            let node_id_hex = hex::encode(provider.node_id().as_bytes());
            let pubkey_hex = hex::encode(provider.public_key());
            let identity = ZtlpIdentity {
                node_id_str: CString::new(node_id_hex).unwrap_or_default(),
                public_key_str: CString::new(pubkey_hex).unwrap_or_default(),
                provider: Box::new(provider),
            };
            Box::into_raw(Box::new(identity))
        }
        Err(e) => {
            set_last_error(&format!("failed to load identity: {e}"));
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_identity_from_hardware(provider: i32) -> *mut ZtlpIdentity {
    let provider_type = match IdentityProvider::from_i32(provider) {
        Some(p) => p,
        None => {
            set_last_error(&format!("unknown identity provider: {provider}"));
            return std::ptr::null_mut();
        }
    };
    if provider_type == IdentityProvider::Software {
        return ztlp_identity_generate();
    }
    let node_id = NodeId::generate();
    let public_key = [0u8; 32];
    let hw_provider = HardwareIdentityProvider::new(provider_type, node_id, public_key);
    let node_id_hex = hex::encode(hw_provider.node_id().as_bytes());
    let pubkey_hex = hex::encode(hw_provider.public_key());
    let identity = ZtlpIdentity {
        node_id_str: CString::new(node_id_hex).unwrap_or_default(),
        public_key_str: CString::new(pubkey_hex).unwrap_or_default(),
        provider: Box::new(hw_provider),
    };
    Box::into_raw(Box::new(identity))
}

#[no_mangle]
pub extern "C" fn ztlp_identity_node_id(identity: *const ZtlpIdentity) -> *const c_char {
    if identity.is_null() {
        set_last_error("identity handle is null");
        return std::ptr::null();
    }
    let identity = unsafe { &*identity };
    identity.node_id_str.as_ptr()
}

#[no_mangle]
pub extern "C" fn ztlp_identity_public_key(identity: *const ZtlpIdentity) -> *const c_char {
    if identity.is_null() {
        set_last_error("identity handle is null");
        return std::ptr::null();
    }
    let identity = unsafe { &*identity };
    identity.public_key_str.as_ptr()
}

#[no_mangle]
pub extern "C" fn ztlp_identity_save(identity: *const ZtlpIdentity, path: *const c_char) -> i32 {
    if identity.is_null() || path.is_null() {
        set_last_error("identity or path is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let identity = unsafe { &*identity };
    let path_str = unsafe { CStr::from_ptr(path) };
    let path_str = match path_str.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in path: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    match identity.provider.as_node_identity() {
        Some(node_identity) => match node_identity.save(Path::new(path_str)) {
            Ok(()) => ZtlpResult::Ok as i32,
            Err(e) => {
                set_last_error(&format!("failed to save identity: {e}"));
                ZtlpResult::IdentityError as i32
            }
        },
        None => {
            set_last_error("hardware identities cannot be exported to file");
            ZtlpResult::IdentityError as i32
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_identity_free(identity: *mut ZtlpIdentity) {
    if !identity.is_null() {
        unsafe {
            let _ = Box::from_raw(identity);
        }
    }
}

// ── Client functions ────────────────────────────────────────────────────

#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_client_new(identity: *mut ZtlpIdentity) -> *mut ZtlpClient {
    // Diagnostic: confirm this library version is actually running
    ios_log("[ZTLP] ======= ztlp_client_new called =======");
    ios_log("[ZTLP] Library version: 0.24.1-diag (build b29f324+nslog)");
    ios_log("[ZTLP] NSLog bridge: CFStringCreateWithCString direct");
    if identity.is_null() {
        ios_log("[ZTLP] ERROR: identity handle is null");
        set_last_error("identity handle is null");
        return std::ptr::null_mut();
    }
    let identity = unsafe { Box::from_raw(identity) };
    // Platform-specific tokio tuning:
    // iOS NE: 2 workers × 256KB stacks = ~512KB (15MB memory limit).
    // Desktop/server: system default workers (num_cpus) × 2MB stacks.
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    #[cfg(target_os = "ios")]
    {
        builder.worker_threads(2);
        builder.thread_stack_size(256 * 1024);
    }
    #[cfg(not(target_os = "ios"))]
    {
        // Use system defaults: num_cpus workers, 2MB stacks.
        // Explicitly set only if we need to constrain.
    }
    let runtime = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            set_last_error(&format!("failed to create tokio runtime: {e}"));
            return std::ptr::null_mut();
        }
    };
    let inner = ZtlpClientInner {
        runtime,
        identity: identity.provider,
        state: ConnectionState::Disconnected,
        config: MobileConfig::default(),
        active_session: None,
        recv_callback: None,
        disconnect_callback: None,
        ack_send_callback: None,
        vip_proxy: None,
        dns_server: None,
        vip_registry: Arc::new(TokioRwLock::new(std::collections::HashMap::new())),
        packet_router: None,
    };
    let client = ZtlpClient {
        inner: Arc::new(std::sync::Mutex::new(inner)),
    };
    Box::into_raw(Box::new(client))
}

#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_client_free(client: *mut ZtlpClient) {
    if !client.is_null() {
        unsafe {
            let client = Box::from_raw(client);
            // Stop any active recv loop before dropping
            if let Ok(guard) = client.inner.lock() {
                if let Some(ref session) = guard.active_session {
                    session.stop_flag.store(true, Ordering::SeqCst);
                }
            }
            drop(client);
        }
    }
}

// ── Config functions ────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn ztlp_config_new() -> *mut ZtlpConfig {
    let config = ZtlpConfig {
        relay_address: None,
        stun_server: None,
        nat_assist: true,
        timeout_ms: 15000,
        service_name: None,
    };
    Box::into_raw(Box::new(config))
}

#[no_mangle]
pub extern "C" fn ztlp_config_set_relay(config: *mut ZtlpConfig, addr: *const c_char) -> i32 {
    if config.is_null() || addr.is_null() {
        set_last_error("config or addr is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let config = unsafe { &mut *config };
    let addr_str = unsafe { CStr::from_ptr(addr) };
    match addr_str.to_str() {
        Ok(s) => {
            config.relay_address = Some(s.to_string());
            ZtlpResult::Ok as i32
        }
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in relay address: {e}"));
            ZtlpResult::InvalidArgument as i32
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_config_set_stun_server(config: *mut ZtlpConfig, addr: *const c_char) -> i32 {
    if config.is_null() || addr.is_null() {
        set_last_error("config or addr is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let config = unsafe { &mut *config };
    let addr_str = unsafe { CStr::from_ptr(addr) };
    match addr_str.to_str() {
        Ok(s) => {
            config.stun_server = Some(s.to_string());
            ZtlpResult::Ok as i32
        }
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in STUN server address: {e}"));
            ZtlpResult::InvalidArgument as i32
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_config_set_nat_assist(config: *mut ZtlpConfig, enabled: bool) -> i32 {
    if config.is_null() {
        set_last_error("config is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let config = unsafe { &mut *config };
    config.nat_assist = enabled;
    ZtlpResult::Ok as i32
}

#[no_mangle]
pub extern "C" fn ztlp_config_set_timeout_ms(config: *mut ZtlpConfig, ms: u64) -> i32 {
    if config.is_null() {
        set_last_error("config is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let config = unsafe { &mut *config };
    config.timeout_ms = ms;
    ZtlpResult::Ok as i32
}

/// Set the target service name for gateway routing.
///
/// The gateway uses this to determine which backend to forward traffic to.
/// For example, "beta" would route to the "beta" backend configured in
/// the gateway.
#[no_mangle]
pub extern "C" fn ztlp_config_set_service(config: *mut ZtlpConfig, service: *const c_char) -> i32 {
    if config.is_null() || service.is_null() {
        set_last_error("config or service is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let config = unsafe { &mut *config };
    let svc_str = unsafe { CStr::from_ptr(service) };
    match svc_str.to_str() {
        Ok(s) => {
            // Validate the service name length (max 16 bytes)
            if let Err(e) = encode_service_name(s) {
                set_last_error(&e);
                return ZtlpResult::InvalidArgument as i32;
            }
            config.service_name = Some(s.to_string());
            ZtlpResult::Ok as i32
        }
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in service name: {e}"));
            ZtlpResult::InvalidArgument as i32
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_config_free(config: *mut ZtlpConfig) {
    if !config.is_null() {
        unsafe {
            let _ = Box::from_raw(config);
        }
    }
}

// ── Connection functions — REAL IMPLEMENTATION ──────────────────────────

/// Connect to a ZTLP peer or gateway.
///
/// Performs a real Noise_XX three-message handshake over UDP:
/// 1. Send HELLO (with retransmit on timeout)
/// 2. Receive HELLO_ACK
/// 3. Send final confirmation
///
/// After the handshake, starts a background receive loop.
/// The callback is invoked when the handshake completes or fails.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_connect(
    client: *mut ZtlpClient,
    target: *const c_char,
    config: *const ZtlpConfig,
    callback: ZtlpConnectCallback,
    user_data: *mut c_void,
) -> i32 {
    ios_log("[ZTLP] ztlp_connect called");
    if client.is_null() || target.is_null() {
        ios_log("[ZTLP] ERROR: client or target is null");
        set_last_error("client or target is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let client = unsafe { &*client };
    let target_str = unsafe { CStr::from_ptr(target) };
    let target_string = match target_str.to_str() {
        Ok(s) => s.to_string(),
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in target: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    // SECURITY: Reject oversized target addresses to prevent unbounded allocations
    // from malicious or buggy FFI callers. 256 bytes is generous for any valid
    // socket address (IPv6 + port is at most ~47 chars).
    if target_string.len() > MAX_FFI_ADDRESS_LEN {
        set_last_error(&format!(
            "target address too long ({} bytes, max {})",
            target_string.len(),
            MAX_FFI_ADDRESS_LEN
        ));
        return ZtlpResult::InvalidArgument as i32;
    }

    // Read config
    let (service_name, timeout_ms, relay_address) = if !config.is_null() {
        let cfg = unsafe { &*config };
        (
            cfg.service_name.clone(),
            cfg.timeout_ms,
            cfg.relay_address.clone(),
        )
    } else {
        (None, 15000, None)
    };

    let inner = client.inner.clone();

    {
        let guard = match inner.lock() {
            Ok(g) => g,
            Err(e) => {
                set_last_error(&format!("mutex poisoned: {e}"));
                return ZtlpResult::InternalError as i32;
            }
        };

        if guard.state == ConnectionState::Connected {
            set_last_error("already connected");
            return ZtlpResult::AlreadyConnected as i32;
        }

        // Extract the NodeIdentity for the handshake.
        // If the identity is hardware-backed (Secure Enclave), we generate
        // ephemeral X25519 keys for Noise_XX since hardware keys are Ed25519
        // and can't be used directly in Noise. The hardware node_id is preserved
        // for identification; the Noise static key is ephemeral-per-session.
        let node_identity = match guard.identity.as_node_identity() {
            Some(ni) => ni.clone(),
            None => {
                // Hardware identity — generate software X25519 keys for Noise,
                // keeping the hardware-assigned node_id
                let hw_node_id = *guard.identity.node_id();
                match SoftwareIdentityProvider::generate() {
                    Ok(sw) => {
                        let mut ni = sw
                            .as_node_identity()
                            .expect("freshly generated software identity must have node_identity")
                            .clone();
                        // Override with hardware node_id
                        ni.node_id = hw_node_id;
                        ni
                    }
                    Err(e) => {
                        set_last_error(&format!(
                            "failed to generate ephemeral keys for hardware identity: {e}"
                        ));
                        return ZtlpResult::IdentityError as i32;
                    }
                }
            }
        };

        let user_data_usize = user_data as usize;
        let inner_clone = inner.clone();

        guard.runtime.spawn(async move {
            match do_connect(
                &node_identity,
                &target_string,
                service_name.as_deref(),
                timeout_ms,
                relay_address.as_deref(),
            )
            .await
            {
                Ok(connected) => {
                    let addr_cstr =
                        CString::new(connected.peer_addr.to_string()).unwrap_or_default();

                    // Start the background recv loop
                    let transport = connected.transport.clone();
                    let bytes_received = connected.bytes_received.clone();
                    let stop_flag = connected.stop_flag.clone();
                    let session_id = connected.session_id;
                    let peer_node_id = connected.peer_node_id;
                    let peer_addr = connected.peer_addr;
                    let inner_for_recv = inner_clone.clone();

                    // Store the session
                    if let Ok(mut guard) = inner_clone.lock() {
                        guard.state = ConnectionState::Connected;
                        guard.active_session = Some(connected);
                    }

                    // Spawn recv loop
                    tokio::spawn(async move {
                        recv_loop(
                            transport,
                            bytes_received,
                            stop_flag,
                            session_id,
                            peer_node_id,
                            peer_addr,
                            inner_for_recv,
                        )
                        .await;
                    });

                    callback(
                        user_data_usize as *mut c_void,
                        ZtlpResult::Ok as i32,
                        addr_cstr.as_ptr(),
                    );
                }
                Err(e) => {
                    // Store the error
                    set_last_error(&e);
                    if let Ok(mut guard) = inner_clone.lock() {
                        guard.state = ConnectionState::Disconnected;
                    }
                    callback(
                        user_data_usize as *mut c_void,
                        ZtlpResult::ConnectionError as i32,
                        std::ptr::null(),
                    );
                }
            }
        });
    }

    ZtlpResult::Ok as i32
}

/// Load the configured gateway key pins (base64-encoded 32-byte X25519 static
/// keys) from `~/.ztlp/config.toml` for FFI connection paths.
///
/// SEC-91/SEC-92 fix: The public pinning API (`ztlp_pin_gateway_key`) promises
/// that subsequent connections reject gateways whose static key does not match a
/// pin. The async and blocking connection paths (`do_connect`, `do_connect_sync`)
/// previously finalized sessions without comparing the responder's static key
/// with these pins, so a redirected connection could authenticate the wrong
/// gateway.
///
/// Available in BOTH builds (tokio-runtime and ios-sync): pin verification is
/// part of the synchronous handshake too, so the helper must not be gated on
/// tokio. Parsing uses the `toml` crate (already a core dependency), which
/// handles multiline arrays, comments, and quoted strings correctly.
///
/// Fail-closed semantics:
/// * No config file on disk -> `Ok(vec![])` (nothing pinned; empty pin list
///   accepts any peer, matching `HandshakeContext::verify_gateway_pin`).
/// * Config file present but unreadable or unparseable, or a `pinned_gateway_keys`
///   entry that is not base64 or not 32 bytes -> `Err` (a damaged pin must
///   disable the connection, not silently disable pin verification).
///
/// The config path mirrors `ztlp_pin_gateway_key` (`dirs::home_dir()`). The
/// `dirs` dependency is optional and only enabled by the `tokio-runtime`
/// feature, so ios-sync builds (which must stay tokio-free) fall back to the
/// `HOME` environment variable instead.
#[cfg(any(
    feature = "tokio-runtime",
    any(target_os = "ios", feature = "ios-sync")
))]
fn load_gateway_pins_for_ffi() -> Result<Vec<[u8; 32]>, String> {
    use base64::Engine;

    let config_path = ffi_config_path();
    let contents = match std::fs::read_to_string(&config_path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "cannot read gateway pin config {}: {e}",
                config_path.display()
            ));
        }
    };

    let doc: toml::Value = toml::from_str(&contents)
        .map_err(|e| format!("invalid gateway pin config {}: {e}", config_path.display()))?;
    let Some(keys) = doc.get("pinned_gateway_keys") else {
        return Ok(Vec::new());
    };
    let mut pins = Vec::new();
    for item in keys.as_array().ok_or_else(|| {
        format!(
            "pinned_gateway_keys in {} must be an array of base64 strings",
            config_path.display()
        )
    })? {
        let key_str = item.as_str().ok_or_else(|| {
            format!(
                "pinned_gateway_keys entry in {} is not a string",
                config_path.display()
            )
        })?;
        match base64::engine::general_purpose::STANDARD.decode(key_str.trim()) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                pins.push(arr);
            }
            Ok(bytes) => {
                return Err(format!(
                    "pinned_gateway_keys entry in {} is {} bytes (expected 32)",
                    config_path.display(),
                    bytes.len()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "pinned_gateway_keys entry in {} is not valid base64: {e}",
                    config_path.display()
                ));
            }
        }
    }
    Ok(pins)
}

/// Config file location for the FFI pin loader: `dirs::home_dir()` when the
/// optional `dirs` dependency is available (tokio-runtime builds), else the
/// `HOME` environment variable (ios-sync builds must stay tokio-free).
#[cfg(any(
    feature = "tokio-runtime",
    any(target_os = "ios", feature = "ios-sync")
))]
fn ffi_config_path() -> std::path::PathBuf {
    #[cfg(feature = "tokio-runtime")]
    let home = dirs::home_dir();
    #[cfg(not(feature = "tokio-runtime"))]
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);

    home.map(|h| h.join(".ztlp").join("config.toml"))
        .unwrap_or_else(|| std::path::PathBuf::from(".ztlp/config.toml"))
}

/// SEC-192 review #6 fix: Load agent-only gateway pins from `agent.toml`.
///
/// This is the legacy pin location (`[gateway].pinned_keys` in agent.toml).
/// The verifier must check this when the root policy is empty to avoid
/// accepting any key when a pin policy was explicitly configured.
#[cfg(any(
    feature = "tokio-runtime",
    any(target_os = "ios", feature = "ios-sync")
))]
fn load_agent_gateway_pins_for_ffi() -> Result<Vec<[u8; 32]>, String> {
    use base64::Engine;

    let agent_config_path = ffi_config_path()
        .parent()
        .map(|p| p.join("agent.toml"))
        .unwrap_or_else(|| std::path::PathBuf::from(".ztlp/agent.toml"));

    let contents = match std::fs::read_to_string(&agent_config_path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Ok(Vec::new()), // Best-effort; if agent.toml is unreadable, proceed.
    };

    let doc: toml::Value = toml::from_str(&contents)
        .map_err(|e| format!("invalid agent config {}: {e}", agent_config_path.display()))?;

    // Look for [gateway].pinned_keys
    let gateway_table = doc.get("gateway").and_then(|v| v.as_table());
    let Some(pinned_keys) = gateway_table.and_then(|t| t.get("pinned_keys")) else {
        return Ok(Vec::new());
    };

    let mut pins = Vec::new();
    if let Some(arr) = pinned_keys.as_array() {
        for item in arr {
            let key_str = item.as_str().ok_or_else(|| {
                format!(
                    "pinned_keys entry in {} is not a string",
                    agent_config_path.display()
                )
            })?;

            // Use the same encoding support as deserialize_pinned_keys:
            // standard base64, URL-safe unpadded base64, or hex
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(key_str.trim())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key_str.trim()))
                .or_else(|_| hex::decode(key_str.trim()).map_err(|_| base64::DecodeError::InvalidLength(0)))
                .map_err(|_| {
                    format!(
                        "pinned_keys entry in {} is not valid encoding (expected base64 or hex): {}",
                        agent_config_path.display(),
                        key_str
                    )
                })?;

            if bytes.len() != 32 {
                return Err(format!(
                    "pinned_keys entry in {} must be 32 bytes, got {} bytes: {}",
                    agent_config_path.display(),
                    bytes.len(),
                    key_str
                ));
            }

            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            pins.push(key);
        }
    }
    Ok(pins)
}

/// Perform the actual Noise_XX handshake over UDP.
#[cfg(feature = "tokio-runtime")]
async fn do_connect(
    identity: &NodeIdentity,
    target: &str,
    service_name: Option<&str>,
    timeout_ms: u64,
    relay_address: Option<&str>,
) -> Result<ActiveSession, String> {
    // Parse target address (gateway/peer)
    let target_addr: SocketAddr = target
        .parse()
        .map_err(|e| format!("invalid target address '{}': {}", target, e))?;

    // If a relay is configured, send packets to the relay instead of directly to the target.
    // The relay will forward based on the session/service info in the HELLO header.
    let send_addr: SocketAddr = if let Some(relay) = relay_address {
        relay
            .parse()
            .map_err(|e| format!("invalid relay address '{}': {}", relay, e))?
    } else {
        target_addr
    };

    // Bind a UDP socket
    let node = TransportNode::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("failed to bind UDP socket: {}", e))?;

    // Create Noise_XX initiator context
    let mut ctx =
        HandshakeContext::new_initiator(identity).map_err(|e| format!("handshake init: {}", e))?;

    let session_id = SessionId::generate();

    // ── Message 1: HELLO ──
    let msg1 = ctx
        .write_message(&crate::transport_keys::initiator_offer())
        .map_err(|e| format!("handshake msg1: {}", e))?;

    let mut hello_hdr = HandshakeHeader::new(MsgType::Hello);
    hello_hdr.session_id = session_id;
    hello_hdr.src_node_id = *identity.node_id.as_bytes();
    hello_hdr.payload_len = msg1.len() as u16;

    // Set service name if specified (for gateway routing)
    if let Some(svc) = service_name {
        hello_hdr.dst_svc_hash =
            encode_service_name(svc).map_err(|e| format!("bad service name: {}", e))?;
    }

    let mut pkt1 = hello_hdr.serialize();
    pkt1.extend_from_slice(&msg1);

    node.send_raw(&pkt1, send_addr)
        .await
        .map_err(|e| format!("send HELLO: {}", e))?;

    // ── Message 2: receive HELLO_ACK (with retransmit) ──
    let mut retry_delay = Duration::from_millis(INITIAL_HANDSHAKE_RETRY_MS);
    let max_retry_delay = Duration::from_millis(MAX_HANDSHAKE_RETRY_MS);
    let overall_timeout = Duration::from_millis(timeout_ms);
    let start = tokio::time::Instant::now();
    let mut retries: u8 = 0;

    let (recv2, recv2_header) = loop {
        if start.elapsed() > overall_timeout {
            return Err("handshake timed out waiting for HELLO_ACK".to_string());
        }

        match tokio::time::timeout(retry_delay, node.recv_raw()).await {
            Ok(Ok((data, _addr))) => {
                if data.len() >= HANDSHAKE_HEADER_SIZE {
                    if let Ok(hdr) = HandshakeHeader::deserialize(&data) {
                        if hdr.msg_type == MsgType::HelloAck && hdr.session_id == session_id {
                            break (data, hdr);
                        }
                    }
                }
                // Not our HELLO_ACK — keep waiting
                continue;
            }
            Ok(Err(e)) => return Err(format!("recv error: {}", e)),
            Err(_) => {
                // Timeout — retransmit HELLO
                retries += 1;
                if retries > MAX_HANDSHAKE_RETRIES {
                    return Err("handshake failed: no HELLO_ACK after retransmits".to_string());
                }
                node.send_raw(&pkt1, send_addr)
                    .await
                    .map_err(|e| format!("retransmit HELLO: {}", e))?;
                retry_delay = (retry_delay * 2).min(max_retry_delay);
            }
        }
    };

    // Process HELLO_ACK noise payload
    let noise_payload2 = &recv2[HANDSHAKE_HEADER_SIZE..];
    let payload2 = ctx
        .read_message(noise_payload2)
        .map_err(|e| format!("handshake msg2: {}", e))?;
    let data_format = crate::transport_keys::initiator_confirm(
        crate::transport_keys::FormatPolicy::process_default(),
        &payload2,
    )
    .map_err(|e| format!("handshake: {}", e))?;

    // ── Message 3: final confirmation (with ClientProfile) ──
    #[cfg(target_os = "ios")]
    let profile = crate::client_profile::ClientProfile::mobile(
        format!("ztlp-ios/{}", env!("CARGO_PKG_VERSION")),
        crate::client_profile::InterfaceType::Unknown,
    );
    #[cfg(not(target_os = "ios"))]
    let profile = crate::client_profile::ClientProfile::desktop(format!(
        "ztlp/{}",
        env!("CARGO_PKG_VERSION")
    ));
    let profile_cbor = profile.to_cbor();
    let msg3 = ctx
        .write_message(&profile_cbor)
        .map_err(|e| format!("handshake msg3: {}", e))?;

    let mut final_hdr = HandshakeHeader::new(MsgType::Data);
    final_hdr.session_id = session_id;
    final_hdr.src_node_id = *identity.node_id.as_bytes();
    final_hdr.payload_len = msg3.len() as u16;

    let mut pkt3 = final_hdr.serialize();
    pkt3.extend_from_slice(&msg3);

    node.send_raw(&pkt3, send_addr)
        .await
        .map_err(|e| format!("send msg3: {}", e))?;

    // Verify handshake completed
    if !ctx.is_finished() {
        return Err("handshake did not complete after 3 messages".to_string());
    }

    // SEC-91 fix: Verify the responder's static key against the configured
    // gateway pins BEFORE finalizing the session. The public pinning API
    // (`ztlp_pin_gateway_key`) promises that subsequent connections reject
    // gateways whose static key does not match a pin. Without this check,
    // a redirected connection could authenticate the wrong gateway.
    // Fail closed: a damaged pin config aborts the connection instead of
    // silently skipping verification.
    let gateway_pins = load_gateway_pins_for_ffi()?;
    if !gateway_pins.is_empty() {
        ctx.verify_gateway_pin(&gateway_pins)
            .map_err(|e| format!("gateway pin verification failed: {e}"))?;
    }

    let peer_node_id = NodeId::from_bytes(recv2_header.src_node_id);
    let (_transport_state, session) = ctx
        .finalize_with_format(peer_node_id, session_id, data_format)
        .map_err(|e| format!("handshake finalize: {}", e))?;

    // Register session in the pipeline
    {
        let mut pipeline = node.pipeline.lock().await;
        pipeline.register_session(session);
    }

    // Check for REJECT frame (server sends after handshake if policy denies)
    {
        let reject_deadline = tokio::time::sleep(Duration::from_millis(500));
        tokio::pin!(reject_deadline);
        loop {
            tokio::select! {
                _ = &mut reject_deadline => break, // No reject — proceed
                result = node.recv_data() => {
                    match result {
                        Ok(Some((plaintext, _from))) => {
                            if RejectFrame::is_reject(&plaintext) {
                                if let Some(reject) = RejectFrame::decode(&plaintext) {
                                    return Err(format!(
                                        "access denied: {} ({})",
                                        reject.message, reject.reason
                                    ));
                                }
                            }
                            // Non-reject data — ignore during this window
                        }
                        Ok(None) => {} // Dropped by pipeline
                        Err(_) => break, // Socket error — proceed
                    }
                }
            }
        }
    }

    let transport = Arc::new(node);
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let bytes_received = Arc::new(AtomicU64::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));

    Ok(ActiveSession {
        session_id,
        peer_node_id,
        peer_addr: send_addr,
        transport,
        bytes_sent,
        bytes_received,
        stop_flag,
        data_seq: Arc::new(AtomicU64::new(0)),
        upload_ack_tx: None,
        send_enqueue_tx: None,
        router_action_tx: None,
        session_id_str: CString::new(hex::encode(session_id.as_bytes())).unwrap_or_default(),
        peer_node_id_str: CString::new(hex::encode(peer_node_id.as_bytes())).unwrap_or_default(),
        peer_addr_str: CString::new(send_addr.to_string()).unwrap_or_default(),
    })
}

#[cfg(feature = "tokio-runtime")]
/// Background receive loop — decrypts incoming packets and invokes the recv callback.
/// Action to take after processing a received packet.
enum RecvAction {
    /// Continue the recv loop (e.g., keepalive frame processed).
    Continue,
    /// Break the recv loop (e.g., server rejected connection).
    Break,
    /// No special action — fall through normally.
    Noop,
}

#[cfg(feature = "tokio-runtime")]
/// Process a single received packet, extracting the logic from recv_loop
/// so it can be wrapped in `catch_unwind` for panic safety.
///
/// SECURITY: This function is called inside catch_unwind. A panic here
/// (e.g., from a malicious server response) will be caught and logged
/// rather than aborting the process.
fn process_recv_packet(
    plaintext: &[u8],
    session_id: SessionId,
    peer_node_id: NodeId,
    peer_addr: SocketAddr,
    inner: &Arc<std::sync::Mutex<ZtlpClientInner>>,
) -> RecvAction {
    // Check if it's a disconnect/reject
    if RejectFrame::is_reject(plaintext) {
        if let Some(reject) = RejectFrame::decode(plaintext) {
            set_last_error(&format!("server rejected: {}", reject.message));
            // Invoke disconnect callback
            if let Ok(guard) = inner.lock() {
                if let Some((cb, ud)) = guard.disconnect_callback {
                    let mut session_handle = ZtlpSession {
                        session_id,
                        peer_node_id,
                        peer_addr,
                        session_id_str: CString::new(hex::encode(session_id.as_bytes()))
                            .unwrap_or_default(),
                        peer_node_id_str: CString::new(hex::encode(peer_node_id.as_bytes()))
                            .unwrap_or_default(),
                        peer_addr_str: CString::new(peer_addr.to_string()).unwrap_or_default(),
                    };
                    cb(
                        ud,
                        &mut session_handle as *mut ZtlpSession,
                        ZtlpResult::Rejected as i32,
                    );
                }
            }
            return RecvAction::Break;
        }
    }

    // Skip keepalive frames (frame_type 0x01) — they're just NAT pings
    if plaintext.len() == 1 && plaintext[0] == 0x01 {
        return RecvAction::Continue;
    }

    // Invoke recv callback
    if let Ok(guard) = inner.lock() {
        if let Some((cb, ud)) = guard.recv_callback {
            let mut session_handle = ZtlpSession {
                session_id,
                peer_node_id,
                peer_addr,
                session_id_str: CString::new(hex::encode(session_id.as_bytes()))
                    .unwrap_or_default(),
                peer_node_id_str: CString::new(hex::encode(peer_node_id.as_bytes()))
                    .unwrap_or_default(),
                peer_addr_str: CString::new(peer_addr.to_string()).unwrap_or_default(),
            };
            cb(
                ud,
                plaintext.as_ptr(),
                plaintext.len(),
                &mut session_handle as *mut ZtlpSession,
            );
        }

        // NOTE: VIP proxy forwarding is now handled in recv_loop (after ACK
        // tracking) so we can deliver data in data_seq order. The recv_loop
        // buffers out-of-order packets and flushes them in sequence.
    }

    RecvAction::Noop
}

#[cfg(feature = "tokio-runtime")]
// `unused_assignments` is allowed here because three diagnostic counters
// (`diag_packets_decrypted`, `diag_acks_sent`, `diag_lock_contention_us`)
// are only consumed inside `diag_log!` / `trace_info!`, which are no-op
// macros under `not(feature = "diag")`. The increments still happen at
// runtime, but rustc sees the assignments as never-read in that build
// mode. See the counter declarations below for the full rationale.
#[allow(unused_assignments)]
async fn recv_loop(
    transport: Arc<TransportNode>,
    bytes_received: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    session_id: SessionId,
    peer_node_id: NodeId,
    peer_addr: SocketAddr,
    inner: Arc<std::sync::Mutex<ZtlpClientInner>>,
) {
    // Tunnel frame types (must match gateway session.ex constants)
    const FRAME_DATA: u8 = 0x00;
    const FRAME_ACK: u8 = 0x01;
    const FRAME_FIN: u8 = 0x02;
    const FRAME_NACK: u8 = 0x03;
    const FRAME_CLOSE: u8 = 0x05;

    // Keepalive watchdog: if no data arrives for this long, treat connection as dead
    let mut last_recv_time = std::time::Instant::now();
    const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(45);
    const DISCONNECT_KEEPALIVE_TIMEOUT: i32 = 100;

    // Track highest contiguous data_seq received for cumulative ACKs.
    // Uses a simple approach: track next_expected and a set of
    // out-of-order seqs received ahead.
    let mut next_expected_seq: u64 = 0;
    let mut received_ahead: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    // Reassembly buffer: holds payloads for out-of-order data_seqs so we
    // can deliver to the VIP proxy in the correct order.
    // For multiplexed streams, we dispatch by stream_id immediately after
    // reassembly — the global data_seq ensures transport-level ordering
    // and ACK correctness, while per-stream dispatch to separate channels
    // allows independent delivery.
    let mut reassembly_buf: std::collections::BTreeMap<u64, (u32, Vec<u8>)> =
        std::collections::BTreeMap::new(); // data_seq → (stream_id, payload)
    let mut vip_next_deliver_seq: u64 = 0;
    let mut _last_data_seq: u64 = 0;
    // Delayed ACK flush: track the last ACK we sent and when we last received data.
    // If we have unacked data older than ACK_FLUSH_TIMEOUT, send an ACK immediately
    // instead of waiting for the coalesce threshold.
    let mut last_acked_data_seq: u64 = 0; // last data_seq we ACK'd (next_expected at ACK time)
    let mut last_data_recv_time: Option<std::time::Instant> = None;
    const ACK_FLUSH_TIMEOUT_MS: u128 = 10; // flush unacked data after 10ms

    // NACK (Negative ACK): when we detect a gap (received_ahead non-empty),
    // wait NACK_GAP_THRESHOLD_MS then send FRAME_NACK listing missing seqs.
    // This tells the gateway exactly which data_seqs to retransmit immediately
    // instead of waiting for exponential RTO backoff.
    let mut gap_detected_at: Option<std::time::Instant> = None;
    let mut last_nack_time: Option<std::time::Instant> = None;
    const NACK_GAP_THRESHOLD_MS: u128 = 50; // wait this long before sending NACK
    const NACK_MIN_INTERVAL_MS: u128 = 100; // rate-limit: one NACK per 100ms
    const MAX_NACK_SEQS: usize = 64; // max missing seqs per NACK frame

    // Rate-limit duplicate re-ACKs to prevent retransmit storms.
    // When gateway fast-retransmits N packets, client receives N duplicates.
    // Without rate limiting, N re-ACKs trigger another fast retransmit → loop.
    let mut last_reack_time: Option<std::time::Instant> = None;
    const REACK_MIN_INTERVAL_MS: u128 = 20; // re-ACK every 20ms during dup storms (was 100ms)

    // ── iOS diagnostic counters ──
    // Track packet flow metrics for diagnosing iOS performance issues.
    // Logged periodically (every 100 packets or 5 seconds) to TunnelLogger.
    //
    // NOTE: Several of these counters are only read from inside the `diag_log!`
    // and `trace_info!` macros, which expand to no-ops when the `diag` feature
    // is disabled. In that build mode rustc correctly flags the assignments as
    // unused. The counters are intentionally kept (a) so the iOS NE diag build
    // sees consistent telemetry, and (b) because the cost of three `u64 += 1`
    // per packet is negligible. The `#[allow]` is narrowly scoped to just the
    // three counters that are unused under `not(feature = "diag")`.
    let mut diag_packets_received: u64 = 0;
    #[allow(unused_assignments, unused_variables)]
    let mut diag_packets_decrypted: u64 = 0;
    #[allow(unused_assignments, unused_variables)]
    let mut diag_acks_sent: u64 = 0;
    let mut diag_reassembly_buf_peak: usize = 0;
    let mut diag_ooo_peak: usize = 0;
    let mut diag_last_report: std::time::Instant = std::time::Instant::now();
    #[allow(unused_assignments, unused_variables)]
    let mut diag_lock_contention_us: u64 = 0;
    const DIAG_REPORT_INTERVAL_MS: u128 = 5000; // report every 5 seconds
    const DIAG_REPORT_PACKET_INTERVAL: u64 = 200; // or every 200 packets

    // Reassembly buffer cap — prevent unbounded memory growth in iOS
    // Network Extension (15MB process limit). Keep a smaller reassembly bound for
    // ios-sync builds while preserving a larger desktop/server default.
    #[cfg(feature = "ios-sync")]
    const REASSEMBLY_MAX_ENTRIES: usize = 64;
    #[cfg(not(feature = "ios-sync"))]
    const REASSEMBLY_MAX_ENTRIES: usize = 256;

    // Cap for received_ahead BTreeSet (out-of-order tracking).
    // 1024 entries × ~56 bytes per BTreeSet node = ~56KB max.
    const RECEIVED_AHEAD_MAX: usize = 1024;

    // NAT keepalive: send an encrypted empty frame every 5s to keep
    // UDP NAT mappings alive. Nebula uses 5s which handles aggressive
    // cellular NATs (some have timeouts as low as 20-30s). The previous
    // 15s interval was too close to the timeout threshold, causing
    // NAT rebinding during active data transfers.
    const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
    // Single-byte 0x01 — gateway sees <<@frame_ack, rest::binary>> with
    // empty rest, which it silently ignores (malformed ACK). This is fine
    // for keepalive purposes; it just needs to be an encrypted packet that
    // keeps the NAT mapping alive.
    const KEEPALIVE_FRAME: [u8; 1] = [0x01];

    let keepalive_transport = transport.clone();
    let keepalive_stop = stop_flag.clone();
    let keepalive_peer = peer_addr;
    let keepalive_session_id = session_id;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
        interval.tick().await; // skip first immediate tick
        loop {
            interval.tick().await;
            if keepalive_stop.load(Ordering::SeqCst) {
                break;
            }
            // Send a minimal encrypted keepalive frame
            if keepalive_transport
                .send_data(keepalive_session_id, &KEEPALIVE_FRAME, keepalive_peer)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    // ── ACK sender via Swift NWConnection callback (separate socket) ──
    //
    // Architecture: recv_loop builds ACK/NACK frames → encrypt locally →
    // fire via FFI callback to Swift, which sends on a dedicated NWConnection.
    //
    // This solves the root cause: ACKs go out on a SEPARATE UDP socket from
    // the one receiving data. No kernel-level sendto/recv contention.
    //
    // Previous approaches (OS thread sendto on same fd, tokio pump, 5x redundant
    // sends) all suffered from single-socket contention under 55Mbps inbound.
    // See SPEED-FIX-PLAN.md for the full analysis.
    //
    // The relay accepts ACKs from any source port because it routes by
    // session_id (Nebula-style), not by (IP, port) tuple.
    let ack_cb: Option<(ZtlpAckSendCallback, SendPtr)> = {
        if let Ok(guard) = inner.lock() {
            guard.ack_send_callback.map(|(cb, ud)| (cb, SendPtr(ud)))
        } else {
            None
        }
    };
    let ack_transport = transport.clone();
    let ack_session_id = session_id;
    let ack_peer_addr = peer_addr;
    let ack_peer_str = std::ffi::CString::new(format!("{}", peer_addr)).unwrap_or_default();

    // Extract raw pointer from ack_cb so the macro doesn't hold a non-Send reference
    // across await points. The raw fn ptr + raw void ptr are both Send-safe in practice
    // (the Swift side guarantees the user_data pointer lives for the session's lifetime).
    let ack_cb_fn: Option<ZtlpAckSendCallback> = ack_cb.map(|(cb, _)| cb);
    let ack_cb_ud: SendPtr = ack_cb
        .map(|(_, ud)| ud)
        .unwrap_or(SendPtr(std::ptr::null_mut()));

    // Pre-extract send_key and shared seq counter for LOCK-FREE ACK encryption.
    // This is critical: encrypt_data() takes the pipeline lock, which blocks recv_data().
    // By extracting the key and using a shared atomic seq counter, we encrypt ACKs
    // without any lock contention with the recv path.
    let (ack_tx_keys, ack_seq_counter) = {
        let pipeline = transport.pipeline.lock().await;
        match pipeline.get_session(&session_id) {
            Some(session) => (Some(session.tx_keys()), session.send_seq_counter()),
            None => {
                tracing::error!("ack setup: session not found");
                (None, Arc::new(std::sync::atomic::AtomicU64::new(0)))
            }
        }
    };

    // Helper: encrypt an ACK/NACK frame and send via the Swift NWConnection callback.
    // Falls back to tokio transport.send_data() if no callback is registered.
    //
    // LOCK-FREE: uses pre-extracted send_key + atomic seq counter.
    // Does NOT touch the pipeline lock — recv_data() runs unblocked.
    macro_rules! send_ack_frame {
        ($frame:expr) => {{
            let frame_ref: &[u8] = &$frame;

            if let Some(cb) = ack_cb_fn {
                // Callback registered — use it exclusively.
                // The callback sends via a separate NWConnection socket,
                // bypassing the main transport entirely. This avoids two problems:
                //   1. send_data().await can block the recv_loop if socket is full
                //   2. send_data() consumes packet_seq from the shared counter;
                //      if it times out, the packet is lost but the seq is burned,
                //      creating gaps in the gateway's recv_window that prevent
                //      later ACK packets from being delivered in-order.
                let seq = crate::transport_keys::reserve_seqs(&ack_seq_counter, 1);
                match ack_tx_keys
                    .as_ref()
                    .ok_or_else(|| "session keys unavailable".to_string())
                    .and_then(|k| {
                        crate::ack_socket::build_encrypted_packet(ack_session_id, k, seq, frame_ref)
                    }) {
                    Ok(wire_bytes) => {
                        cb(
                            ack_cb_ud.0,
                            wire_bytes.as_ptr(),
                            wire_bytes.len(),
                            ack_peer_str.as_ptr(),
                        );
                    }
                    Err(e) => {
                        tracing::warn!("send_ack_frame: callback encrypt failed: {}", e);
                    }
                }
            } else {
                // No callback — fall back to main transport (desktop/CLI path).
                let _ = ack_transport
                    .send_data(ack_session_id, frame_ref, ack_peer_addr)
                    .await;
            }
        }};
    }

    // ── Leveled file logging for diagnosing tunnel issues ──
    //
    // ZTLP_LOG_LEVEL env var controls verbosity:
    //   "off"   — no file logging at all
    //   "error" — errors only
    //   "warn"  — errors + warnings
    //   "info"  — session lifecycle + errors + warnings (DEFAULT)
    //   "debug" — info + frame summaries (periodic, not per-packet)
    //   "trace" — every single recv/frame (17MB/min — diagnostic only!)
    //
    // ZTLP_LOG_FILE env var overrides the log path (default: /tmp/ztlp-recv.log)
    // Log files are rotated at 2MB — previous log moved to .1 suffix.
    const LOG_ROTATE_BYTES: u64 = 2 * 1024 * 1024; // 2MB
    #[derive(Clone, Copy, PartialEq, PartialOrd)]
    enum LogLevel {
        Off = 0,
        Error = 1,
        Warn = 2,
        Info = 3,
        Debug = 4,
        Trace = 5,
    }
    let log_level = match std::env::var("ZTLP_LOG_LEVEL")
        .unwrap_or_else(|_| "info".to_string())
        .to_lowercase()
        .as_str()
    {
        "off" | "none" => LogLevel::Off,
        "error" => LogLevel::Error,
        "warn" | "warning" => LogLevel::Warn,
        "info" => LogLevel::Info,
        "debug" => LogLevel::Debug,
        "trace" | "all" => LogLevel::Trace,
        _ => LogLevel::Info,
    };
    let log_path =
        std::env::var("ZTLP_LOG_FILE").unwrap_or_else(|_| "/tmp/ztlp-recv.log".to_string());
    let open_log_file = |path: &str| -> Option<std::fs::File> {
        if log_level == LogLevel::Off {
            return None;
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()
    };
    let mut debug_log = open_log_file(&log_path);
    let mut log_bytes_written: u64 = debug_log
        .as_ref()
        .and_then(|f| f.metadata().ok())
        .map(|m| m.len())
        .unwrap_or(0);
    let log_start = std::time::Instant::now();
    let log_write = |file: &mut Option<std::fs::File>,
                     bytes_written: &mut u64,
                     start: std::time::Instant,
                     level: LogLevel,
                     msg: &str,
                     cur_level: LogLevel,
                     log_path: &str| {
        if level > cur_level {
            return;
        }
        if let Some(ref mut f) = file {
            use std::io::Write;
            let lvl_str = match level {
                LogLevel::Off => return,
                LogLevel::Error => "ERROR",
                LogLevel::Warn => "WARN",
                LogLevel::Info => "INFO",
                LogLevel::Debug => "DEBUG",
                LogLevel::Trace => "TRACE",
            };
            let elapsed = start.elapsed().as_millis();
            let line = format!("[+{}ms] [{}] {}\n", elapsed, lvl_str, msg);
            let _ = f.write_all(line.as_bytes());
            *bytes_written += line.len() as u64;
            // Rotate if over limit
            if *bytes_written > LOG_ROTATE_BYTES {
                let _ = f.flush();
                drop(file.take());
                let rotated = format!("{}.1", log_path);
                let _ = std::fs::rename(log_path, &rotated);
                if let Ok(new_f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(log_path)
                {
                    *file = Some(new_f);
                }
                *bytes_written = 0;
            }
        }
    };
    // Frame stats for periodic debug-level summaries instead of per-packet logging
    let mut frame_count: u64 = 0;
    let mut frame_bytes: u64 = 0;
    let mut last_frame_summary = std::time::Instant::now();
    log_write(
        &mut debug_log,
        &mut log_bytes_written,
        log_start,
        LogLevel::Info,
        &format!(
            "recv_loop started, session={}, log_level={:?}",
            hex::encode(session_id.as_bytes()),
            match log_level {
                LogLevel::Off => "off",
                LogLevel::Error => "error",
                LogLevel::Warn => "warn",
                LogLevel::Info => "info",
                LogLevel::Debug => "debug",
                LogLevel::Trace => "trace",
            }
        ),
        log_level,
        &log_path,
    );

    loop {
        if stop_flag.load(Ordering::SeqCst) {
            log_write(
                &mut debug_log,
                &mut log_bytes_written,
                log_start,
                LogLevel::Info,
                "recv_loop: stop_flag set, breaking",
                log_level,
                &log_path,
            );
            break;
        }

        match tokio::time::timeout(Duration::from_millis(50), transport.recv_data()).await {
            Ok(Ok(Some((plaintext, _from)))) => {
                last_recv_time = std::time::Instant::now();
                diag_log!(
                    "[ZTLP-RX] {} bytes, first_byte=0x{:02x}",
                    plaintext.len(),
                    plaintext.first().copied().unwrap_or(0)
                );
                log_write(
                    &mut debug_log,
                    &mut log_bytes_written,
                    log_start,
                    LogLevel::Trace,
                    &format!(
                        "recv: {} bytes, first_byte=0x{:02x}",
                        plaintext.len(),
                        plaintext.first().copied().unwrap_or(0)
                    ),
                    log_level,
                    &log_path,
                );

                // SECURITY: Reject oversized packets to prevent memory exhaustion.
                // Maximum UDP payload is 65535 bytes; anything larger indicates a
                // bug or attack. Drop silently and continue.
                if plaintext.len() > MAX_RECV_PACKET_SIZE {
                    trace_warn!(
                        "recv_loop: dropping oversized packet ({} bytes, max {})",
                        plaintext.len(),
                        MAX_RECV_PACKET_SIZE,
                    );
                    continue;
                }

                bytes_received.fetch_add(plaintext.len() as u64, Ordering::Relaxed);

                // Log short packets for debugging
                if plaintext.len() <= 9 {
                    trace_debug!(
                        "recv_loop: short packet len={} first_byte=0x{:02x}",
                        plaintext.len(),
                        plaintext.first().copied().unwrap_or(0)
                    );
                }

                // ── Upload ACK: gateway acknowledging our upload packets ──
                //
                // When the gateway receives our upload data, it sends back:
                //   [FRAME_ACK(0x01) | acked_packet_seq(8 BE)]
                // This is a cumulative ACK — all packets ≤ acked_packet_seq
                // are confirmed received. We feed this to the SendController
                // so it can open the congestion window and stop retransmitting.
                //
                // This check MUST come before the FRAME_DATA check because
                // FRAME_ACK (0x01) with 9 bytes should not fall through to
                // process_recv_packet (which would treat 1-byte 0x01 as keepalive).
                // Gateway ACK format: [FRAME_ACK(1) | cumulative_ack(8) | sack_count(1) | sack_blocks...]
                // Minimum 10 bytes (with sack_count=0), but also accept legacy 9-byte format.
                if plaintext.len() >= 9 && plaintext[0] == FRAME_ACK {
                    let acked_seq =
                        u64::from_be_bytes(plaintext[1..9].try_into().unwrap_or([0u8; 8]));
                    diag_log!(
                        "[ZTLP-RX] FRAME_ACK (upload) acked_seq={} len={}",
                        acked_seq,
                        plaintext.len()
                    );
                    trace_debug!("recv_loop: FRAME_ACK (upload) acked_seq={}", acked_seq);
                    log_write(
                        &mut debug_log,
                        &mut log_bytes_written,
                        log_start,
                        LogLevel::Info,
                        &format!("FRAME_ACK (upload) acked_seq={}", acked_seq),
                        log_level,
                        &log_path,
                    );
                    // Forward to SendController via the upload ACK channel
                    if let Ok(guard) = inner.lock() {
                        if let Some(ref session) = guard.active_session {
                            if let Some(ref tx) = session.upload_ack_tx {
                                let _ = tx.send(acked_seq);
                            }
                        }
                    }
                    continue;
                }

                // ── ACK logic: track received data_seqs and send cumulative ACKs ──
                //
                // The gateway uses a windowed ARQ protocol: it sends up to
                // @send_window_size packets, then waits for ACKs before sending
                // more. Without ACKs, only the first window (~8 × 1200B = 9.6KB)
                // gets delivered, causing large responses to stall.
                //
                // ACK frame format: [FRAME_ACK(0x01) | data_seq(8 bytes BE)]
                // This tells the gateway: "I've received everything up to and
                // including data_seq N" — it can remove those from its send
                // buffer and advance the window.
                if plaintext.len() > 9 && plaintext[0] == FRAME_DATA {
                    // Parse FRAME_DATA — two formats:
                    // Multiplexed: [0x00 | stream_id(4 BE) | data_seq(8 BE) | payload] (13+ bytes)
                    // Legacy:      [0x00 | data_seq(8 BE) | payload] (9+ bytes)
                    // Detection: if stream_id > 0, it's multiplexed (stream IDs start at 1)
                    let (stream_id, data_seq, payload) = if plaintext.len() >= 13 {
                        let candidate_stream_id =
                            u32::from_be_bytes(plaintext[1..5].try_into().unwrap_or([0u8; 4]));
                        if candidate_stream_id > 0 {
                            // Multiplexed format
                            let ds =
                                u64::from_be_bytes(plaintext[5..13].try_into().unwrap_or([0u8; 8]));
                            (candidate_stream_id, ds, plaintext[13..].to_vec())
                        } else {
                            // Legacy format (stream_id bytes happen to look like 0)
                            let ds =
                                u64::from_be_bytes(plaintext[1..9].try_into().unwrap_or([0u8; 8]));
                            (0u32, ds, plaintext[9..].to_vec())
                        }
                    } else {
                        // Short packet — must be legacy format
                        let ds = u64::from_be_bytes(plaintext[1..9].try_into().unwrap_or([0u8; 8]));
                        (0u32, ds, plaintext[9..].to_vec())
                    };

                    diag_log!(
                        "[ZTLP-RX] FRAME_DATA stream={} data_seq={} payload={} expected={}",
                        stream_id,
                        data_seq,
                        payload.len(),
                        next_expected_seq
                    );
                    // Per-frame trace logging (very verbose)
                    log_write(
                        &mut debug_log,
                        &mut log_bytes_written,
                        log_start,
                        LogLevel::Trace,
                        &format!(
                            "FRAME_DATA stream={} data_seq={} payload_len={} expected={}",
                            stream_id,
                            data_seq,
                            payload.len(),
                            next_expected_seq
                        ),
                        log_level,
                        &log_path,
                    );
                    // Periodic debug-level summary (every 5 seconds)
                    frame_count += 1;
                    frame_bytes += payload.len() as u64;
                    if last_frame_summary.elapsed() >= Duration::from_secs(5) {
                        log_write(
                            &mut debug_log,
                            &mut log_bytes_written,
                            log_start,
                            LogLevel::Debug,
                            &format!(
                                "frame_summary: {} frames, {} bytes in last {:.1}s",
                                frame_count,
                                frame_bytes,
                                last_frame_summary.elapsed().as_secs_f64()
                            ),
                            log_level,
                            &log_path,
                        );
                        frame_count = 0;
                        frame_bytes = 0;
                        last_frame_summary = std::time::Instant::now();
                    }

                    // Update cumulative ACK tracking (global across all streams)
                    last_data_recv_time = Some(std::time::Instant::now());
                    let is_duplicate = data_seq < next_expected_seq;
                    if data_seq == next_expected_seq {
                        next_expected_seq = data_seq + 1;
                        while received_ahead.remove(&next_expected_seq) {
                            next_expected_seq += 1;
                        }
                        // Gap cleared if all out-of-order packets consumed
                        if received_ahead.is_empty() {
                            gap_detected_at = None;
                        }
                    } else if data_seq > next_expected_seq {
                        if received_ahead.len() < RECEIVED_AHEAD_MAX {
                            received_ahead.insert(data_seq);
                        }
                        // Start gap timer if this is first out-of-order packet
                        if gap_detected_at.is_none() {
                            gap_detected_at = Some(std::time::Instant::now());
                        }
                    }
                    _last_data_seq = data_seq;

                    // Re-ACK duplicates so gateway can clear its send_buffer,
                    // but rate-limit to prevent retransmit storms: gateway fast-retransmits
                    // N packets → N duplicates → N re-ACKs → another fast retransmit → loop.
                    if is_duplicate && next_expected_seq > 0 {
                        diag_log!(
                            "[ZTLP-RX] DUPLICATE data_seq={} (expected={})",
                            data_seq,
                            next_expected_seq
                        );
                        let should_reack = last_reack_time
                            .map(|t| t.elapsed().as_millis() >= REACK_MIN_INTERVAL_MS)
                            .unwrap_or(true);
                        if should_reack {
                            let ack_seq = next_expected_seq.saturating_sub(1);
                            let mut ack_frame = Vec::with_capacity(9);
                            ack_frame.push(FRAME_ACK);
                            ack_frame.extend_from_slice(&ack_seq.to_be_bytes());
                            send_ack_frame!(ack_frame);
                            diag_log!(
                                "[ZTLP-TX] re-ACK ack_seq={} for dup data_seq={}",
                                ack_seq,
                                data_seq
                            );
                            trace_info!(
                                "recv_loop: re-ACK for duplicate data_seq={}, ack_seq={}",
                                data_seq,
                                ack_seq
                            );
                            last_acked_data_seq = next_expected_seq;
                            last_data_recv_time = None;
                            last_reack_time = Some(std::time::Instant::now());
                        }
                        continue; // Don't re-deliver duplicate to VIP proxy
                    }

                    // ── Delivery to VIP proxy ──
                    // Buffer for ordered delivery, then flush contiguous.
                    // For mux: dispatch to per-stream channel.
                    // For legacy: dispatch to stream_id=0.
                    if stream_id == 0 && data_seq == 0 && vip_next_deliver_seq > 0 {
                        trace_info!(
                            "recv_loop: detected stream reset (data_seq=0, expected={})",
                            vip_next_deliver_seq
                        );
                        reassembly_buf.clear();
                        vip_next_deliver_seq = 0;
                    }

                    if data_seq >= vip_next_deliver_seq {
                        // Cap reassembly buffer to prevent OOM in iOS NE
                        if reassembly_buf.len() >= REASSEMBLY_MAX_ENTRIES {
                            trace_warn!(
                                "recv_loop: reassembly buffer full ({} entries), dropping data_seq={}",
                                reassembly_buf.len(), data_seq
                            );
                            diag_log!(
                                "[ZTLP-DIAG] reassembly_buf FULL len={} dropping seq={}",
                                reassembly_buf.len(),
                                data_seq
                            );
                        } else {
                            reassembly_buf.insert(data_seq, (stream_id, payload));
                        }
                    }

                    // Track diagnostic peaks
                    if reassembly_buf.len() > diag_reassembly_buf_peak {
                        diag_reassembly_buf_peak = reassembly_buf.len();
                    }
                    if received_ahead.len() > diag_ooo_peak {
                        diag_ooo_peak = received_ahead.len();
                    }

                    // Flush contiguous packets to VIP proxy or packet router.
                    // CRITICAL: distinguish channel-full (backpressure → retry) from
                    // stream-not-found (closed → skip). Dropping data on channel-full
                    // causes permanent TCP gaps; blocking on stream-closed causes deadlock.
                    if let Ok(mut guard) = inner.lock() {
                        let has_vip = guard.vip_proxy.is_some();
                        let has_router = guard.packet_router.is_some();

                        while let Some((sid, data)) = reassembly_buf.remove(&vip_next_deliver_seq) {
                            let mut dispatched = false;
                            let mut backpressure = false;

                            if has_vip {
                                if let Some(ref proxy) = guard.vip_proxy {
                                    match proxy.dispatcher().dispatch(sid, data.clone()) {
                                        Ok(()) => dispatched = true,
                                        Err(crate::vip::DispatchError::ChannelFull) => {
                                            backpressure = true
                                        }
                                        Err(crate::vip::DispatchError::NoStream) => {
                                            // Stream closed/unregistered — skip, don't block
                                        }
                                    }
                                }
                            }

                            if !dispatched && !backpressure && has_router {
                                if let Some(ref mut router) = guard.packet_router {
                                    router.process_gateway_data(sid, &data);
                                }
                            }

                            if backpressure {
                                // Channel full — put it back and stop flushing.
                                // Next recv iteration retries after consumer drains.
                                reassembly_buf.insert(vip_next_deliver_seq, (sid, data));
                                trace_debug!(
                                    "recv_loop: dispatch backpressure at data_seq={}, will retry",
                                    vip_next_deliver_seq
                                );
                                break;
                            }

                            // Either dispatched or stream gone — advance either way
                            vip_next_deliver_seq += 1;
                        }
                    }

                    // Delayed ACK: only send every ACK_COALESCE_COUNT packets,
                    // or immediately when there's an out-of-order gap (to trigger
                    // fast retransmit on the gateway), or during startup (first
                    // 64 packets ACK every 2 to help BBR ramp up).
                    // This reduces ACK count from ~870 (for 1MB) to ~70.
                    const ACK_COALESCE_COUNT: u64 = 8; // ACK every 8 packets — less outbound pressure on iOS
                    const ACK_STARTUP_EVERY: u64 = 2;
                    const ACK_STARTUP_THRESHOLD: u64 = 64;
                    let has_gap = !received_ahead.is_empty();
                    let in_startup = next_expected_seq < ACK_STARTUP_THRESHOLD;
                    let is_coalesce_point = if in_startup {
                        next_expected_seq.is_multiple_of(ACK_STARTUP_EVERY)
                    } else {
                        next_expected_seq.is_multiple_of(ACK_COALESCE_COUNT)
                    };
                    let is_first = next_expected_seq <= 1;

                    if is_coalesce_point || has_gap || is_first {
                        let ack_seq = next_expected_seq.saturating_sub(1);
                        let mut ack_frame = Vec::with_capacity(9);
                        ack_frame.push(FRAME_ACK);
                        ack_frame.extend_from_slice(&ack_seq.to_be_bytes());

                        send_ack_frame!(ack_frame);
                        diag_log!("[ZTLP-TX] ACK ack_seq={} via callback", ack_seq);
                        trace_info!(
                            "recv_loop: ACK data_seq={} direct (gap={}, coalesce={}, first={})",
                            ack_seq,
                            has_gap,
                            is_coalesce_point,
                            is_first
                        );
                        last_acked_data_seq = next_expected_seq;
                        last_data_recv_time = None; // ACK sent, reset timer
                        diag_acks_sent += 1;
                    }

                    // ── Periodic diagnostic report ──
                    diag_packets_received += 1;
                    diag_packets_decrypted += 1;
                    let now_diag = std::time::Instant::now();
                    if diag_packets_received.is_multiple_of(DIAG_REPORT_PACKET_INTERVAL)
                        || now_diag.duration_since(diag_last_report).as_millis()
                            > DIAG_REPORT_INTERVAL_MS
                    {
                        let elapsed_ms = now_diag.duration_since(diag_last_report).as_millis();
                        // `pps` and the other diag counters are only consumed
                        // inside `diag_log!` / `trace_info!`, which expand to a
                        // no-op under `not(feature = "diag")`. Suppress the
                        // resulting unused_variables warning in that build.
                        #[cfg_attr(not(feature = "diag"), allow(unused_variables))]
                        let pps = if elapsed_ms > 0 {
                            diag_packets_received as u128 * 1000 / elapsed_ms
                        } else {
                            0
                        };
                        diag_log!(
                            "[ZTLP-DIAG] pkts={} decrypted={} acks_sent={} next_expected={} reassembly_buf={}/{} ooo_peak={} lock_us={} pps={}",
                            diag_packets_received, diag_packets_decrypted, diag_acks_sent,
                            next_expected_seq, reassembly_buf.len(), REASSEMBLY_MAX_ENTRIES,
                            diag_ooo_peak, diag_lock_contention_us, pps
                        );
                        trace_info!(
                            "recv_diag: pkts={} acks={} next_seq={} reasm_buf={} ooo_peak={} pps={}",
                            diag_packets_received, diag_acks_sent, next_expected_seq,
                            reassembly_buf.len(), diag_ooo_peak, pps
                        );
                        // Reset periodic counters
                        diag_last_report = now_diag;
                        diag_lock_contention_us = 0;
                        diag_ooo_peak = 0;
                    }
                } else if plaintext.len() >= 5 && plaintext[0] == FRAME_FIN {
                    // Per-stream FIN or legacy FIN
                    let fin_stream_id = if plaintext.len() >= 5 {
                        u32::from_be_bytes(plaintext[1..5].try_into().unwrap_or([0u8; 4]))
                    } else {
                        0
                    };
                    if fin_stream_id > 0 {
                        // Multiplexed stream FIN — close the stream's dispatcher channel
                        log_write(
                            &mut debug_log,
                            &mut log_bytes_written,
                            log_start,
                            LogLevel::Info,
                            &format!("FRAME_FIN stream={}", fin_stream_id),
                            log_level,
                            &log_path,
                        );
                        if let Ok(mut guard) = inner.lock() {
                            if let Some(ref proxy) = guard.vip_proxy {
                                proxy.dispatcher().close_stream(fin_stream_id);
                            }
                            // Also notify packet router of stream close
                            if let Some(ref mut router) = guard.packet_router {
                                router.process_gateway_close(fin_stream_id);
                            }
                        }
                    } else {
                        // Legacy FIN (entire session)
                        log_write(
                            &mut debug_log,
                            &mut log_bytes_written,
                            log_start,
                            LogLevel::Info,
                            &format!("FRAME_FIN (legacy), next_expected={}", next_expected_seq),
                            log_level,
                            &log_path,
                        );
                        if next_expected_seq > 0 {
                            let ack_seq = next_expected_seq - 1;
                            let mut ack_frame = Vec::with_capacity(9);
                            ack_frame.push(FRAME_ACK);
                            ack_frame.extend_from_slice(&ack_seq.to_be_bytes());
                            send_ack_frame!(ack_frame);
                        }
                    }
                } else if !plaintext.is_empty() && plaintext[0] == FRAME_CLOSE {
                    // FRAME_CLOSE: remote closed a stream
                    if plaintext.len() >= 5 {
                        let close_stream_id =
                            u32::from_be_bytes(plaintext[1..5].try_into().unwrap_or([0u8; 4]));
                        log_write(
                            &mut debug_log,
                            &mut log_bytes_written,
                            log_start,
                            LogLevel::Info,
                            &format!("FRAME_CLOSE stream={}", close_stream_id),
                            log_level,
                            &log_path,
                        );
                        if let Ok(mut guard) = inner.lock() {
                            if let Some(ref proxy) = guard.vip_proxy {
                                proxy.dispatcher().close_stream(close_stream_id);
                            }
                            if let Some(ref mut router) = guard.packet_router {
                                router.process_gateway_close(close_stream_id);
                            }
                        }
                    }
                }

                // SECURITY: Wrap the decrypt+process path in catch_unwind to
                // prevent a panic from a malicious server response from aborting
                // the entire process. On panic, log the error and continue the
                // recv loop so the session can recover or be cleanly shut down.
                let process_result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    process_recv_packet(&plaintext, session_id, peer_node_id, peer_addr, &inner)
                }));

                match process_result {
                    Ok(RecvAction::Continue) => continue,
                    Ok(RecvAction::Break) => break,
                    Ok(RecvAction::Noop) => {}
                    Err(panic_info) => {
                        // A panic occurred during packet processing — log and continue.
                        // This prevents a malicious server response from killing the client.
                        let msg = if let Some(s) = panic_info.downcast_ref::<&str>() {
                            s.to_string()
                        } else if let Some(s) = panic_info.downcast_ref::<String>() {
                            s.clone()
                        } else {
                            "unknown panic".to_string()
                        };
                        tracing::error!(
                            "recv_loop: panic during packet processing (recovered): {}",
                            msg,
                        );
                        continue;
                    }
                }
            }
            Ok(Ok(None)) => {
                // Packet dropped by pipeline or decrypt failure — continue
                diag_log!("[ZTLP-RX] packet dropped (pipeline/decrypt)");
                log_write(
                    &mut debug_log,
                    &mut log_bytes_written,
                    log_start,
                    LogLevel::Debug,
                    "recv: packet dropped by pipeline (None)",
                    log_level,
                    &log_path,
                );
            }
            Ok(Err(e)) => {
                // Socket error — clean up
                log_write(
                    &mut debug_log,
                    &mut log_bytes_written,
                    log_start,
                    LogLevel::Error,
                    &format!("recv: socket error: {}", e),
                    log_level,
                    &log_path,
                );
                break;
            }
            Err(_) => {
                // Timeout — flush delayed ACKs if needed
                if let Some(recv_time) = last_data_recv_time {
                    if recv_time.elapsed().as_millis() >= ACK_FLUSH_TIMEOUT_MS
                        && next_expected_seq > last_acked_data_seq
                    {
                        // Unacked data has been sitting for >50ms — flush ACK now
                        let ack_seq = next_expected_seq.saturating_sub(1);
                        let mut ack_frame = Vec::with_capacity(9);
                        ack_frame.push(FRAME_ACK);
                        ack_frame.extend_from_slice(&ack_seq.to_be_bytes());

                        send_ack_frame!(ack_frame);
                        trace_info!("recv_loop: delayed ACK flush data_seq={} direct", ack_seq);
                        last_acked_data_seq = next_expected_seq;
                        last_data_recv_time = None;
                    }
                }

                // NACK: if we have a persistent gap (out-of-order packets received
                // but expected_seq hasn't arrived), tell the gateway exactly which
                // data_seqs are missing so it can retransmit immediately.
                if !received_ahead.is_empty() {
                    let gap_old_enough = gap_detected_at
                        .map(|t| t.elapsed().as_millis() >= NACK_GAP_THRESHOLD_MS)
                        .unwrap_or(false);
                    let nack_allowed = last_nack_time
                        .map(|t| t.elapsed().as_millis() >= NACK_MIN_INTERVAL_MS)
                        .unwrap_or(true);

                    if gap_old_enough && nack_allowed {
                        // Build list of missing data_seqs between next_expected and
                        // the highest buffered seq
                        let max_buffered = received_ahead
                            .iter()
                            .next_back()
                            .copied()
                            .unwrap_or(next_expected_seq);
                        let mut missing: Vec<u64> = Vec::new();
                        let mut seq = next_expected_seq;
                        while seq <= max_buffered && missing.len() < MAX_NACK_SEQS {
                            if !received_ahead.contains(&seq) {
                                missing.push(seq);
                            }
                            seq += 1;
                        }

                        if !missing.is_empty() {
                            // Encode NACK: [FRAME_NACK(1) | count(2 BE) | seq1(8 BE) | seq2(8 BE) | ...]
                            let count = missing.len() as u16;
                            let mut nack_frame = Vec::with_capacity(1 + 2 + (count as usize) * 8);
                            nack_frame.push(FRAME_NACK);
                            nack_frame.extend_from_slice(&count.to_be_bytes());
                            for &ms in &missing {
                                nack_frame.extend_from_slice(&ms.to_be_bytes());
                            }

                            send_ack_frame!(nack_frame);

                            trace_info!(
                                "recv_loop: NACK sent for {} missing seqs (expected={}, max_buffered={}, first_missing={})",
                                missing.len(), next_expected_seq, max_buffered, missing[0]
                            );
                            last_nack_time = Some(std::time::Instant::now());
                        }
                    }
                }

                // Check keepalive watchdog
                if last_recv_time.elapsed() > KEEPALIVE_TIMEOUT {
                    trace_warn!(
                        "recv_loop: keepalive timeout ({}s without data)",
                        KEEPALIVE_TIMEOUT.as_secs()
                    );
                    // Invoke disconnect callback
                    if let Ok(guard) = inner.lock() {
                        if let Some((cb, ud)) = guard.disconnect_callback {
                            let mut session_handle = ZtlpSession {
                                session_id,
                                peer_node_id,
                                peer_addr,
                                session_id_str: CString::new(hex::encode(session_id.as_bytes()))
                                    .unwrap_or_default(),
                                peer_node_id_str: CString::new(hex::encode(
                                    peer_node_id.as_bytes(),
                                ))
                                .unwrap_or_default(),
                                peer_addr_str: CString::new(peer_addr.to_string())
                                    .unwrap_or_default(),
                            };
                            cb(ud, &mut session_handle, DISCONNECT_KEEPALIVE_TIMEOUT);
                        }
                    }
                    // Update state and stop VIP proxy (it holds refs to old transport)
                    if let Ok(mut guard) = inner.lock() {
                        if let Some(ref mut proxy) = guard.vip_proxy {
                            proxy.stop();
                        }
                        if let Some(ref mut dns) = guard.dns_server {
                            dns.stop();
                        }
                        guard.state = ConnectionState::Disconnected;
                        guard.active_session = None;
                    }
                    break;
                }
            }
        }
    }

    // Mark as disconnected
    if let Ok(mut guard) = inner.lock() {
        guard.state = ConnectionState::Disconnected;
    }
}

/// Disconnect from the current session.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_disconnect(client: *mut ZtlpClient) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    // Stop VIP proxy first (before clearing session)
    if let Some(ref mut proxy) = guard.vip_proxy {
        proxy.stop();
    }

    if let Some(ref session) = guard.active_session {
        session.stop_flag.store(true, Ordering::SeqCst);
    }
    guard.active_session = None;
    guard.state = ConnectionState::Disconnected;
    ZtlpResult::Ok as i32
}

/// Disconnect the tunnel transport session only.
///
/// Unlike `ztlp_disconnect`, this keeps the VIP proxy listeners alive and
/// the runtime running. Used for reconnect flows — after calling this,
/// call `ztlp_connect` again and then `ztlp_vip_start` to hot-swap the
/// tunnel session in the existing proxy listeners.
///
/// This avoids the need to rebind TCP ports (which drops in-flight connections)
/// and prevents the admin password prompt that setupNetworking requires.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_disconnect_transport(client: *mut ZtlpClient) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    // Stop the recv loop but keep VIP proxy listeners running
    if let Some(ref session) = guard.active_session {
        session.stop_flag.store(true, Ordering::SeqCst);
    }
    guard.active_session = None;
    // Set to reconnecting (not disconnected) — keeps VIP proxy ready
    guard.state = ConnectionState::Reconnecting;
    tracing::info!("transport disconnected (VIP proxy listeners preserved)");
    ZtlpResult::Ok as i32
}

/// Listen for incoming ZTLP connections (placeholder — used by responder/server).
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_listen(
    client: *mut ZtlpClient,
    bind_addr: *const c_char,
    _config: *const ZtlpConfig,
    _callback: ZtlpConnectCallback,
    _user_data: *mut c_void,
) -> i32 {
    if client.is_null() || bind_addr.is_null() {
        set_last_error("client or bind_addr is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    ZtlpResult::Ok as i32
}

// ── Data functions — REAL IMPLEMENTATION ────────────────────────────────

/// Send encrypted data through the active ZTLP session.
///
/// The data is encrypted with ChaCha20-Poly1305 using the session keys
/// derived from the Noise_XX handshake, wrapped in a ZTLP data packet,
/// and sent over UDP to the peer.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_send(client: *mut ZtlpClient, data: *const u8, len: usize) -> i32 {
    if client.is_null() || data.is_null() {
        set_last_error("client or data is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    if len == 0 {
        return ZtlpResult::Ok as i32;
    }

    let client = unsafe { &*client };
    let data_slice = unsafe { std::slice::from_raw_parts(data, len) };

    let guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    if guard.state != ConnectionState::Connected {
        set_last_error("not connected");
        return ZtlpResult::NotConnected as i32;
    }

    let session = match guard.active_session.as_ref() {
        Some(s) => s,
        None => {
            set_last_error("no active session");
            return ZtlpResult::SessionNotFound as i32;
        }
    };

    let transport = session.transport.clone();
    let session_id = session.session_id;
    let peer_addr = session.peer_addr;
    let bytes_sent = session.bytes_sent.clone();
    let data_seq = session.data_seq.fetch_add(1, Ordering::Relaxed);
    let raw_payload = data_slice.to_vec();

    // Wrap in tunnel frame: [FRAME_DATA(1) | data_seq(8 BE) | payload]
    // The gateway expects this framing before decrypted TCP data.
    const FRAME_DATA: u8 = 0x00;
    let mut framed = Vec::with_capacity(1 + 8 + raw_payload.len());
    framed.push(FRAME_DATA);
    framed.extend_from_slice(&data_seq.to_be_bytes());
    framed.extend_from_slice(&raw_payload);

    // Send on the runtime — we can't block here
    guard.runtime.spawn(async move {
        if let Err(e) = transport.send_data(session_id, &framed, peer_addr).await {
            set_last_error(&format!("send failed: {}", e));
        } else {
            bytes_sent.fetch_add(raw_payload.len() as u64, Ordering::Relaxed);
        }
    });

    ZtlpResult::Ok as i32
}

#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_set_recv_callback(
    client: *mut ZtlpClient,
    callback: ZtlpRecvCallback,
    user_data: *mut c_void,
) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };
    guard.recv_callback = Some((callback, user_data));
    ZtlpResult::Ok as i32
}

#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_set_disconnect_callback(
    client: *mut ZtlpClient,
    callback: ZtlpDisconnectCallback,
    user_data: *mut c_void,
) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };
    guard.disconnect_callback = Some((callback, user_data));
    ZtlpResult::Ok as i32
}

#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_set_ack_send_callback(
    client: *mut ZtlpClient,
    callback: ZtlpAckSendCallback,
    user_data: *mut c_void,
) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };
    guard.ack_send_callback = Some((callback, user_data));
    ZtlpResult::Ok as i32
}

// ── Session info functions ──────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn ztlp_session_peer_node_id(session: *const ZtlpSession) -> *const c_char {
    if session.is_null() {
        set_last_error("session handle is null");
        return std::ptr::null();
    }
    let session = unsafe { &*session };
    session.peer_node_id_str.as_ptr()
}

#[no_mangle]
pub extern "C" fn ztlp_session_id(session: *const ZtlpSession) -> *const c_char {
    if session.is_null() {
        set_last_error("session handle is null");
        return std::ptr::null();
    }
    let session = unsafe { &*session };
    session.session_id_str.as_ptr()
}

#[no_mangle]
pub extern "C" fn ztlp_session_peer_addr(session: *const ZtlpSession) -> *const c_char {
    if session.is_null() {
        set_last_error("session handle is null");
        return std::ptr::null();
    }
    let session = unsafe { &*session };
    session.peer_addr_str.as_ptr()
}

// ── Stats functions ─────────────────────────────────────────────────────

/// Get the number of bytes sent through the active session.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_bytes_sent(client: *const ZtlpClient) -> u64 {
    if client.is_null() {
        return 0;
    }
    let client = unsafe { &*client };
    let guard = match client.inner.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    guard
        .active_session
        .as_ref()
        .map(|s| s.bytes_sent.load(Ordering::Relaxed))
        .unwrap_or(0)
}

/// Get the number of bytes received through the active session.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_bytes_received(client: *const ZtlpClient) -> u64 {
    if client.is_null() {
        return 0;
    }
    let client = unsafe { &*client };
    let guard = match client.inner.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    guard
        .active_session
        .as_ref()
        .map(|s| s.bytes_received.load(Ordering::Relaxed))
        .unwrap_or(0)
}

// ── Tunnel functions ────────────────────────────────────────────────────

#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_tunnel_start(
    client: *mut ZtlpClient,
    _local_port: u16,
    remote_host: *const c_char,
    _remote_port: u16,
    _callback: ZtlpConnectCallback,
    _user_data: *mut c_void,
) -> i32 {
    if client.is_null() || remote_host.is_null() {
        set_last_error("client or remote_host is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };
    if guard.state != ConnectionState::Connected {
        set_last_error("not connected");
        return ZtlpResult::NotConnected as i32;
    }
    ZtlpResult::Ok as i32
}

#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_tunnel_stop(client: *mut ZtlpClient) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    ZtlpResult::Ok as i32
}

// ── Utility functions ───────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn ztlp_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_version() -> *const c_char {
    static VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
    VERSION.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn ztlp_last_error() -> *const c_char {
    LAST_ERROR.with(|cell| match cell.borrow().as_ref() {
        Some(cstr) => cstr.as_ptr(),
        None => std::ptr::null(),
    })
}

// ── VIP Proxy functions ─────────────────────────────────────────────────

/// Register a service with a VIP (Virtual IP) address and port.
///
/// The VIP proxy will listen on `vip:port` and forward TCP traffic
/// through the ZTLP tunnel.
///
/// # Example
/// ```c
/// ztlp_vip_add_service(client, "beta", "127.0.55.1", 80);
/// ztlp_vip_add_service(client, "beta", "127.0.55.1", 443);
/// ```
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_vip_add_service(
    client: *mut ZtlpClient,
    name: *const c_char,
    vip: *const c_char,
    port: u16,
) -> i32 {
    if client.is_null() || name.is_null() || vip.is_null() {
        set_last_error("client, name, or vip is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let client = unsafe { &*client };
    let name_str = unsafe { CStr::from_ptr(name) };
    let name_string = match name_str.to_str() {
        Ok(s) => s.to_string(),
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in name: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    let vip_str = unsafe { CStr::from_ptr(vip) };
    let vip_string = match vip_str.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in vip: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    let vip_addr: std::net::Ipv4Addr = match vip_string.parse() {
        Ok(a) => a,
        Err(e) => {
            set_last_error(&format!("invalid VIP address '{}': {}", vip_string, e));
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    // Initialize VIP proxy if needed
    if guard.vip_proxy.is_none() {
        guard.vip_proxy = Some(VipProxy::new());
    }

    if let Some(ref mut proxy) = guard.vip_proxy {
        if let Err(e) = proxy.add_service(name_string.clone(), vip_addr, port) {
            set_last_error(&e);
            return ZtlpResult::InvalidArgument as i32;
        }
    }

    // Also update the shared DNS registry
    let registry = guard.vip_registry.clone();
    guard.runtime.spawn(async move {
        let mut reg = registry.write().await;
        reg.insert(name_string, vip_addr);
    });

    ZtlpResult::Ok as i32
}

/// Start VIP proxy listeners for all registered services.
///
/// Requires an active ZTLP session. Each registered service will get
/// a TCP listener on its VIP:port that pipes data through the tunnel.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_vip_start(client: *mut ZtlpClient) -> i32 {
    ios_log("[ZTLP] ztlp_vip_start called");
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let client = unsafe { &*client };
    ios_log("[ZTLP] vip_start: acquiring lock...");
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };
    ios_log("[ZTLP] vip_start: lock acquired");

    if guard.state != ConnectionState::Connected {
        set_last_error("not connected — connect first, then start VIP proxy");
        ios_log("[ZTLP] vip_start: not connected");
        return ZtlpResult::NotConnected as i32;
    }

    let session = match guard.active_session.as_ref() {
        Some(s) => s,
        None => {
            set_last_error("no active session");
            ios_log("[ZTLP] vip_start: no active session");
            return ZtlpResult::SessionNotFound as i32;
        }
    };

    let transport = session.transport.clone();
    let session_id = session.session_id;
    let peer_addr = session.peer_addr;
    let data_seq = session.data_seq.clone();
    let bytes_sent = session.bytes_sent.clone();
    let runtime_handle = guard.runtime.handle().clone();

    let mut proxy = match guard.vip_proxy.take() {
        Some(p) => p,
        None => {
            set_last_error("no services registered — call ztlp_vip_add_service first");
            ios_log("[ZTLP] vip_start: no services registered");
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    // Drop the lock BEFORE block_on to avoid deadlock with recv_loop.
    // recv_loop constantly locks inner to process packets — holding the lock
    // during block_on can deadlock if recv_loop is waiting for the lock.
    ios_log("[ZTLP] vip_start: dropping lock before proxy.start()");
    drop(guard);

    // Start proxy listeners on the runtime (lock is NOT held)
    ios_log("[ZTLP] vip_start: calling proxy.start()...");
    let result = runtime_handle.block_on(async {
        proxy
            .start(transport, session_id, peer_addr, data_seq, bytes_sent)
            .await
    });
    ios_log("[ZTLP] vip_start: proxy.start() returned");

    // Re-acquire lock to store results
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned after vip_start: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    guard.vip_proxy = Some(proxy);

    match result {
        Ok((ack_tx, send_enqueue_tx)) => {
            // Store the ACK channel sender so the recv_loop can feed
            // gateway upload ACKs to the SendController.
            // Store the send_enqueue_tx so the recv_loop can route download
            // ACKs through the SendController (for reliable delivery).
            if let Some(ref mut session) = guard.active_session {
                session.upload_ack_tx = Some(ack_tx);
                session.send_enqueue_tx = Some(send_enqueue_tx);
            }
            ios_log("[ZTLP] vip_start: OK, channels stored");
            ZtlpResult::Ok as i32
        }
        Err(e) => {
            ios_log(&format!("[ZTLP] vip_start: FAILED: {}", e));
            set_last_error(&format!("VIP proxy start failed: {e}"));
            ZtlpResult::ConnectionError as i32
        }
    }
}

/// Stop all VIP proxy listeners.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_vip_stop(client: *mut ZtlpClient) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    if let Some(ref mut proxy) = guard.vip_proxy {
        proxy.stop();
    }

    ZtlpResult::Ok as i32
}

// ── DNS Resolver functions ──────────────────────────────────────────────

/// Start the ZTLP DNS resolver on the given listen address.
///
/// Resolves `*.ztlp` domain queries to VIP addresses based on registered
/// services. Typically bound to `127.0.55.53:53`.
///
/// # macOS Setup
/// Create `/etc/resolver/ztlp` with:
/// ```text
/// nameserver 127.0.55.53
/// ```
/// This tells macOS to route all `*.ztlp` queries to our DNS server.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_dns_start(client: *mut ZtlpClient, listen_addr: *const c_char) -> i32 {
    if client.is_null() || listen_addr.is_null() {
        set_last_error("client or listen_addr is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let client = unsafe { &*client };
    let addr_str = unsafe { CStr::from_ptr(listen_addr) };
    let addr_string = match addr_str.to_str() {
        Ok(s) => s.to_string(),
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in listen_addr: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    let bind_addr: SocketAddr = match addr_string.parse() {
        Ok(a) => a,
        Err(e) => {
            set_last_error(&format!("invalid address '{}': {}", addr_string, e));
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    // Stop existing DNS server if any
    if let Some(ref mut dns) = guard.dns_server {
        dns.stop();
    }

    let registry = guard.vip_registry.clone();
    let mut dns = ZtlpDns::new(registry);

    let result = guard.runtime.block_on(async { dns.start(bind_addr).await });

    match result {
        Ok(()) => {
            guard.dns_server = Some(dns);
            ZtlpResult::Ok as i32
        }
        Err(e) => {
            set_last_error(&format!("DNS start failed: {e}"));
            ZtlpResult::ConnectionError as i32
        }
    }
}

/// Stop the ZTLP DNS resolver.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_dns_stop(client: *mut ZtlpClient) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(e) => {
            set_last_error(&format!("mutex poisoned: {e}"));
            return ZtlpResult::InternalError as i32;
        }
    };

    if let Some(ref mut dns) = guard.dns_server {
        dns.stop();
    }
    guard.dns_server = None;

    ZtlpResult::Ok as i32
}

// ── NS Resolution ───────────────────────────────────────────────────────

/// Resolve a ZTLP service name via NS, returning the gateway endpoint address.
///
/// Queries the NS server for a SVC record matching `service_name` (e.g.,
/// "beta.techrockstars.ztlp"). On success, returns a heap-allocated C string
/// containing the resolved address (e.g., "INTERNAL_IP:PORT"). The caller
/// must free the string with `ztlp_string_free`.
///
/// Returns NULL on failure (check `ztlp_last_error` for details).
///
/// # Parameters
/// - `service_name`: The ZTLP-NS name to resolve (e.g., "beta.techrockstars.ztlp")
/// - `ns_server`: The NS server address (e.g., "52.39.59.34:23096")
/// - `timeout_ms`: Query timeout in milliseconds (0 = default 5000ms)
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_ns_resolve(
    service_name: *const c_char,
    ns_server: *const c_char,
    timeout_ms: u32,
) -> *mut c_char {
    if service_name.is_null() || ns_server.is_null() {
        set_last_error("service_name or ns_server is null");
        return std::ptr::null_mut();
    }

    let name = match unsafe { CStr::from_ptr(service_name) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => {
            set_last_error("invalid UTF-8 in service_name");
            return std::ptr::null_mut();
        }
    };

    let server = match unsafe { CStr::from_ptr(ns_server) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => {
            set_last_error("invalid UTF-8 in ns_server");
            return std::ptr::null_mut();
        }
    };

    let timeout = if timeout_ms == 0 {
        5000
    } else {
        timeout_ms as u64
    };

    // Run NS resolution on a dedicated thread to avoid nesting tokio runtimes.
    // The FFI may be called from Swift's async context which already has a runtime.
    let (tx, rx) = std::sync::mpsc::channel();
    let name_for_err = name.clone();
    let server_for_err = server.clone();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = tx.send(Err(format!("failed to create runtime: {e}")));
                return;
            }
        };

        let result = rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_millis(timeout),
                crate::agent::proxy::ns_resolve(&name, &server),
            )
            .await
        });

        let _ = match result {
            Ok(Ok(resolution)) => tx.send(Ok(resolution.addr.to_string())),
            Ok(Err(e)) => tx.send(Err(format!("NS resolution failed: {e}"))),
            Err(_) => tx.send(Err(format!(
                "NS resolution timed out after {}ms (server: {}, name: {})",
                timeout, server, name
            ))),
        };

        // Explicitly shut down the runtime to avoid "Cannot drop a runtime
        // in a context where blocking is not allowed" panics.
        rt.shutdown_background();
    });

    // Wait for the thread to complete (with extra margin for thread startup)
    let wait_time = std::time::Duration::from_millis(timeout + 2000);
    match rx.recv_timeout(wait_time) {
        Ok(Ok(addr_str)) => match CString::new(addr_str) {
            Ok(cs) => cs.into_raw(),
            Err(_) => {
                set_last_error("resolved address contains null byte");
                std::ptr::null_mut()
            }
        },
        Ok(Err(e)) => {
            set_last_error(&e);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_last_error(&format!(
                "NS resolution thread timed out (server: {}, name: {})",
                server_for_err, name_for_err
            ));
            std::ptr::null_mut()
        }
    }
}

// ── NS Certificate Authority FFI ────────────────────────────────────────

/// Fetch the CA root certificate (DER-encoded) from the ZTLP-NS server.
///
/// Sends a `0x14 0x01` query to the NS and returns the raw DER bytes.
/// The caller receives a pointer and length via `out_data` and `out_len`.
/// The returned buffer must be freed with `ztlp_bytes_free()`.
///
/// Returns 0 on success, negative on error.
///
/// # Parameters
/// - `ns_server`: NS server address as "host:port" C string
/// - `timeout_ms`: Query timeout in milliseconds (0 = default 5000ms)
/// - `out_data`: Pointer to receive the DER data pointer
/// - `out_len`: Pointer to receive the data length
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_ns_fetch_ca_root(
    ns_server: *const c_char,
    timeout_ms: u32,
    out_data: *mut *mut u8,
    out_len: *mut u32,
) -> i32 {
    if ns_server.is_null() || out_data.is_null() || out_len.is_null() {
        set_last_error("ns_server, out_data, or out_len is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let server = match unsafe { CStr::from_ptr(ns_server) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => {
            set_last_error("invalid UTF-8 in ns_server");
            return ZtlpResult::InvalidArgument as i32;
        }
    };

    let timeout = if timeout_ms == 0 {
        5000
    } else {
        timeout_ms as u64
    };

    // Use a dedicated thread to avoid nesting tokio runtimes
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::net::UdpSocket;

        let result = (|| -> Result<Vec<u8>, String> {
            let addr: SocketAddr = server
                .parse()
                .map_err(|e| format!("invalid ns_server address: {e}"))?;

            let socket = UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| format!("failed to bind UDP socket: {e}"))?;
            socket
                .set_read_timeout(Some(Duration::from_millis(timeout)))
                .map_err(|e| format!("failed to set timeout: {e}"))?;

            // Send query: 0x14 0x01 (get CA root DER)
            let query = [0x14u8, 0x01];
            socket
                .send_to(&query, addr)
                .map_err(|e| format!("failed to send query: {e}"))?;

            // Receive response
            let mut buf = vec![0u8; 8192];
            let len = socket
                .recv(&mut buf)
                .map_err(|e| format!("failed to receive response: {e}"))?;
            buf.truncate(len);

            // Parse: <<0x14, 0x01, 0x00, cert_len(4 BE), cert_der>>
            if buf.len() < 3 {
                return Err("response too short".to_string());
            }
            if buf[0] != 0x14 || buf[1] != 0x01 {
                return Err(format!(
                    "unexpected response type: 0x{:02x}{:02x}",
                    buf[0], buf[1]
                ));
            }
            if buf[2] == 0x01 {
                return Err("CA not initialized on NS server".to_string());
            }
            if buf[2] != 0x00 || buf.len() < 7 {
                return Err(format!("unexpected status byte: 0x{:02x}", buf[2]));
            }

            let cert_len = u32::from_be_bytes([buf[3], buf[4], buf[5], buf[6]]) as usize;
            if buf.len() < 7 + cert_len {
                return Err(format!(
                    "truncated response: expected {} cert bytes, got {}",
                    cert_len,
                    buf.len() - 7
                ));
            }

            Ok(buf[7..7 + cert_len].to_vec())
        })();

        let _ = tx.send(result);
    });

    let wait_time = Duration::from_millis(timeout + 2000);
    match rx.recv_timeout(wait_time) {
        Ok(Ok(der_bytes)) => {
            let len = der_bytes.len();
            let ptr = unsafe {
                let layout = std::alloc::Layout::from_size_align(len, 1).unwrap();
                let p = std::alloc::alloc(layout);
                if p.is_null() {
                    set_last_error("allocation failed");
                    return ZtlpResult::InternalError as i32;
                }
                std::ptr::copy_nonoverlapping(der_bytes.as_ptr(), p, len);
                p
            };
            unsafe {
                *out_data = ptr;
                *out_len = len as u32;
            }
            0
        }
        Ok(Err(e)) => {
            set_last_error(&e);
            ZtlpResult::ConnectionError as i32
        }
        Err(_) => {
            set_last_error("NS CA root query timed out");
            ZtlpResult::ConnectionError as i32
        }
    }
}

/// Free a byte buffer returned by `ztlp_ns_fetch_ca_root()`.
///
/// # Safety
/// `data` must have been returned by a `ztlp_ns_fetch_ca_*` function,
/// and `len` must match the returned length.
#[no_mangle]
pub extern "C" fn ztlp_bytes_free(data: *mut u8, len: u32) {
    if data.is_null() || len == 0 {
        return;
    }
    unsafe {
        let layout = std::alloc::Layout::from_size_align(len as usize, 1).unwrap();
        std::alloc::dealloc(data, layout);
    }
}

/// Fetch the CA chain (PEM-encoded intermediate + root) from the ZTLP-NS server.
///
/// Returns a C string (null-terminated PEM). Caller must free with `ztlp_string_free()`.
/// Returns null on error (check `ztlp_last_error()`).
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_ns_fetch_ca_chain_pem(
    ns_server: *const c_char,
    timeout_ms: u32,
) -> *mut c_char {
    if ns_server.is_null() {
        set_last_error("ns_server is null");
        return std::ptr::null_mut();
    }

    let server = match unsafe { CStr::from_ptr(ns_server) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => {
            set_last_error("invalid UTF-8 in ns_server");
            return std::ptr::null_mut();
        }
    };

    let timeout = if timeout_ms == 0 {
        5000
    } else {
        timeout_ms as u64
    };

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::net::UdpSocket;

        let result = (|| -> Result<String, String> {
            let addr: SocketAddr = server
                .parse()
                .map_err(|e| format!("invalid ns_server address: {e}"))?;

            let socket = UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| format!("failed to bind UDP socket: {e}"))?;
            socket
                .set_read_timeout(Some(Duration::from_millis(timeout)))
                .map_err(|e| format!("failed to set timeout: {e}"))?;

            // Send query: 0x14 0x02 (get CA chain PEM)
            let query = [0x14u8, 0x02];
            socket
                .send_to(&query, addr)
                .map_err(|e| format!("failed to send query: {e}"))?;

            let mut buf = vec![0u8; 16384]; // chain PEM can be larger
            let len = socket
                .recv(&mut buf)
                .map_err(|e| format!("failed to receive response: {e}"))?;
            buf.truncate(len);

            // Parse: <<0x14, 0x02, 0x00, chain_len(4 BE), chain_pem>>
            if buf.len() < 3 {
                return Err("response too short".to_string());
            }
            if buf[0] != 0x14 || buf[1] != 0x02 {
                return Err(format!(
                    "unexpected response type: 0x{:02x}{:02x}",
                    buf[0], buf[1]
                ));
            }
            if buf[2] == 0x01 {
                return Err("CA not initialized on NS server".to_string());
            }
            if buf[2] != 0x00 || buf.len() < 7 {
                return Err(format!("unexpected status byte: 0x{:02x}", buf[2]));
            }

            let chain_len = u32::from_be_bytes([buf[3], buf[4], buf[5], buf[6]]) as usize;
            if buf.len() < 7 + chain_len {
                return Err(format!(
                    "truncated response: expected {} chain bytes, got {}",
                    chain_len,
                    buf.len() - 7
                ));
            }

            String::from_utf8(buf[7..7 + chain_len].to_vec())
                .map_err(|e| format!("invalid UTF-8 in chain PEM: {e}"))
        })();

        let _ = tx.send(result);
    });

    let wait_time = Duration::from_millis(timeout + 2000);
    match rx.recv_timeout(wait_time) {
        Ok(Ok(pem)) => match CString::new(pem) {
            Ok(cs) => cs.into_raw(),
            Err(_) => {
                set_last_error("chain PEM contains null byte");
                std::ptr::null_mut()
            }
        },
        Ok(Err(e)) => {
            set_last_error(&e);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_last_error("NS CA chain query timed out");
            std::ptr::null_mut()
        }
    }
}

// ── Packet Router FFI (iOS utun) ────────────────────────────────────────

/// Create a new packet router for the iOS utun interface.
///
/// The `tunnel_addr` is the IP address assigned to the utun interface
/// (e.g., "10.122.0.100"). This should match the address configured in
/// `NEPacketTunnelProvider`.
///
/// Returns 0 on success, or a negative error code.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_router_new(client: *mut ZtlpClient, tunnel_addr: *const c_char) -> i32 {
    if client.is_null() || tunnel_addr.is_null() {
        set_last_error("client or tunnel_addr is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let addr_cstr = unsafe { CStr::from_ptr(tunnel_addr) };
    let addr_str = match addr_cstr.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in tunnel_addr: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    if addr_str.len() > MAX_FFI_ADDRESS_LEN {
        set_last_error("tunnel_addr too long");
        return ZtlpResult::InvalidArgument as i32;
    }
    let addr: std::net::Ipv4Addr = match addr_str.parse() {
        Ok(a) => a,
        Err(e) => {
            set_last_error(&format!("invalid tunnel_addr '{}': {}", addr_str, e));
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            set_last_error("lock poisoned");
            return ZtlpResult::InternalError as i32;
        }
    };
    guard.packet_router = Some(crate::packet_router::PacketRouter::new(addr));

    // Set up the router action channel and processing task
    // (requires an active session with transport access)
    if let Some(ref mut session) = guard.active_session {
        let (action_tx, mut action_rx) =
            tokio::sync::mpsc::unbounded_channel::<crate::packet_router::RouterAction>();
        session.router_action_tx = Some(action_tx);

        let transport = session.transport.clone();
        let session_id = session.session_id;
        let peer_addr = session.peer_addr;
        let stop = session.stop_flag.clone();

        // Spawn async task that reads router actions and sends ZTLP mux frames
        guard.runtime.spawn(async move {
            use crate::packet_router::RouterAction;
            const FRAME_OPEN: u8 = 0x06;
            const FRAME_DATA: u8 = 0x00;
            const FRAME_CLOSE: u8 = 0x05;

            while let Some(action) = action_rx.recv().await {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match action {
                    RouterAction::OpenStream {
                        stream_id,
                        service_name,
                    } => {
                        // FRAME_OPEN with service name:
                        // [0x06 | stream_id(4 BE) | service_name_len(1) | service_name]
                        let name_bytes = service_name.as_bytes();
                        let mut frame = Vec::with_capacity(5 + 1 + name_bytes.len());
                        frame.push(FRAME_OPEN);
                        frame.extend_from_slice(&stream_id.to_be_bytes());
                        frame.push(name_bytes.len() as u8);
                        frame.extend_from_slice(name_bytes);
                        if let Err(e) = transport.send_data(session_id, &frame, peer_addr).await {
                            tracing::warn!(
                                "router: failed to send OPEN for stream {}: {}",
                                stream_id,
                                e
                            );
                        } else {
                            tracing::info!(
                                "router: sent OPEN for stream {} (service={})",
                                stream_id,
                                service_name
                            );
                        }
                    }
                    RouterAction::SendData { stream_id, data } => {
                        // Chunk data into MAX_MUX_PAYLOAD-sized frames
                        // max_payload(1140) - mux_header(5) = 1135
                        const MAX_MUX_PAYLOAD: usize = 1135;
                        for chunk in data.chunks(MAX_MUX_PAYLOAD) {
                            let mut frame = Vec::with_capacity(5 + chunk.len());
                            frame.push(FRAME_DATA);
                            frame.extend_from_slice(&stream_id.to_be_bytes());
                            frame.extend_from_slice(chunk);
                            if let Err(e) = transport.send_data(session_id, &frame, peer_addr).await
                            {
                                tracing::warn!(
                                    "router: failed to send DATA for stream {}: {}",
                                    stream_id,
                                    e
                                );
                                break;
                            }
                        }
                    }
                    RouterAction::CloseStream { stream_id } => {
                        let mut frame = Vec::with_capacity(5);
                        frame.push(FRAME_CLOSE);
                        frame.extend_from_slice(&stream_id.to_be_bytes());
                        let _ = transport.send_data(session_id, &frame, peer_addr).await;
                        tracing::info!("router: sent CLOSE for stream {}", stream_id);
                    }
                }
            }
            tracing::info!("router: action processing task exiting");
        });

        tracing::info!(
            "router: initialized with tunnel_addr={}, action task spawned",
            addr
        );
    } else {
        tracing::warn!(
            "router: initialized but no active session — actions won't be sent until connect"
        );
    }

    ZtlpResult::Ok as i32
}

/// Register a VIP service with the packet router.
///
/// Maps a VIP address (e.g., "10.122.0.1") to a ZTLP service name
/// (e.g., "vault"). Traffic destined for the VIP will be routed through
/// a ZTLP mux stream to the named service on the gateway.
///
/// Returns 0 on success, or a negative error code.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_router_add_service(
    client: *mut ZtlpClient,
    vip: *const c_char,
    service_name: *const c_char,
) -> i32 {
    if client.is_null() || vip.is_null() || service_name.is_null() {
        set_last_error("client, vip, or service_name is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let vip_str = match unsafe { CStr::from_ptr(vip) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in vip: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    let name_str = match unsafe { CStr::from_ptr(service_name) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in service_name: {e}"));
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    if vip_str.len() > MAX_FFI_ADDRESS_LEN {
        set_last_error("vip address too long");
        return ZtlpResult::InvalidArgument as i32;
    }
    let addr: std::net::Ipv4Addr = match vip_str.parse() {
        Ok(a) => a,
        Err(e) => {
            set_last_error(&format!("invalid vip '{}': {}", vip_str, e));
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            set_last_error("lock poisoned");
            return ZtlpResult::InternalError as i32;
        }
    };
    match guard.packet_router.as_mut() {
        Some(router) => {
            router.add_service(addr, name_str.to_string());
            ZtlpResult::Ok as i32
        }
        None => {
            set_last_error("packet router not initialized (call ztlp_router_new first)");
            ZtlpResult::NotConnected as i32
        }
    }
}

/// Write a raw IPv4 packet into the packet router (from utun → ZTLP).
///
/// Called by Swift when `NEPacketTunnelProvider.readPackets()` delivers a
/// packet from the utun interface. The router parses the IP/TCP headers,
/// manages TCP state, and queues ZTLP actions.
///
/// **Note:** In the current implementation, ZTLP mux actions (OpenStream,
/// SendData, CloseStream) are processed internally. The caller should call
/// `ztlp_router_read_packet()` after this to retrieve outbound response
/// packets (SYN-ACK, ACK, data responses).
///
/// Returns 0 on success, or a negative error code.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_router_write_packet(
    client: *mut ZtlpClient,
    data: *const u8,
    len: usize,
) -> i32 {
    if client.is_null() || data.is_null() {
        set_last_error("client or data is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let packet = unsafe { std::slice::from_raw_parts(data, len) };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            set_last_error("lock poisoned");
            return ZtlpResult::InternalError as i32;
        }
    };
    match guard.packet_router.as_mut() {
        Some(router) => {
            let actions = router.process_inbound(packet);
            // Forward router actions to the async transport via channel
            if !actions.is_empty() {
                if let Some(ref session) = guard.active_session {
                    if let Some(ref tx) = session.router_action_tx {
                        for action in actions {
                            let _ = tx.send(action);
                        }
                    } else {
                        tracing::warn!("router: actions generated but no router_action_tx channel");
                    }
                } else {
                    tracing::warn!("router: actions generated but no active session");
                }
            }
            ZtlpResult::Ok as i32
        }
        None => {
            set_last_error("packet router not initialized");
            ZtlpResult::NotConnected as i32
        }
    }
}

/// Read the next outbound IPv4 packet from the router (ZTLP → utun).
///
/// Called by Swift to get response packets to inject back into the utun
/// interface via `writePackets()`. The packet router generates these in
/// response to:
/// - TCP handshakes (SYN-ACK)
/// - Data acknowledgments (ACK)
/// - Gateway response data (TCP data packets)
/// - Connection teardown (FIN, RST)
///
/// Returns:
/// - Positive value: number of bytes written to `buf` (one complete IPv4 packet)
/// - 0: no packets available
/// - Negative: error
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_router_read_packet(
    client: *mut ZtlpClient,
    buf: *mut u8,
    buf_len: usize,
) -> i32 {
    if client.is_null() || buf.is_null() {
        set_last_error("client or buf is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            set_last_error("lock poisoned");
            return ZtlpResult::InternalError as i32;
        }
    };
    match guard.packet_router.as_mut() {
        Some(router) => {
            // Pop one packet at a time (caller loops until 0 is returned)
            if let Some(pkt) = router.pop_outbound() {
                if pkt.len() > buf_len {
                    set_last_error(&format!(
                        "packet too large for buffer ({} > {})",
                        pkt.len(),
                        buf_len
                    ));
                    return -1;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(pkt.as_ptr(), buf, pkt.len());
                }
                pkt.len() as i32
            } else {
                0
            }
        }
        None => {
            set_last_error("packet router not initialized");
            -1
        }
    }
}

/// Stop and destroy the packet router.
///
/// Cleans up all TCP flows and releases resources. Call this when the
/// VPN tunnel is being torn down.
///
/// Returns 0 on success.
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_router_stop(client: *mut ZtlpClient) -> i32 {
    if client.is_null() {
        set_last_error("client is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    let client = unsafe { &*client };
    let mut guard = match client.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            set_last_error("lock poisoned");
            return ZtlpResult::InternalError as i32;
        }
    };
    guard.packet_router = None;
    ZtlpResult::Ok as i32
}

// ── Gateway Key Pinning ─────────────────────────────────────────────────

/// Pin a gateway's static Noise public key for certificate pinning.
///
/// The key is stored in the default config file (`~/.ztlp/config.toml`).
/// After pinning, subsequent connections will reject gateways whose
/// static key doesn't match any pinned key.
///
/// # Parameters
/// - `key_hex`: Hex-encoded 32-byte X25519 public key (64 hex chars).
///
/// # Returns
/// - `ZTLP_OK` on success
/// - `ZTLP_INVALID_ARGUMENT` if `key_hex` is null, not valid hex, or wrong length
/// - `ZTLP_INTERNAL_ERROR` on file I/O failure
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_pin_gateway_key(key_hex: *const c_char) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if key_hex.is_null() {
            set_last_error("key_hex is null");
            return ZtlpResult::InvalidArgument as i32;
        }

        let key_str = match unsafe { CStr::from_ptr(key_hex) }.to_str() {
            Ok(s) => s,
            Err(_) => {
                set_last_error("key_hex is not valid UTF-8");
                return ZtlpResult::InvalidArgument as i32;
            }
        };

        if key_str.len() > MAX_FFI_ADDRESS_LEN {
            set_last_error("key_hex too long");
            return ZtlpResult::InvalidArgument as i32;
        }

        let key_bytes = match hex::decode(key_str) {
            Ok(b) => b,
            Err(e) => {
                set_last_error(&format!("invalid hex: {}", e));
                return ZtlpResult::InvalidArgument as i32;
            }
        };

        if key_bytes.len() != 32 {
            set_last_error(&format!(
                "key must be 32 bytes, got {} bytes",
                key_bytes.len()
            ));
            return ZtlpResult::InvalidArgument as i32;
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);

        let config_path = match dirs::home_dir() {
            Some(h) => h.join(".ztlp").join("config.toml"),
            None => {
                set_last_error("could not determine home directory");
                return ZtlpResult::InternalError as i32;
            }
        };

        match crate::enrollment::pin_gateway_key(&config_path, &key) {
            Ok(()) => ZtlpResult::Ok as i32,
            Err(e) => {
                set_last_error(&format!("failed to pin key: {}", e));
                ZtlpResult::InternalError as i32
            }
        }
    }));

    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_pin_gateway_key");
        ZtlpResult::InternalError as i32
    })
}

/// Verify a gateway's static key against pinned keys.
///
/// Checks if the given hex-encoded key matches any key in the config file's
/// `pinned_gateway_keys` list.
///
/// # Parameters
/// - `key_hex`: Hex-encoded 32-byte X25519 public key (64 hex chars).
///
/// # Returns
/// - `1` if the key matches a pinned key (or no keys are pinned)
/// - `0` if the key does NOT match any pinned key
/// - Negative error code on invalid input
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_verify_gateway_pin(key_hex: *const c_char) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if key_hex.is_null() {
            set_last_error("key_hex is null");
            return ZtlpResult::InvalidArgument as i32;
        }

        let key_str = match unsafe { CStr::from_ptr(key_hex) }.to_str() {
            Ok(s) => s,
            Err(_) => {
                set_last_error("key_hex is not valid UTF-8");
                return ZtlpResult::InvalidArgument as i32;
            }
        };

        if key_str.len() > MAX_FFI_ADDRESS_LEN {
            set_last_error("key_hex too long");
            return ZtlpResult::InvalidArgument as i32;
        }

        let key_bytes = match hex::decode(key_str) {
            Ok(b) => b,
            Err(e) => {
                set_last_error(&format!("invalid hex: {}", e));
                return ZtlpResult::InvalidArgument as i32;
            }
        };

        if key_bytes.len() != 32 {
            set_last_error(&format!(
                "key must be 32 bytes, got {} bytes",
                key_bytes.len()
            ));
            return ZtlpResult::InvalidArgument as i32;
        }

        // SEC-192: verify against the SAME pin policy the public writer
        // (`ztlp_pin_gateway_key` -> `enrollment::pin_gateway_key`) writes:
        // the root `pinned_gateway_keys` in `~/.ztlp/config.toml`. The
        // pre-fix code read `agent.toml`'s `gateway.pinned_keys` instead —
        // a different file and schema — so a successful pin write did not
        // constraint this verifier (and an empty agent pin list returned
        // "accept" for any gateway key).
        // Fail closed on a damaged pin config: an unreadable pin policy is
        // not an "accept" — reject the gateway key instead.
        // SEC-192 review #6 fix: fail closed for agent-only pin policies.
        // If the root pinned_gateway_keys list is missing but agent.toml has
        // [gateway].pinned_keys, we must either migrate those pins or fail
        // closed. For now, fail closed when an agent pin policy exists but the
        // root policy is empty — an unmatched key must not be accepted when a
        // pin policy was explicitly configured.
        let pins = match load_gateway_pins_for_ffi() {
            Ok(p) => p,
            Err(e) => {
                set_last_error(&format!("gateway pin config error: {e}"));
                return ZtlpResult::InternalError as i32;
            }
        };

        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);

        // SEC-192 review #6 fix: check for agent-only pin policies.
        // If root pins are empty but agent.toml has pins, fail closed.
        if pins.is_empty() {
            if let Ok(agent_pins) = load_agent_gateway_pins_for_ffi() {
                if !agent_pins.is_empty() {
                    // Agent-only pin policy exists but root policy is empty:
                    // fail closed rather than accepting any key.
                    set_last_error(
                        "agent.toml has [gateway].pinned_keys but root config.toml has no \
                         pinned_gateway_keys; migrate agent pins to root or remove agent policy",
                    );
                    return ZtlpResult::InternalError as i32;
                }
            }
            // No pins configured anywhere — accept (documented first-run behavior).
            1
        } else if pins.contains(&key) {
            1 // Match found
        } else {
            0 // No match
        }
    }));

    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_verify_gateway_pin");
        ZtlpResult::InternalError as i32
    })
}

// ── iOS fd-backed tunnel engine FFI scaffolding ─────────────────────────
//
// Phase 1/2 only: lets Swift prove it can acquire/pass the utun fd and lets
// Rust compile/test the fd wrapper. Production packet I/O still uses the
// existing Swift NEPacketTunnelFlow path until the engine owns transport too.

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_start(
    utun_fd: i32,
    out_engine: *mut *mut ZtlpIosTunnelEngine,
) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if out_engine.is_null() {
            set_last_error("out_engine is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        match crate::ios_tunnel_engine::IosTunnelEngine::start(utun_fd) {
            Ok(engine) => {
                let boxed = Box::new(engine);
                unsafe { *out_engine = Box::into_raw(boxed) as *mut ZtlpIosTunnelEngine };
                ZtlpResult::Ok as i32
            }
            Err(e) => {
                set_last_error(&format!("failed to start iOS tunnel engine: {}", e));
                ZtlpResult::InvalidArgument as i32
            }
        }
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_ios_tunnel_engine_start");
        ZtlpResult::InternalError as i32
    })
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_stop(engine: *mut ZtlpIosTunnelEngine) -> i32 {
    if engine.is_null() {
        return ZtlpResult::Ok as i32;
    }
    let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
    engine.stop();
    ZtlpResult::Ok as i32
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_start_read_metadata_loop(
    engine: *mut ZtlpIosTunnelEngine,
) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if engine.is_null() {
            set_last_error("engine is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
        match engine.start_read_metadata_loop() {
            Ok(()) => ZtlpResult::Ok as i32,
            Err(e) => {
                set_last_error(&format!("failed to start iOS fd read metadata loop: {}", e));
                ZtlpResult::InternalError as i32
            }
        }
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_ios_tunnel_engine_start_read_metadata_loop");
        ZtlpResult::InternalError as i32
    })
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_set_router_action_callback(
    engine: *mut ZtlpIosTunnelEngine,
    callback: Option<ZtlpIosRouterActionCallback>,
    user_data: *mut c_void,
) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if engine.is_null() {
            set_last_error("engine is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
        match engine.set_router_action_callback(callback, user_data) {
            Ok(()) => ZtlpResult::Ok as i32,
            Err(e) => {
                set_last_error(&format!("failed to set iOS router action callback: {}", e));
                ZtlpResult::InternalError as i32
            }
        }
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_ios_tunnel_engine_set_router_action_callback");
        ZtlpResult::InternalError as i32
    })
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_start_router_ingress_loop(
    engine: *mut ZtlpIosTunnelEngine,
    router: *mut ZtlpPacketRouter,
) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if engine.is_null() || router.is_null() {
            set_last_error("engine or router is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
        match engine.start_router_ingress_loop(router) {
            Ok(()) => ZtlpResult::Ok as i32,
            Err(e) => {
                set_last_error(&format!(
                    "failed to start iOS fd router ingress loop: {}",
                    e
                ));
                ZtlpResult::InternalError as i32
            }
        }
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_ios_tunnel_engine_start_router_ingress_loop");
        ZtlpResult::InternalError as i32
    })
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_reconnect(
    engine: *mut ZtlpIosTunnelEngine,
    reason: *const c_char,
) -> i32 {
    let _ = reason;
    if engine.is_null() {
        set_last_error("engine is null");
        return ZtlpResult::InvalidArgument as i32;
    }
    ZtlpResult::Ok as i32
}

// ── Phase 1 (Nebula collapse): Rust-owned UDP transport FFI ─────────────
//
// Swift used to open an NWConnection for the encrypted ZTLP UDP path. The
// engine now owns the socket. `bind` parses a "host:port" peer string and
// binds the local socket; `send` forwards plaintext bytes to that peer
// (encryption is still done in Swift for Phase 1; Phase 2 moves it into
// Rust MuxEngine). There is no recv FFI — Rust drains recv in its own
// thread and delivers bytes via the router action callback (Task 1.3).

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_udp_bind(
    engine: *mut ZtlpIosTunnelEngine,
    peer: *const c_char,
) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if engine.is_null() {
            set_last_error("engine is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        if peer.is_null() {
            set_last_error("peer is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        let peer_str = match unsafe { CStr::from_ptr(peer) }.to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(&format!("invalid UTF-8 in peer: {}", e));
                return ZtlpResult::InvalidArgument as i32;
            }
        };
        let addr: std::net::SocketAddr = match peer_str.parse() {
            Ok(a) => a,
            Err(e) => {
                set_last_error(&format!(
                    "peer {:?} is not a valid socket address: {}",
                    peer_str, e
                ));
                return ZtlpResult::InvalidArgument as i32;
            }
        };
        let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
        if let Err(e) = engine.bind_udp_any() {
            set_last_error(&format!("udp bind failed: {}", e));
            return ZtlpResult::InternalError as i32;
        }
        if let Err(e) = engine.set_peer(addr) {
            set_last_error(&format!("set_peer failed: {}", e));
            return ZtlpResult::InternalError as i32;
        }
        ZtlpResult::Ok as i32
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_ios_tunnel_engine_udp_bind");
        ZtlpResult::InternalError as i32
    })
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_udp_send(
    engine: *mut ZtlpIosTunnelEngine,
    data: *const u8,
    len: usize,
) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if engine.is_null() {
            set_last_error("engine is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        if data.is_null() || len == 0 {
            set_last_error("data is null or zero length");
            return ZtlpResult::InvalidArgument as i32;
        }
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
        match engine.udp_send(bytes) {
            Ok(n) => n as i32,
            Err(e) => {
                set_last_error(&format!("udp send failed: {}", e));
                -(ZtlpResult::InternalError as i32)
            }
        }
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_ios_tunnel_engine_udp_send");
        -(ZtlpResult::InternalError as i32)
    })
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_udp_local_port(engine: *mut ZtlpIosTunnelEngine) -> i32 {
    if engine.is_null() {
        set_last_error("engine is null");
        return -(ZtlpResult::InvalidArgument as i32);
    }
    let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
    match engine.local_udp_port() {
        Some(p) => p as i32,
        None => {
            set_last_error("udp not bound");
            -(ZtlpResult::InvalidArgument as i32)
        }
    }
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_start_udp_recv_loop(
    engine: *mut ZtlpIosTunnelEngine,
) -> i32 {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if engine.is_null() {
            set_last_error("engine is null");
            return ZtlpResult::InvalidArgument as i32;
        }
        let engine = unsafe { &*(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
        match engine.start_udp_recv_loop() {
            Ok(()) => ZtlpResult::Ok as i32,
            Err(e) => {
                set_last_error(&format!("failed to start udp recv loop: {}", e));
                ZtlpResult::InternalError as i32
            }
        }
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_ios_tunnel_engine_start_udp_recv_loop");
        ZtlpResult::InternalError as i32
    })
}

#[cfg(any(target_os = "ios", feature = "ios-sync"))]
#[no_mangle]
pub extern "C" fn ztlp_ios_tunnel_engine_free(engine: *mut ZtlpIosTunnelEngine) {
    if engine.is_null() {
        return;
    }
    let _ = unsafe { Box::from_raw(engine as *mut crate::ios_tunnel_engine::IosTunnelEngine) };
}

// ── MuxEngine FFI (Phase 2: Nebula collapse) ───────────────────────────
//
// MuxEngine owns the tunnel's sequence/ACK/rwnd/cwnd/retransmit state. It
// is a pure state machine — no I/O, no crypto. iOS callers:
//   1. Create an engine with `ztlp_mux_new`.
//   2. As DATA/OPEN/CLOSE are generated, enqueue them via
//      `ztlp_mux_enqueue_data` / `_open` / `_close`.
//   3. Each tick: call `ztlp_mux_take_send_bytes` to pull encoded plaintext
//      frames; encrypt each via `ztlp_encrypt_packet`; send.
//   4. When a FRAME_ACK arrives after decrypt: call `ztlp_mux_on_ack`.
//   5. When a FRAME_DATA arrives after decrypt: call
//      `ztlp_mux_on_data_received` with the data_seq so the cumulative ACK
//      we advertise stays accurate.
//   6. Each tick: call `ztlp_mux_tick_rwnd` with the router snapshot to
//      update the advertised receive window, and `ztlp_mux_tick_retransmit`
//      to resend lost DATA.
//   7. `ztlp_mux_take_retransmit_bytes` drains the retransmit sidecar.
//   8. `ztlp_mux_free` when the tunnel ends.

/// Opaque handle for a MuxEngine.
#[cfg(feature = "ios-sync")]
pub struct ZtlpMuxEngine {
    // Phase 4 stub: hold the quinn SansIoConnection logic or a dummy
    #[cfg(feature = "quic-transport")]
    pub(crate) inner: Option<crate::quic_transport::SansIoConnection>,
    #[cfg(not(feature = "quic-transport"))]
    pub(crate) inner: std::sync::Mutex<i32>,
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_new() -> *mut ZtlpMuxEngine {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let engine = ZtlpMuxEngine {
            #[cfg(feature = "quic-transport")]
            inner: None,
            #[cfg(not(feature = "quic-transport"))]
            inner: std::sync::Mutex::new(0),
        };
        Box::into_raw(Box::new(engine))
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_mux_new");
        std::ptr::null_mut()
    })
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_free(engine: *mut ZtlpMuxEngine) {
    if engine.is_null() {
        return;
    }
    let _ = unsafe { Box::from_raw(engine) };
}

/// Enqueue a FRAME_DATA to stream `stream_id` with the given payload.
/// MuxEngine assigns data_seq on take_send_bytes.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_enqueue_data(
    _engine: *mut ZtlpMuxEngine,
    _stream_id: u32,
    _data: *const u8,
    _len: usize,
) -> i32 {
    return ZtlpResult::Ok as i32; // TODO(nebula-pivot-R4) delete later
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_enqueue_open(
    _engine: *mut ZtlpMuxEngine,
    _stream_id: u32,
    _service: *const c_char,
) -> i32 {
    return ZtlpResult::Ok as i32; // TODO(nebula-pivot-R4) delete later
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_enqueue_close(_engine: *mut ZtlpMuxEngine, _stream_id: u32) -> i32 {
    return ZtlpResult::Ok as i32; // TODO(nebula-pivot-R4) delete later
}

/// Delivery callback for `ztlp_mux_take_send_bytes` and `_retransmit_bytes`.
/// `frame` / `len` describe a single encoded plaintext mux frame. The
/// callback must NOT retain the pointer after returning — copy the bytes
/// if needed.
#[cfg(feature = "ios-sync")]
pub type ZtlpMuxFrameCallback = extern "C" fn(user_data: *mut c_void, frame: *const u8, len: usize);

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_take_send_bytes(
    _engine: *mut ZtlpMuxEngine,
    _callback: Option<ZtlpMuxFrameCallback>,
    _user_data: *mut c_void,
) -> i32 {
    return 0; // TODO(nebula-pivot-R4) delete later
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_tick_retransmit(_engine: *mut ZtlpMuxEngine) -> i32 {
    0
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_take_retransmit_bytes(
    engine: *mut ZtlpMuxEngine,
    callback: Option<ZtlpMuxFrameCallback>,
    user_data: *mut c_void,
) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Tell the engine a FRAME_ACK arrived from the peer. Returns the number
/// of inflight packets released, or -1 on error.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_on_ack(engine: *mut ZtlpMuxEngine, cumulative: u64, rwnd: u16) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Tell the engine a FRAME_DATA with `data_seq` was delivered. This
/// advances the cumulative ACK the engine advertises back to the peer.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_on_data_received(_engine: *mut ZtlpMuxEngine, _data_seq: u64) -> i32 {
    return ZtlpResult::Ok as i32; // TODO(nebula-pivot-R4) delete later
}

/// Mark that utun saw outbound demand just now. Drives the post-demand
/// rwnd=12 hold that fixes Vaultwarden.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_mark_outbound_demand(engine: *mut ZtlpMuxEngine) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Router stats snapshot used by `ztlp_mux_tick_rwnd`. Matches
/// `crate::mux::RouterStatsSnapshot`.
#[cfg(feature = "ios-sync")]
#[repr(C)]
pub struct ZtlpRouterStatsSnapshot {
    pub flows: u32,
    pub outbound: u32,
    pub stream_to_flow: u32,
    pub send_buf_bytes: usize,
    pub oldest_ms: u64,
}

/// Pressure signals used by `ztlp_mux_tick_rwnd`.
#[cfg(feature = "ios-sync")]
#[repr(C)]
pub struct ZtlpRwndPressureSignals {
    pub consecutive_full_flushes: u32,
    pub consecutive_stuck_high_seq_ticks: u32,
    pub session_suspect: u8,
    pub probe_outstanding: u8,
    pub high_seq_advanced: u8,
    pub has_active_flows: u8,
}

/// Run the rwnd policy for one tick. Returns the new advertised rwnd.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_tick_rwnd(
    engine: *mut ZtlpMuxEngine,
    stats: *const ZtlpRouterStatsSnapshot,
    replay_delta: i32,
    signals: *const ZtlpRwndPressureSignals,
) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Current advertised rwnd (for diagnostics / Swift log lines).
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_advertised_rwnd(engine: *mut ZtlpMuxEngine) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Current cumulative ACK we'd advertise to the peer.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_cumulative_ack(_engine: *mut ZtlpMuxEngine) -> u64 {
    0 // TODO(nebula-pivot-R4) delete later
}

/// Inflight count — for diagnostics and the health snapshot.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_inflight_len(engine: *mut ZtlpMuxEngine) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

// ── RTT / goodput instrumentation FFI (Phase A — modern flow control) ──
//
// Passive instrumentation: no wire change, no behaviour change. Swift
// reads the snapshot each health tick and logs it. Phase D will consume
// these same values in the autotuner, but today they just surface data.

/// Mirror of `crate::mux::RttGoodputSnapshot`. Read via
/// `ztlp_mux_rtt_goodput_snapshot`.
///
/// Units (documented here because C consumers don't see Rust rustdoc):
/// - `smoothed_rtt_ms`, `rtt_var_ms`, `min_rtt_ms`, `latest_rtt_ms` — ms
/// - `goodput_bps`, `peak_goodput_bps` — bits/sec
/// - `bdp_kb` — kilobytes
/// - `samples_total` — Karn-admitted RTT samples since engine start
#[cfg(feature = "ios-sync")]
#[repr(C)]
pub struct ZtlpRttGoodputSnapshot {
    pub smoothed_rtt_ms: u32,
    pub rtt_var_ms: u32,
    pub min_rtt_ms: u32,
    pub latest_rtt_ms: u32,
    pub goodput_bps: u64,
    pub peak_goodput_bps: u64,
    pub bdp_kb: u32,
    pub samples_total: u64,
}

/// Read the current RTT/goodput/BDP snapshot. Returns 0 on success,
/// negative on error. `out` must be non-null. The snapshot "ages"
/// goodput buckets based on `Instant::now()` before reading — callers
/// invoking this every ~2s on the health-tick cadence keep the sliding
/// window fresh automatically.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_rtt_goodput_snapshot(
    engine: *mut ZtlpMuxEngine,
    out: *mut ZtlpRttGoodputSnapshot,
) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Shadow RTT observation: tell the engine that a DATA frame with the
/// given `data_seq` and `encoded_len` bytes was just put on the wire.
/// Used while the Swift data-path still owns inflight tracking. Calling
/// this with the same `data_seq` again (e.g. on retransmit) correctly
/// marks the sample as excluded from RTT under Karn's algorithm.
/// Returns 0 on success, negative on error.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_observe_sent(
    engine: *mut ZtlpMuxEngine,
    data_seq: u64,
    encoded_len: u32,
) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Shadow RTT observation: tell the engine a cumulative ACK arrived.
/// Samples RTT (Karn-filtered) and goodput for every shadow-tracked
/// `data_seq <= cumulative`, then drops those entries from the shadow
/// map. Returns 0 on success, negative on error.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_observe_ack_cumulative(
    engine: *mut ZtlpMuxEngine,
    cumulative: u64,
) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Diagnostic: shadow map depth. Balance test between observe_sent /
/// observe_ack — in healthy operation this should stay under cwnd.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_shadow_inflight_len(engine: *mut ZtlpMuxEngine) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

// ── FRAME_ACK_V2 / byte-unit window (Phase B) ──────────────────────────

/// Tell the engine the peer has sent at least one FRAME_ACK_V2. After
/// this the engine emits V2 ACKs for the rest of the session. Idempotent.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_note_peer_sent_v2(engine: *mut ZtlpMuxEngine) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Whether the engine has observed the peer use FRAME_ACK_V2. Returns
/// 1 for true, 0 for false, -1 on error.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_peer_speaks_v2(engine: *mut ZtlpMuxEngine) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Current advertised byte window. Source of truth when speaking V2;
/// a hint computed from the V1 frame-count ladder × 1140 otherwise.
/// Returns 0 on error (caller can treat 0 as "not yet known").
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_advertised_window_bytes(engine: *mut ZtlpMuxEngine) -> u32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Current advertised window rounded up to KB. Matches the value that
/// would be placed on the wire in the next FRAME_ACK_V2. Returns 0 on
/// error.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_advertised_window_kb(engine: *mut ZtlpMuxEngine) -> u16 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Set the initial V2 window (KB). Ignored if the engine has already
/// observed peer V2. Returns 0 on success, negative on error.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_set_initial_window_kb(engine: *mut ZtlpMuxEngine, kb: u16) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

// ── Phase D: Autotune FFI ──────────────────────────────────────────────
//
// The autotuner lives inside MuxEngine and runs whenever `tick_rwnd` is
// called. These entry points let Swift configure the min/max bounds and
// read the current target for the `[rtt-bdp]` log line.

/// Configure the autotune window bounds in KB. Both values are clamped to
/// [AUTOTUNE_MIN_WINDOW_KB .. AUTOTUNE_MAX_WINDOW_KB]; if `min_kb > max_kb`
/// the values are silently swapped. Returns 0 on success, -1 on error.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_set_autotune_bounds_kb(
    engine: *mut ZtlpMuxEngine,
    min_kb: u16,
    max_kb: u16,
) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Current autotune target window in KB — what BBR-lite would set the
/// advertised window to next tick (post-gating). Returns 0 when autotune
/// hasn't run yet or the peer hasn't upgraded to V2.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_autotune_target_kb(engine: *mut ZtlpMuxEngine) -> u16 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Current autotune minimum bound in KB.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_autotune_min_kb(engine: *mut ZtlpMuxEngine) -> u16 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Current autotune maximum bound in KB.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_autotune_max_kb(engine: *mut ZtlpMuxEngine) -> u16 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

/// Copy the autotune reason tag into a caller-provided buffer. Returns
/// the number of bytes written (excluding NUL terminator), or a negative
/// number on error. The reason is always a short ASCII string like
/// `"widen_healthy"` or `"pressure_clamp"`.
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_mux_autotune_reason(
    engine: *mut ZtlpMuxEngine,
    out_buf: *mut u8,
    out_buf_len: usize,
) -> i32 {
    // TODO(nebula-pivot-R4): delete this FFI fn
    0
}

// ── SessionHealth FFI (Phase 3: Nebula collapse) ───────────────────────
//
// SessionHealth is a small state machine. Call `ztlp_health_new` once per
// tunnel session, then `ztlp_health_tick` every ~2s with current tunnel
// stats. When the action is SendProbe, send a FRAME_PING with the given
// nonce; when it's Reconnect, call `ztlp_ios_tunnel_engine_reconnect`.
// When a FRAME_PONG arrives, call `ztlp_health_on_pong`.

#[cfg(feature = "ios-sync")]
pub struct ZtlpSessionHealth {
    pub(crate) inner: std::sync::Mutex<crate::session_health::SessionHealth>,
}

/// Action codes returned by `ztlp_health_tick`:
/// 0 = None (nothing to do)
/// 1 = SendProbe (use `ztlp_health_last_probe_nonce` to retrieve nonce)
/// 2 = Reconnect (caller should reconnect)
#[cfg(feature = "ios-sync")]
pub const ZTLP_HEALTH_ACTION_NONE: i32 = 0;
#[cfg(feature = "ios-sync")]
pub const ZTLP_HEALTH_ACTION_SEND_PROBE: i32 = 1;
#[cfg(feature = "ios-sync")]
pub const ZTLP_HEALTH_ACTION_RECONNECT: i32 = 2;

/// State codes:
/// 0 = Healthy, 1 = Suspect, 2 = Dead.
#[cfg(feature = "ios-sync")]
pub const ZTLP_HEALTH_STATE_HEALTHY: i32 = 0;
#[cfg(feature = "ios-sync")]
pub const ZTLP_HEALTH_STATE_SUSPECT: i32 = 1;
#[cfg(feature = "ios-sync")]
pub const ZTLP_HEALTH_STATE_DEAD: i32 = 2;

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_health_new() -> *mut ZtlpSessionHealth {
    Box::into_raw(Box::new(ZtlpSessionHealth {
        inner: std::sync::Mutex::new(crate::session_health::SessionHealth::new()),
    }))
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_health_free(h: *mut ZtlpSessionHealth) {
    if h.is_null() {
        return;
    }
    let _ = unsafe { Box::from_raw(h) };
}

#[cfg(feature = "ios-sync")]
#[repr(C)]
pub struct ZtlpHealthTickInputs {
    pub has_active_flows: u8,
    pub useful_rx_age_ms: u64,
    pub oldest_outbound_ms: u64,
    pub consecutive_stuck_high_seq_ticks: u32,
}

/// One tick of the session health state machine. Writes the probe nonce
/// into `out_nonce` when the action is SendProbe; writes a short ASCII
/// reason string into `out_reason` (at most 32 bytes incl. nul) when the
/// action is Reconnect.
///
/// Return value is the action code (see `ZTLP_HEALTH_ACTION_*`).
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_health_tick(
    h: *mut ZtlpSessionHealth,
    inputs: *const ZtlpHealthTickInputs,
    out_nonce: *mut u64,
    out_reason: *mut c_char,
    out_reason_len: usize,
) -> i32 {
    if h.is_null() || inputs.is_null() {
        set_last_error("null argument to ztlp_health_tick");
        return -1;
    }
    let h = unsafe { &*h };
    let in_c = unsafe { &*inputs };
    let mapped = crate::session_health::HealthTickInputs {
        has_active_flows: in_c.has_active_flows != 0,
        useful_rx_age: std::time::Duration::from_millis(in_c.useful_rx_age_ms),
        oldest_outbound_ms: in_c.oldest_outbound_ms,
        consecutive_stuck_high_seq_ticks: in_c.consecutive_stuck_high_seq_ticks,
        ..Default::default()
    };
    let mut guard = match h.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            set_last_error("session health poisoned");
            return -1;
        }
    };
    let action = guard.tick(std::time::Instant::now(), mapped);
    match action {
        crate::session_health::HealthAction::None => ZTLP_HEALTH_ACTION_NONE,
        crate::session_health::HealthAction::SendProbe { nonce } => {
            if !out_nonce.is_null() {
                unsafe { *out_nonce = nonce };
            }
            ZTLP_HEALTH_ACTION_SEND_PROBE
        }
        crate::session_health::HealthAction::Reconnect { reason } => {
            if !out_reason.is_null() && out_reason_len > 0 {
                let bytes = reason.as_bytes();
                let copy = bytes.len().min(out_reason_len - 1);
                let dst = unsafe {
                    std::slice::from_raw_parts_mut(out_reason as *mut u8, out_reason_len)
                };
                dst[..copy].copy_from_slice(&bytes[..copy]);
                dst[copy] = 0;
            }
            ZTLP_HEALTH_ACTION_RECONNECT
        }
    }
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_health_on_pong(h: *mut ZtlpSessionHealth, nonce: u64) -> i32 {
    if h.is_null() {
        return ZtlpResult::InvalidArgument as i32;
    }
    let h = unsafe { &*h };
    if let Ok(mut guard) = h.inner.lock() {
        guard.on_pong(nonce, std::time::Instant::now());
        ZtlpResult::Ok as i32
    } else {
        set_last_error("session health poisoned");
        ZtlpResult::InternalError as i32
    }
}

#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_health_reset_after_reconnect(h: *mut ZtlpSessionHealth) -> i32 {
    if h.is_null() {
        return ZtlpResult::InvalidArgument as i32;
    }
    let h = unsafe { &*h };
    if let Ok(mut guard) = h.inner.lock() {
        guard.reset_after_reconnect();
        ZtlpResult::Ok as i32
    } else {
        set_last_error("session health poisoned");
        ZtlpResult::InternalError as i32
    }
}

/// Return the current state (0=Healthy, 1=Suspect, 2=Dead).
#[cfg(feature = "ios-sync")]
#[no_mangle]
pub extern "C" fn ztlp_health_state(h: *mut ZtlpSessionHealth) -> i32 {
    if h.is_null() {
        return -1;
    }
    let h = unsafe { &*h };
    if let Ok(g) = h.inner.lock() {
        match g.state() {
            crate::session_health::HealthState::Healthy => ZTLP_HEALTH_STATE_HEALTHY,
            crate::session_health::HealthState::Suspect => ZTLP_HEALTH_STATE_SUSPECT,
            crate::session_health::HealthState::Dead => ZTLP_HEALTH_STATE_DEAD,
        }
    } else {
        -1
    }
}

// ── Standalone Packet Router FFI (ios-sync: no ZtlpClient wrapper) ─────
//
// These functions operate on a raw PacketRouter pointer, bypassing the
// ZtlpClient/tokio infrastructure. Used by the Swift NE when building
// with --features ios-sync.

/// Opaque handle for a standalone PacketRouter (no ZtlpClient needed).
pub struct ZtlpPacketRouter {
    pub(crate) inner: std::sync::Mutex<crate::packet_router::PacketRouter>,
}

/// Create a standalone PacketRouter. Returns null on error.
#[no_mangle]
pub extern "C" fn ztlp_router_new_sync(tunnel_addr: *const c_char) -> *mut ZtlpPacketRouter {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if tunnel_addr.is_null() {
            set_last_error("tunnel_addr is null");
            return std::ptr::null_mut();
        }
        let addr_str = unsafe { CStr::from_ptr(tunnel_addr) };
        let addr_str = match addr_str.to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(&format!("invalid UTF-8: {}", e));
                return std::ptr::null_mut();
            }
        };
        let ip: std::net::Ipv4Addr = match addr_str.parse() {
            Ok(ip) => ip,
            Err(e) => {
                set_last_error(&format!("invalid IPv4: {}", e));
                return std::ptr::null_mut();
            }
        };
        let router = crate::packet_router::PacketRouter::new(ip);
        Box::into_raw(Box::new(ZtlpPacketRouter {
            inner: std::sync::Mutex::new(router),
        }))
    }));
    result.unwrap_or_else(|_| {
        set_last_error("panic in ztlp_router_new_sync");
        std::ptr::null_mut()
    })
}

/// Add a service to a standalone router.
#[no_mangle]
pub extern "C" fn ztlp_router_add_service_sync(
    router: *mut ZtlpPacketRouter,
    vip: *const c_char,
    service_name: *const c_char,
) -> i32 {
    if router.is_null() || vip.is_null() || service_name.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let router = unsafe { &*router };
    let vip_str = unsafe { CStr::from_ptr(vip) };
    let svc_str = unsafe { CStr::from_ptr(service_name) };
    let vip_str = match vip_str.to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("invalid UTF-8 in vip");
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    let svc_str = match svc_str.to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("invalid UTF-8 in service_name");
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    let ip: std::net::Ipv4Addr = match vip_str.parse() {
        Ok(ip) => ip,
        Err(e) => {
            set_last_error(&format!("invalid IPv4: {}", e));
            return ZtlpResult::InvalidArgument as i32;
        }
    };
    match router.inner.lock() {
        Ok(mut r) => {
            r.add_service(ip, svc_str.to_string());
            ZtlpResult::Ok as i32
        }
        Err(_) => {
            set_last_error("lock poisoned");
            ZtlpResult::InternalError as i32
        }
    }
}

/// Write an IPv4 packet into the standalone router. Returns router actions
/// serialized as: [u8 action_type, u32 stream_id, ...data].
/// action_type: 0=OpenStream (+ service_name bytes), 1=SendData (+ data), 2=CloseStream.
/// Returns number of actions, or negative on error. Actions are buffered internally
/// and retrieved via ztlp_router_next_action_sync().
///
/// For simplicity, this version just processes the packet and buffers outbound
/// TCP packets. The caller should call ztlp_router_read_packet_sync() to drain them.
/// RouterActions (OpenStream/SendData/CloseStream) are returned via a separate call.
#[no_mangle]
pub extern "C" fn ztlp_router_write_packet_sync(
    router: *mut ZtlpPacketRouter,
    data: *const u8,
    len: usize,
    // Output: action buffer. Caller provides buffer, we write serialized actions.
    action_buf: *mut u8,
    action_buf_len: usize,
    action_written: *mut usize,
) -> i32 {
    if router.is_null() || data.is_null() || action_buf.is_null() || action_written.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let router = unsafe { &*router };
    let packet = unsafe { std::slice::from_raw_parts(data, len) };
    let out_buf = unsafe { std::slice::from_raw_parts_mut(action_buf, action_buf_len) };

    match router.inner.lock() {
        Ok(mut r) => {
            let actions = r.process_inbound(packet);
            // Serialize actions into the output buffer:
            // Each action: [1 byte type][4 bytes stream_id BE][2 bytes data_len BE][data...]
            // Type: 0=OpenStream, 1=SendData, 2=CloseStream
            let mut offset = 0;
            let mut count: i32 = 0;
            for action in &actions {
                match action {
                    crate::packet_router::RouterAction::OpenStream {
                        stream_id,
                        service_name,
                    } => {
                        let svc_bytes = service_name.as_bytes();
                        let needed = 1 + 4 + 2 + svc_bytes.len();
                        if offset + needed > action_buf_len {
                            break;
                        }
                        out_buf[offset] = 0;
                        offset += 1;
                        out_buf[offset..offset + 4].copy_from_slice(&stream_id.to_be_bytes());
                        offset += 4;
                        out_buf[offset..offset + 2]
                            .copy_from_slice(&(svc_bytes.len() as u16).to_be_bytes());
                        offset += 2;
                        out_buf[offset..offset + svc_bytes.len()].copy_from_slice(svc_bytes);
                        offset += svc_bytes.len();
                        count += 1;
                    }
                    crate::packet_router::RouterAction::SendData { stream_id, data } => {
                        let needed = 1 + 4 + 2 + data.len();
                        if offset + needed > action_buf_len {
                            break;
                        }
                        out_buf[offset] = 1;
                        offset += 1;
                        out_buf[offset..offset + 4].copy_from_slice(&stream_id.to_be_bytes());
                        offset += 4;
                        out_buf[offset..offset + 2]
                            .copy_from_slice(&(data.len() as u16).to_be_bytes());
                        offset += 2;
                        out_buf[offset..offset + data.len()].copy_from_slice(data);
                        offset += data.len();
                        count += 1;
                    }
                    crate::packet_router::RouterAction::CloseStream { stream_id } => {
                        let needed = 1 + 4 + 2;
                        if offset + needed > action_buf_len {
                            break;
                        }
                        out_buf[offset] = 2;
                        offset += 1;
                        out_buf[offset..offset + 4].copy_from_slice(&stream_id.to_be_bytes());
                        offset += 4;
                        out_buf[offset..offset + 2].copy_from_slice(&0u16.to_be_bytes());
                        offset += 2;
                        count += 1;
                    }
                }
            }
            unsafe {
                *action_written = offset;
            }
            count
        }
        Err(_) => {
            set_last_error("lock poisoned");
            ZtlpResult::InternalError as i32
        }
    }
}

/// Read next outbound IPv4 packet from the standalone router.
/// Returns bytes written (positive), 0 if no packets, negative on error.
#[no_mangle]
pub extern "C" fn ztlp_router_read_packet_sync(
    router: *mut ZtlpPacketRouter,
    buf: *mut u8,
    buf_len: usize,
) -> i32 {
    if router.is_null() || buf.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let router = unsafe { &*router };
    match router.inner.lock() {
        Ok(mut r) => {
            if let Some(pkt) = r.pop_outbound() {
                if pkt.len() > buf_len {
                    set_last_error("buffer too small");
                    return ZtlpResult::InvalidArgument as i32;
                }
                let out = unsafe { std::slice::from_raw_parts_mut(buf, buf_len) };
                out[..pkt.len()].copy_from_slice(&pkt);
                pkt.len() as i32
            } else {
                0
            }
        }
        Err(_) => {
            set_last_error("lock poisoned");
            ZtlpResult::InternalError as i32
        }
    }
}

/// Feed gateway response data into the router for a specific stream.
/// This generates TCP data packets that go back to the app via utun.
#[no_mangle]
pub extern "C" fn ztlp_router_gateway_data_sync(
    router: *mut ZtlpPacketRouter,
    stream_id: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    if router.is_null() || data.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let router = unsafe { &*router };
    let payload = unsafe { std::slice::from_raw_parts(data, len) };
    match router.inner.lock() {
        Ok(mut r) => {
            r.process_gateway_data(stream_id, payload);
            ZtlpResult::Ok as i32
        }
        Err(_) => {
            set_last_error("lock poisoned");
            ZtlpResult::InternalError as i32
        }
    }
}

/// Return 1 if the router currently maps stream_id to an active TCP flow,
/// 0 if unmapped, and -1 on error.
#[no_mangle]
pub extern "C" fn ztlp_router_has_stream_sync(
    router: *mut ZtlpPacketRouter,
    stream_id: u32,
) -> i32 {
    if router.is_null() {
        set_last_error("null argument");
        return -1;
    }
    let router = unsafe { &*router };
    match router.inner.lock() {
        Ok(r) => i32::from(r.has_stream(stream_id)),
        Err(_) => {
            set_last_error("lock poisoned");
            -1
        }
    }
}

/// Notify the router that the gateway closed a stream (FIN).
#[no_mangle]
pub extern "C" fn ztlp_router_gateway_close_sync(
    router: *mut ZtlpPacketRouter,
    stream_id: u32,
) -> i32 {
    if router.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let router = unsafe { &*router };
    match router.inner.lock() {
        Ok(mut r) => {
            r.process_gateway_close(stream_id);
            ZtlpResult::Ok as i32
        }
        Err(_) => {
            set_last_error("lock poisoned");
            ZtlpResult::InternalError as i32
        }
    }
}

/// Clean up stale (timed-out) TCP flows.
/// Returns number of flows cleaned up (negative on error).
/// Call periodically from Swift to reclaim timed-out flow memory.
#[no_mangle]
pub extern "C" fn ztlp_router_cleanup_stale_flows(router: *mut ZtlpPacketRouter) -> i32 {
    if router.is_null() {
        set_last_error("null argument");
        return -1;
    }
    let router = unsafe { &*router };
    match router.inner.lock() {
        Ok(mut r) => {
            let cleaned = r.cleanup_stale_flows();
            let count = cleaned.len() as i32;
            if count > 0 {
                // Also clean up closed flows to reclaim memory
                r.cleanup_closed_flows();
            }
            count
        }
        Err(_) => {
            set_last_error("lock poisoned");
            -1
        }
    }
}

/// Reset all router runtime state (flows, mappings, outbound queue) while
/// preserving the configured service map.
#[no_mangle]
pub extern "C" fn ztlp_router_reset_runtime_state(router: *mut ZtlpPacketRouter) -> i32 {
    if router.is_null() {
        set_last_error("null argument");
        return -1;
    }
    let router = unsafe { &*router };
    match router.inner.lock() {
        Ok(mut r) => r.reset_runtime_state() as i32,
        Err(_) => {
            set_last_error("lock poisoned");
            -1
        }
    }
}

/// Free a string allocated by ztlp_router_stats.
#[no_mangle]
pub extern "C" fn ztlp_free_string(s: *mut std::ffi::c_char) {
    if !s.is_null() {
        unsafe {
            libc::free(s as *mut std::ffi::c_void);
        }
    }
}

/// Get flow and queue diagnostics for memory profiling.
/// Returns a human-readable stats string, caller must free with ztlp_free_string.
#[no_mangle]
pub extern "C" fn ztlp_router_stats(router: *mut ZtlpPacketRouter) -> *mut std::ffi::c_char {
    if router.is_null() {
        return std::ptr::null_mut();
    }
    let router = unsafe { &*router };
    match router.inner.lock() {
        Ok(r) => {
            let stats = r.router_stats();
            let bytes = stats.as_bytes();

            unsafe {
                let ptr = libc::malloc(bytes.len() + 1) as *mut std::ffi::c_char;
                if !ptr.is_null() {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
                    *ptr.add(bytes.len()) = 0;
                }
                ptr
            }
        }
        Err(_) => std::ptr::null_mut(),
    }
}

/// Stop and free a standalone router.
#[no_mangle]
pub extern "C" fn ztlp_router_stop_sync(router: *mut ZtlpPacketRouter) {
    if !router.is_null() {
        unsafe {
            let _ = Box::from_raw(router);
        }
    }
}

// ── Sync Crypto Context & FFI (Phase 1: Strip Tokio) ───────────────────

use crate::session::ReplayWindow;

/// Holds extracted session keys for sync encrypt/decrypt without tokio.
/// Created after handshake completes (or post-connect). No tokio dependency.
pub struct ZtlpCryptoContext {
    /// Key for encrypting outbound packet payloads.
    pub send_key: [u8; 32],
    /// Key for decrypting inbound packet payloads.
    pub recv_key: [u8; 32],
    /// Negotiated data format. For v1 the header keys below are ignored and
    /// the payload keys are used for header tags (legacy construction).
    pub format: crate::transport_keys::DataFormat,
    /// Outbound HeaderAuthTag key (v2 only).
    pub send_header_key: [u8; 32],
    /// Inbound HeaderAuthTag key (v2 only).
    pub recv_header_key: [u8; 32],
    /// Monotonic outbound sequence counter (shared with ACK sender).
    pub send_seq: Arc<AtomicU64>,
    /// Anti-replay window for inbound packets.
    pub recv_window: ReplayWindow,
    pub session_id: SessionId,
    pub peer_addr: SocketAddr,
    // Cached CStrings for FFI accessors
    session_id_str: CString,
    peer_addr_str: CString,
}

/// Opaque initiator-side handshake state for sync FFI callers that want to
/// drive transport I/O themselves (for example, iOS NWConnection so handshake
/// and data share the same UDP source port).
pub struct ZtlpHandshakeState {
    ctx: HandshakeContext,
    session_id: SessionId,
    send_addr: SocketAddr,
    peer_node_id: Option<NodeId>,
    data_format: Option<crate::transport_keys::DataFormat>,
}

fn write_bytes_to_out_buf(
    bytes: &[u8],
    out_buf: *mut u8,
    out_buf_len: usize,
    out_written: *mut usize,
) -> Result<(), String> {
    if out_buf.is_null() || out_written.is_null() {
        return Err("null output buffer".to_string());
    }
    if out_buf_len < bytes.len() {
        return Err(format!(
            "output buffer too small: need {} got {}",
            bytes.len(),
            out_buf_len
        ));
    }

    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
        *out_written = bytes.len();
    }
    Ok(())
}

impl ZtlpCryptoContext {
    fn tx(&self) -> crate::transport_keys::TxKeys {
        match self.format {
            crate::transport_keys::DataFormat::V1 => {
                crate::transport_keys::TxKeys::v1(self.send_key)
            }
            crate::transport_keys::DataFormat::V2 => crate::transport_keys::TxKeys {
                format: self.format,
                payload: self.send_key,
                header: self.send_header_key,
            },
        }
    }

    fn rx(&self) -> crate::transport_keys::RxKeys {
        match self.format {
            crate::transport_keys::DataFormat::V1 => {
                crate::transport_keys::RxKeys::v1(self.recv_key)
            }
            crate::transport_keys::DataFormat::V2 => crate::transport_keys::RxKeys {
                format: self.format,
                payload: self.recv_key,
                header: self.recv_header_key,
            },
        }
    }
}

fn build_sync_crypto_context(
    session_state: crate::session::SessionState,
    session_id: SessionId,
    peer_addr: SocketAddr,
) -> ZtlpCryptoContext {
    let send_seq = Arc::new(AtomicU64::new(0));
    let recv_window = crate::session::ReplayWindow::new(crate::session::DEFAULT_REPLAY_WINDOW);
    let session_id_str = CString::new(session_id.to_string()).unwrap_or_default();
    let peer_addr_str = CString::new(peer_addr.to_string()).unwrap_or_default();

    ZtlpCryptoContext {
        send_key: session_state.send_key,
        recv_key: session_state.recv_key,
        format: session_state.data_format,
        send_header_key: session_state.send_header_key,
        recv_header_key: session_state.recv_header_key,
        send_seq,
        recv_window,
        session_id,
        peer_addr,
        session_id_str,
        peer_addr_str,
    }
}

// ── Sync crypto context lifecycle ──────────────────────────────────────────

#[no_mangle]
pub extern "C" fn ztlp_handshake_start(
    identity: *mut ZtlpIdentity,
    config: *mut ZtlpConfig,
    target: *const c_char,
    out_msg1: *mut u8,
    out_msg1_len: usize,
    out_msg1_written: *mut usize,
) -> *mut ZtlpHandshakeState {
    if identity.is_null() || target.is_null() {
        set_last_error("identity or target is null");
        return std::ptr::null_mut();
    }

    let identity = unsafe { &*identity };
    let target_str = unsafe { CStr::from_ptr(target) };
    let target_str = match target_str.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in target: {}", e));
            return std::ptr::null_mut();
        }
    };

    let node_identity = match identity.provider.as_node_identity() {
        Some(id) => id,
        None => {
            set_last_error("identity provider has no node identity");
            return std::ptr::null_mut();
        }
    };

    let target_addr: SocketAddr = match target_str.parse() {
        Ok(addr) => addr,
        Err(e) => {
            set_last_error(&format!("invalid target address '{}': {}", target_str, e));
            return std::ptr::null_mut();
        }
    };

    let service_name: Option<&str> =
        unsafe { config.as_ref() }.and_then(|cfg| cfg.service_name.as_deref());
    let relay_address: Option<&str> =
        unsafe { config.as_ref() }.and_then(|cfg| cfg.relay_address.as_deref());
    let send_addr: SocketAddr = if let Some(relay) = relay_address {
        match relay.parse() {
            Ok(addr) => addr,
            Err(e) => {
                set_last_error(&format!("invalid relay address '{}': {}", relay, e));
                return std::ptr::null_mut();
            }
        }
    } else {
        target_addr
    };

    let mut ctx = match HandshakeContext::new_initiator(node_identity) {
        Ok(ctx) => ctx,
        Err(e) => {
            set_last_error(&format!("handshake init: {}", e));
            return std::ptr::null_mut();
        }
    };
    let session_id = SessionId::generate();

    let msg1 = match ctx.write_message(&crate::transport_keys::initiator_offer()) {
        Ok(msg) => msg,
        Err(e) => {
            set_last_error(&format!("handshake msg1: {}", e));
            return std::ptr::null_mut();
        }
    };

    let mut hello_hdr = crate::packet::HandshakeHeader::new(crate::packet::MsgType::Hello);
    hello_hdr.session_id = session_id;
    hello_hdr.src_node_id = *node_identity.node_id.as_bytes();
    hello_hdr.payload_len = msg1.len() as u16;
    if let Some(svc) = service_name {
        hello_hdr.dst_svc_hash = match encode_service_name(svc) {
            Ok(svc_id) => svc_id,
            Err(e) => {
                set_last_error(&format!("bad service name: {}", e));
                return std::ptr::null_mut();
            }
        };
    }

    let mut pkt1 = hello_hdr.serialize();
    pkt1.extend_from_slice(&msg1);

    if let Err(e) = write_bytes_to_out_buf(&pkt1, out_msg1, out_msg1_len, out_msg1_written) {
        set_last_error(&e);
        return std::ptr::null_mut();
    }

    Box::into_raw(Box::new(ZtlpHandshakeState {
        ctx,
        session_id,
        send_addr,
        peer_node_id: None,
        data_format: None,
    }))
}

#[no_mangle]
pub extern "C" fn ztlp_handshake_process_msg2(
    state: *mut ZtlpHandshakeState,
    msg2_data: *const u8,
    msg2_len: usize,
    out_msg3: *mut u8,
    out_msg3_len: usize,
    out_msg3_written: *mut usize,
) -> i32 {
    if state.is_null() || msg2_data.is_null() {
        set_last_error("state or msg2_data is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let state = unsafe { &mut *state };
    let msg2 = unsafe { std::slice::from_raw_parts(msg2_data, msg2_len) };
    if msg2.len() < crate::packet::HANDSHAKE_HEADER_SIZE {
        set_last_error("msg2 too short for handshake header");
        return ZtlpResult::InvalidArgument as i32;
    }

    let header = match crate::packet::HandshakeHeader::deserialize(msg2) {
        Ok(hdr) => hdr,
        Err(e) => {
            set_last_error(&format!("msg2 header parse: {}", e));
            return ZtlpResult::ConnectionError as i32;
        }
    };

    if header.msg_type != crate::packet::MsgType::HelloAck {
        set_last_error(&format!("expected HELLO_ACK, got {:?}", header.msg_type));
        return ZtlpResult::ConnectionError as i32;
    }
    if header.session_id != state.session_id {
        set_last_error("HELLO_ACK session_id mismatch");
        return ZtlpResult::ConnectionError as i32;
    }

    let noise_payload2 = &msg2[crate::packet::HANDSHAKE_HEADER_SIZE..];
    let payload2 = match state.ctx.read_message(noise_payload2) {
        Ok(p) => p,
        Err(e) => {
            set_last_error(&format!("handshake msg2: {}", e));
            return ZtlpResult::ConnectionError as i32;
        }
    };
    match crate::transport_keys::initiator_confirm(
        crate::transport_keys::FormatPolicy::process_default(),
        &payload2,
    ) {
        Ok(f) => state.data_format = Some(f),
        Err(e) => {
            set_last_error(&format!("handshake: {}", e));
            return ZtlpResult::ConnectionError as i32;
        }
    }

    let profile_cbor = SYNC_CLIENT_PROFILE
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
        .map(|p| p.to_cbor())
        .unwrap_or_default();
    let msg3 = match state.ctx.write_message(&profile_cbor) {
        Ok(msg) => msg,
        Err(e) => {
            set_last_error(&format!("handshake msg3: {}", e));
            return ZtlpResult::ConnectionError as i32;
        }
    };

    let mut final_hdr = crate::packet::HandshakeHeader::new(crate::packet::MsgType::Data);
    final_hdr.session_id = state.session_id;
    final_hdr.src_node_id = *state.ctx.identity.node_id.as_bytes();
    final_hdr.payload_len = msg3.len() as u16;

    let mut pkt3 = final_hdr.serialize();
    pkt3.extend_from_slice(&msg3);

    if let Err(e) = write_bytes_to_out_buf(&pkt3, out_msg3, out_msg3_len, out_msg3_written) {
        set_last_error(&e);
        return ZtlpResult::InvalidArgument as i32;
    }

    state.peer_node_id = Some(NodeId::from_bytes(header.src_node_id));
    0
}

/// Get the remote peer's static X25519 public key as a lowercase hex
/// string, once available (after message 2 is processed for the
/// initiator). Call this BEFORE `ztlp_handshake_finalize` if the
/// caller wants to pin/verify the peer's identity — finalize consumes
/// the handshake state.
///
/// Returns 0 on success (key_hex_out written, null-terminated,
/// 65 bytes: 64 hex chars + NUL) or a negative ZtlpResult code.
/// `key_hex_out` must point to a buffer of at least 65 bytes.
#[no_mangle]
pub extern "C" fn ztlp_handshake_get_peer_static_key(
    state: *mut ZtlpHandshakeState,
    key_hex_out: *mut c_char,
    key_hex_out_len: usize,
) -> i32 {
    if state.is_null() || key_hex_out.is_null() {
        set_last_error("state or key_hex_out is null");
        return ZtlpResult::InvalidArgument as i32;
    }

    let state = unsafe { &*state };
    let hex_str = match state.ctx.remote_static_hex() {
        Some(h) => h,
        None => {
            set_last_error("peer static key not yet available (process msg2 first)");
            return ZtlpResult::HandshakeError as i32;
        }
    };

    // 64 hex chars + NUL terminator
    if key_hex_out_len < hex_str.len() + 1 {
        set_last_error("key_hex_out buffer too small");
        return ZtlpResult::InvalidArgument as i32;
    }

    let bytes = hex_str.as_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), key_hex_out as *mut u8, bytes.len());
        *(key_hex_out.add(bytes.len())) = 0;
    }
    0
}

#[no_mangle]
pub extern "C" fn ztlp_handshake_finalize(
    state: *mut ZtlpHandshakeState,
    extra_data: *const u8,
    extra_len: usize,
) -> *mut ZtlpCryptoContext {
    if state.is_null() {
        set_last_error("state is null");
        return std::ptr::null_mut();
    }

    let state = unsafe { Box::from_raw(state) };

    if !extra_data.is_null() && extra_len > 0 {
        let extra = unsafe { std::slice::from_raw_parts(extra_data, extra_len) };
        if crate::reject::RejectFrame::is_reject(extra) {
            if let Some(reject) = crate::reject::RejectFrame::decode(extra) {
                set_last_error(&format!(
                    "access denied: {} ({})",
                    reject.message, reject.reason
                ));
                return std::ptr::null_mut();
            }
        }
    }

    if !state.ctx.is_finished() {
        set_last_error("handshake did not complete after 3 messages");
        return std::ptr::null_mut();
    }

    let peer_node_id = match state.peer_node_id {
        Some(id) => id,
        None => {
            set_last_error("handshake finalize called before msg2 processed");
            return std::ptr::null_mut();
        }
    };

    let data_format = match state.data_format {
        Some(f) => f,
        None => {
            set_last_error("handshake finalize called before msg2 processed");
            return std::ptr::null_mut();
        }
    };
    let (_transport_state, session_state) =
        match state
            .ctx
            .finalize_with_format(peer_node_id, state.session_id, data_format)
        {
            Ok(v) => v,
            Err(e) => {
                set_last_error(&format!("handshake finalize: {}", e));
                return std::ptr::null_mut();
            }
        };

    let ctx = build_sync_crypto_context(session_state, state.session_id, state.send_addr);
    Box::into_raw(Box::new(ctx))
}

#[no_mangle]
pub extern "C" fn ztlp_handshake_free(state: *mut ZtlpHandshakeState) {
    if !state.is_null() {
        unsafe {
            let _ = Box::from_raw(state);
        }
    }
}

// ── Sync crypto context lifecycle ──────────────────────────────────────────

/// Extract a crypto context from a connected client (call after ztlp_connect succeeds).
/// Returns NULL if no active session exists.
///
/// Ownership: caller must free with ztlp_crypto_context_free().
#[cfg(feature = "tokio-runtime")]
#[no_mangle]
pub extern "C" fn ztlp_crypto_context_extract(client: *mut ZtlpClient) -> *mut ZtlpCryptoContext {
    if client.is_null() {
        set_last_error("client is null");
        return std::ptr::null_mut();
    }
    let client_ref = unsafe { &*client };
    let guard = match client_ref.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            set_last_error("client lock poisoned");
            return std::ptr::null_mut();
        }
    };

    let active_session = match &guard.active_session {
        Some(s) => s,
        None => {
            set_last_error("no active session");
            return std::ptr::null_mut();
        }
    };

    // Read keys from the pipeline under a block_on (pipeline is tokio::sync::Mutex).
    let transport = Arc::clone(&active_session.transport);
    let session_id = active_session.session_id;
    let session_keys = guard.runtime.block_on(async {
        let pipeline = transport.pipeline.lock().await;
        pipeline
            .get_session(&session_id)
            .map(|s| (s.tx_keys(), s.rx_keys(), s.send_seq_counter()))
    });

    let (tx, rx, send_seq) = match session_keys {
        Some(v) => v,
        None => {
            set_last_error("no session keys in pipeline");
            return std::ptr::null_mut();
        }
    };

    let session_id = active_session.session_id;
    let peer_addr = active_session.peer_addr;
    // Packet sequence numbers (AEAD nonces) MUST come from the session's
    // packet counter shared with every other sender of this session —
    // never from the tunnel data-sequence counter.
    let replay_window = ReplayWindow::new(crate::session::DEFAULT_REPLAY_WINDOW);

    let session_id_str = CString::new(session_id.to_string()).unwrap_or_default();
    let peer_addr_str = CString::new(peer_addr.to_string()).unwrap_or_default();

    let ctx = ZtlpCryptoContext {
        send_key: tx.payload,
        recv_key: rx.payload,
        format: tx.format,
        send_header_key: tx.header,
        recv_header_key: rx.header,
        send_seq,
        recv_window: replay_window,
        session_id,
        peer_addr,
        session_id_str,
        peer_addr_str,
    };
    Box::into_raw(Box::new(ctx))
}

#[no_mangle]
pub extern "C" fn ztlp_crypto_context_free(ctx: *mut ZtlpCryptoContext) {
    if !ctx.is_null() {
        unsafe {
            let _ = Box::from_raw(ctx);
        }
    }
}

#[no_mangle]
pub extern "C" fn ztlp_crypto_context_session_id(ctx: *const ZtlpCryptoContext) -> *const c_char {
    if ctx.is_null() {
        return std::ptr::null();
    }
    let ctx = unsafe { &*ctx };
    ctx.session_id_str.as_ptr()
}

#[no_mangle]
pub extern "C" fn ztlp_crypto_context_peer_addr(ctx: *const ZtlpCryptoContext) -> *const c_char {
    if ctx.is_null() {
        return std::ptr::null();
    }
    let ctx = unsafe { &*ctx };
    ctx.peer_addr_str.as_ptr()
}

// ── Sync encrypt/decrypt FFI ──────────────────────────────────────────────

/// Encrypt plaintext into a full ZTLP wire packet.
///
/// Args:
///   ctx           — crypto context (from ztlp_crypto_context_extract)
///   plaintext     — raw payload to encrypt (e.g., framed data)
///   plaintext_len — length of plaintext
///   out_buf       — output buffer (caller-allocated, must be large enough)
///   out_buf_len   — size of out_buf
///   out_written   — receives the number of bytes written
///
/// Returns 0 on success, negative error code on failure.
#[no_mangle]
pub extern "C" fn ztlp_encrypt_packet(
    ctx: *mut ZtlpCryptoContext,
    plaintext: *const u8,
    plaintext_len: usize,
    out_buf: *mut u8,
    out_buf_len: usize,
    out_written: *mut usize,
) -> i32 {
    if ctx.is_null() || plaintext.is_null() || out_buf.is_null() || out_written.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let ctx = unsafe { &mut *ctx };
    let plaintext = unsafe { std::slice::from_raw_parts(plaintext, plaintext_len) };
    let out_buf = unsafe { std::slice::from_raw_parts_mut(out_buf, out_buf_len) };

    // Allocate seq from atomic counter (same counter shared with ACK sender)
    let seq = crate::transport_keys::reserve_seqs(&ctx.send_seq, 1);

    let serialized = match ctx.tx().seal(ctx.session_id, seq, plaintext) {
        Ok(p) => p,
        Err(e) => {
            set_last_error(&format!("encryption failed: {}", e));
            return ZtlpResult::EncryptionError as i32;
        }
    };

    if serialized.len() > out_buf_len {
        set_last_error(&format!(
            "output buffer too small: need {} got {}",
            serialized.len(),
            out_buf_len
        ));
        return ZtlpResult::InvalidArgument as i32;
    }

    out_buf[..serialized.len()].copy_from_slice(&serialized);
    unsafe { *out_written = serialized.len() };
    0
}

/// Decrypt a raw ZTLP wire packet into plaintext.
///
/// Args:
///   ctx        — crypto context
///   packet     — raw UDP payload (complete ZTLP packet)
///   packet_len — length of packet
///   out_buf    — output buffer for decrypted payload
///   out_buf_len — size of out_buf
///   out_written — receives number of bytes written
///
/// Returns 0 on success, negative error code on failure.
/// On success, out_payload_data and out_payload_len are set to point
/// into out_buf.
#[no_mangle]
pub extern "C" fn ztlp_decrypt_packet(
    ctx: *mut ZtlpCryptoContext,
    packet: *const u8,
    packet_len: usize,
    out_buf: *mut u8,
    out_buf_len: usize,
    out_written: *mut usize,
) -> i32 {
    if ctx.is_null() || packet.is_null() || out_buf.is_null() || out_written.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let ctx = unsafe { &mut *ctx };
    let packet = unsafe { std::slice::from_raw_parts(packet, packet_len) };
    let out_buf = unsafe { std::slice::from_raw_parts_mut(out_buf, out_buf_len) };

    // Parse the packet header
    let header = match crate::packet::DataHeader::deserialize(packet) {
        Ok(h) => h,
        Err(e) => {
            set_last_error(&format!("header parse failed: {}", e));
            return ZtlpResult::InternalError as i32;
        }
    };

    // Decrypt FIRST — authenticate the packet before any state mutation.
    // This ensures attacker-supplied sequence numbers cannot mutate the
    // replay window without valid authentication (fixes rdc-hlva).
    let plaintext = match ctx.rx().open_payload(packet, &header) {
        Ok(pt) => pt,
        Err(e) => {
            set_last_error(&format!("decryption failed: {}", e));
            return ZtlpResult::EncryptionError as i32;
        }
    };

    // Anti-replay check AFTER authentication.
    // Only authenticated packets may advance the replay window.
    if !ctx.recv_window.check_and_record(header.packet_seq) {
        set_last_error("replay detected");
        return ZtlpResult::ReplayRejected as i32;
    }

    if plaintext.len() > out_buf_len {
        set_last_error(&format!(
            "output buffer too small: need {} got {}",
            plaintext.len(),
            out_buf_len
        ));
        return ZtlpResult::InvalidArgument as i32;
    }

    out_buf[..plaintext.len()].copy_from_slice(&plaintext);
    unsafe { *out_written = plaintext.len() };
    0
}

// Frame type constants (matching recv_loop in ffi.rs)
const FRAME_DATA: u8 = 0x00;
#[allow(dead_code)]
const FRAME_ACK: u8 = 0x01;
#[allow(dead_code)]
const FRAME_FIN: u8 = 0x02;
#[allow(dead_code)]
const FRAME_NACK: u8 = 0x03;
#[allow(dead_code)]
const FRAME_CLOSE: u8 = 0x05;

/// Build a FRAME_DATA envelope: [0x00 | data_seq(8 bytes BE) | payload].
///
/// This wraps raw data for sending through the tunnel.
/// Bumps and uses the context's internal data_seq counter.
///
/// Returns 0 on success, error code on failure.
#[no_mangle]
pub extern "C" fn ztlp_frame_data(
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_buf_len: usize,
    out_written: *mut usize,
    data_seq_in: u64,
) -> i32 {
    // This function takes an explicit data_seq so the caller controls it
    // (since it may be tracked separately from the transport pkt_seq).
    if payload.is_null() || out_buf.is_null() || out_written.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let payload = unsafe { std::slice::from_raw_parts(payload, payload_len) };
    let out_buf = unsafe { std::slice::from_raw_parts_mut(out_buf, out_buf_len) };

    // Frame: [FRAME_DATA(1) | data_seq(8 BE) | payload]
    let frame_len = 1 + 8 + payload_len;
    if frame_len > out_buf_len {
        set_last_error(&format!(
            "output buffer too small: need {} got {}",
            frame_len, out_buf_len
        ));
        return ZtlpResult::InvalidArgument as i32;
    }

    out_buf[0] = FRAME_DATA;
    out_buf[1..9].copy_from_slice(&data_seq_in.to_be_bytes());
    out_buf[9..9 + payload_len].copy_from_slice(payload);

    unsafe { *out_written = frame_len };
    0
}

/// Parse a decrypted frame — returns frame type and payload.
///
/// Args:
///   decrypted      — decrypted packet payload
///   decrypted_len  — length of decrypted data
///   out_frame_type — receives the frame type byte (0x00=data, 0x01=ack, etc.)
///   out_seq        — receives the data sequence number (8 bytes BE after frame type)
///   out_payload    — receives pointer to payload start (within decrypted buffer)
///   out_payload_len — receives payload length
///
/// Returns 0 on success, negative error code on failure.
#[no_mangle]
pub extern "C" fn ztlp_parse_frame(
    decrypted: *const u8,
    decrypted_len: usize,
    out_frame_type: *mut u8,
    out_seq: *mut u64,
    out_payload: *mut *const u8,
    out_payload_len: *mut usize,
) -> i32 {
    if decrypted.is_null()
        || out_frame_type.is_null()
        || out_seq.is_null()
        || out_payload.is_null()
        || out_payload_len.is_null()
    {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    let decrypted = unsafe { std::slice::from_raw_parts(decrypted, decrypted_len) };

    if decrypted.is_empty() {
        set_last_error("empty frame");
        return ZtlpResult::InternalError as i32;
    }

    let frame_type = decrypted[0];
    unsafe { *out_frame_type = frame_type };

    if decrypted_len < 9 {
        // Frame is shorter than type + 8-byte seq — treat as special (keepalive etc.)
        unsafe {
            *out_seq = 0;
            *out_payload = decrypted.as_ptr();
            *out_payload_len = decrypted_len;
        }
        return 0;
    }

    let seq = u64::from_be_bytes(decrypted[1..9].try_into().unwrap_or([0u8; 8]));
    unsafe { *out_seq = seq };

    let payload_offset = 9;
    let payload_len = decrypted_len - payload_offset;
    unsafe {
        *out_payload = decrypted[payload_offset..].as_ptr();
        *out_payload_len = payload_len;
    }
    0
}

// ── Sync connect (Phase 2: Sync Handshake) ──────────────────────────────
//
// Blocking connect using std::net::UdpSocket — no tokio runtime needed.
// The Noise_XX state machine (snow) is already fully sync.

use std::net::UdpSocket;

// ── Client Profile for sync FFI ──────────────────────────────────────────
//
// iOS calls ztlp_set_client_profile() before ztlp_connect_sync().
// The profile is stored in a global and consumed by the next connect.

static SYNC_CLIENT_PROFILE: std::sync::Mutex<Option<crate::client_profile::ClientProfile>> =
    std::sync::Mutex::new(None);

/// Set the client profile for the next sync connection.
/// Call BEFORE ztlp_connect_sync(). Values are consumed on connect.
///
/// interface_type: 0=Unknown, 1=Cellular, 2=WiFi, 3=Wired
/// radio_tech: 0=None, 1=2G, 2=3G, 3=LTE, 4=5G-NSA, 5=5G-SA
/// is_constrained: 0=false, 1=true
#[no_mangle]
pub extern "C" fn ztlp_set_client_profile(interface_type: u8, radio_tech: u8, is_constrained: u8) {
    use crate::client_profile::*;

    let iface = match interface_type {
        1 => InterfaceType::Cellular,
        2 => InterfaceType::WiFi,
        3 => InterfaceType::Wired,
        _ => InterfaceType::Unknown,
    };

    let radio = match radio_tech {
        1 => Some(RadioTech::Gen2),
        2 => Some(RadioTech::Gen3),
        3 => Some(RadioTech::LTE),
        4 => Some(RadioTech::NrNsa),
        5 => Some(RadioTech::NrSa),
        _ => None,
    };

    let profile = ClientProfile {
        client_class: ClientClass::Mobile,
        interface_type: iface,
        radio_tech: radio,
        is_constrained: is_constrained != 0,
        software_id: format!("ztlp-ios/{}", env!("CARGO_PKG_VERSION")),
    };

    if let Ok(mut guard) = SYNC_CLIENT_PROFILE.lock() {
        *guard = Some(profile);
    }
}

/// Blocking synchronous connect using std::net::UdpSocket.
///
/// Performs the full Noise_XX 3-message handshake over plain UDP,
/// extracts session keys, and returns a ZtlpCryptoContext ready for
/// sync encrypt/decrypt. Does NOT create a tokio runtime or spawn any
/// background threads. The caller (Swift) handles recv via NWConnection.
///
/// Args:
///   identity    — ZTLP identity (software or hardware).
///   config      — Connection config (relay, timeout, service_name).
///   target      — Gateway/peer address as "host:port".
///   timeout_ms  — Overall handshake timeout in milliseconds.
///
/// Returns a ZtlpCryptoContext* on success (caller must free),
/// or NULL on failure (check ztlp_last_error()).
#[no_mangle]
pub extern "C" fn ztlp_connect_sync(
    identity: *mut ZtlpIdentity,
    config: *mut ZtlpConfig,
    target: *const c_char,
    timeout_ms: u32,
) -> *mut ZtlpCryptoContext {
    if identity.is_null() || target.is_null() {
        set_last_error("identity or target is null");
        return std::ptr::null_mut();
    }

    let identity = unsafe { &*identity };
    let target_str = unsafe { CStr::from_ptr(target) };
    let target_str = match target_str.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(&format!("invalid UTF-8 in target: {}", e));
            return std::ptr::null_mut();
        }
    };

    // Extract config options
    let timeout_ms = if timeout_ms == 0 {
        15000 // default
    } else {
        timeout_ms as u64
    };
    let service_name: Option<&str> = if let Some(cfg) = unsafe { config.as_ref() } {
        cfg.service_name.as_deref()
    } else {
        None
    };
    let relay_address: Option<&str> = if let Some(cfg) = unsafe { config.as_ref() } {
        cfg.relay_address.as_deref()
    } else {
        None
    };

    let node_identity = match identity.provider.as_node_identity() {
        Some(id) => id,
        None => {
            set_last_error("identity provider has no node identity");
            return std::ptr::null_mut();
        }
    };

    match do_connect_sync(
        node_identity,
        target_str,
        service_name,
        timeout_ms,
        relay_address,
    ) {
        Ok(ctx) => Box::into_raw(Box::new(ctx)),
        Err(e) => {
            set_last_error(&e);
            std::ptr::null_mut()
        }
    }
}

/// Sync version of do_connect — performs the full Noise_XX handshake
/// using std::net::UdpSocket.
fn do_connect_sync(
    identity: &NodeIdentity,
    target: &str,
    service_name: Option<&str>,
    timeout_ms: u64,
    relay_address: Option<&str>,
) -> Result<ZtlpCryptoContext, String> {
    // Parse target address
    let target_addr: SocketAddr = target
        .parse()
        .map_err(|e| format!("invalid target address '{}': {}", target, e))?;

    let send_addr: SocketAddr = if let Some(relay) = relay_address {
        relay
            .parse()
            .map_err(|e| format!("invalid relay address '{}': {}", relay, e))?
    } else {
        target_addr
    };

    // Bind a standard UDP socket (non-blocking for timeout control)
    let socket =
        UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("failed to bind UDP socket: {}", e))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("set_read_timeout: {}", e))?;
    // `local_addr` is only consumed inside `diag_log!`, which expands to a
    // no-op under `not(feature = "diag")`. We still hold the binding so the
    // `socket.local_addr()` call runs (and surfaces errors); the
    // `#[cfg_attr]` suppresses the unused_variables warning in non-diag builds.
    #[cfg_attr(not(feature = "diag"), allow(unused_variables))]
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("local_addr: {}", e))?;
    diag_log!(
        "[ZTLP] sync: bound to {} for handshake to {}",
        local_addr,
        send_addr
    );

    // Create Noise_XX initiator
    let mut ctx =
        HandshakeContext::new_initiator(identity).map_err(|e| format!("handshake init: {}", e))?;
    let session_id = SessionId::generate();

    // ── Message 1: HELLO ──
    let msg1 = ctx
        .write_message(&crate::transport_keys::initiator_offer())
        .map_err(|e| format!("handshake msg1: {}", e))?;

    let mut hello_hdr = crate::packet::HandshakeHeader::new(crate::packet::MsgType::Hello);
    hello_hdr.session_id = session_id;
    hello_hdr.src_node_id = *identity.node_id.as_bytes();
    hello_hdr.payload_len = msg1.len() as u16;

    if let Some(svc) = service_name {
        hello_hdr.dst_svc_hash =
            encode_service_name(svc).map_err(|e| format!("bad service name: {}", e))?;
    }

    let mut pkt1 = hello_hdr.serialize();
    pkt1.extend_from_slice(&msg1);

    // Send using sync socket
    socket
        .send_to(&pkt1, send_addr)
        .map_err(|e| format!("send HELLO: {}", e))?;
    diag_log!("[ZTLP] sync: sent HELLO to {}", send_addr);

    // ── Message 2: HELLO_ACK (with retransmit) ──
    let mut retry_delay = Duration::from_millis(INITIAL_HANDSHAKE_RETRY_MS);
    let max_retry_delay = Duration::from_millis(MAX_HANDSHAKE_RETRY_MS);
    let overall_timeout = Duration::from_millis(timeout_ms);
    let start = Instant::now();
    let mut retries: u8 = 0;

    let (recv2, recv2_header) = loop {
        if start.elapsed() > overall_timeout {
            return Err("handshake timed out waiting for HELLO_ACK".to_string());
        }

        // Try to receive (socket has 100ms read timeout)
        let mut buf = [0u8; 8192];
        match socket.recv_from(&mut buf) {
            Ok((len, _addr)) => {
                let data = &buf[..len];
                if data.len() >= crate::packet::HANDSHAKE_HEADER_SIZE {
                    if let Ok(hdr) = crate::packet::HandshakeHeader::deserialize(data) {
                        if hdr.msg_type == crate::packet::MsgType::HelloAck
                            && hdr.session_id == session_id
                        {
                            break (data.to_vec(), hdr);
                        }
                    }
                }
                // Not our HELLO_ACK — keep waiting
                continue;
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                {
                    // Timeout — retransmit HELLO
                    retries += 1;
                    if retries > MAX_HANDSHAKE_RETRIES {
                        return Err("handshake failed: no HELLO_ACK after retransmits".to_string());
                    }
                    socket
                        .send_to(&pkt1, send_addr)
                        .map_err(|e| format!("retransmit HELLO: {}", e))?;
                    diag_log!("[ZTLP] sync: HELLO retransmit #{}", retries);
                    std::thread::sleep(retry_delay);
                    retry_delay = (retry_delay * 2).min(max_retry_delay);
                } else {
                    return Err(format!("recv error: {}", e));
                }
            }
        }
    };

    // Process HELLO_ACK noise payload
    let noise_payload2 = &recv2[crate::packet::HANDSHAKE_HEADER_SIZE..];
    let payload2 = ctx
        .read_message(noise_payload2)
        .map_err(|e| format!("handshake msg2: {}", e))?;
    let data_format = crate::transport_keys::initiator_confirm(
        crate::transport_keys::FormatPolicy::process_default(),
        &payload2,
    )
    .map_err(|e| format!("handshake: {}", e))?;

    // ── Message 3: final confirmation (with ClientProfile) ──
    let profile_cbor = SYNC_CLIENT_PROFILE
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
        .map(|p| p.to_cbor())
        .unwrap_or_default();
    let msg3 = ctx
        .write_message(&profile_cbor)
        .map_err(|e| format!("handshake msg3: {}", e))?;

    let mut final_hdr = crate::packet::HandshakeHeader::new(crate::packet::MsgType::Data);
    final_hdr.session_id = session_id;
    final_hdr.src_node_id = *identity.node_id.as_bytes();
    final_hdr.payload_len = msg3.len() as u16;

    let mut pkt3 = final_hdr.serialize();
    pkt3.extend_from_slice(&msg3);

    socket
        .send_to(&pkt3, send_addr)
        .map_err(|e| format!("send msg3: {}", e))?;
    diag_log!("[ZTLP] sync: sent msg3 (final confirmation)");

    if !ctx.is_finished() {
        return Err("handshake did not complete after 3 messages".to_string());
    }

    // SEC-92 fix: Same gateway pin verification for the sync path.
    // Fail closed: a damaged pin config aborts the connection instead of
    // silently skipping verification. This helper is available in the
    // ios-sync (no-tokio) build too — see `load_gateway_pins_for_ffi`.
    let gateway_pins = load_gateway_pins_for_ffi()?;
    if !gateway_pins.is_empty() {
        ctx.verify_gateway_pin(&gateway_pins)
            .map_err(|e| format!("gateway pin verification failed: {e}"))?;
    }

    let peer_node_id = crate::identity::NodeId::from_bytes(recv2_header.src_node_id);
    let (_transport_state, session_state) = ctx
        .finalize_with_format(peer_node_id, session_id, data_format)
        .map_err(|e| format!("handshake finalize: {}", e))?;

    // Check for REJECT frame (server sends after handshake if policy denies)
    // Non-blocking check with a short deadline
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        if Instant::now() > deadline {
            break;
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .ok();
        let mut buf = [0u8; 8192];
        match socket.recv_from(&mut buf) {
            Ok((len, _)) => {
                if crate::reject::RejectFrame::is_reject(&buf[..len]) {
                    if let Some(reject) = crate::reject::RejectFrame::decode(&buf[..len]) {
                        return Err(format!(
                            "access denied: {} ({})",
                            reject.message, reject.reason
                        ));
                    }
                }
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::WouldBlock
                    && e.kind() != std::io::ErrorKind::TimedOut
                {
                    // Real socket error — proceed anyway
                    break;
                }
                // Timeout, keep waiting
            }
        }
    }

    diag_log!(
        "[ZTLP] sync: handshake complete session={} peer={} addr={}",
        session_id,
        peer_node_id,
        send_addr
    );

    // Build the crypto context
    Ok(build_sync_crypto_context(
        session_state,
        session_id,
        send_addr,
    ))
}

/// Build an ACK frame: [FRAME_ACK(0x01) | ack_seq(8 bytes BE)].
///
/// Returns 0 on success, error code on failure.
/// Written bytes: 9 total.
#[no_mangle]
pub extern "C" fn ztlp_build_ack(
    ack_seq: u64,
    out_buf: *mut u8,
    out_buf_len: usize,
    out_written: *mut usize,
) -> i32 {
    ztlp_build_ack_with_rwnd(ack_seq, 0, out_buf, out_buf_len, out_written)
}

/// Build an ACK frame with receiver window:
/// [FRAME_ACK(0x01) | ack_seq(8 bytes BE) | rwnd(2 bytes BE)].
///
/// `rwnd` is the receiver-advertised packet window. A value of 0 is reserved
/// for legacy callers and emits a legacy 9-byte ACK for backward compatibility.
#[no_mangle]
pub extern "C" fn ztlp_build_ack_with_rwnd(
    ack_seq: u64,
    rwnd: u16,
    out_buf: *mut u8,
    out_buf_len: usize,
    out_written: *mut usize,
) -> i32 {
    if out_buf.is_null() || out_written.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }

    let need = if rwnd == 0 { 9 } else { 11 };
    if out_buf_len < need {
        set_last_error(&format!(
            "output buffer too small: need {} got {}",
            need, out_buf_len
        ));
        return ZtlpResult::InvalidArgument as i32;
    }

    let buf = unsafe { std::slice::from_raw_parts_mut(out_buf, out_buf_len) };
    buf[0] = FRAME_ACK;
    buf[1..9].copy_from_slice(&ack_seq.to_be_bytes());
    if rwnd == 0 {
        unsafe { *out_written = 9 };
    } else {
        buf[9..11].copy_from_slice(&rwnd.to_be_bytes());
        unsafe { *out_written = 11 };
    }
    0
}

/// Build a FRAME_ACK_V2 frame: byte-unit receive window (Phase B).
/// Wire: `[0x10 | ack_seq(8 bytes BE) | window_kb(2 bytes BE)]` = 11 bytes.
///
/// `window_kb` is the receiver-advertised window in units of 1024 bytes.
/// Max 65_535 KB = 64 MB. Unlike `ztlp_build_ack_with_rwnd`, the window
/// field is mandatory here — a V2 frame without a window doesn't exist.
/// `window_kb = 0` produces a legal but useless frame; callers should
/// normally pass at least 1.
#[no_mangle]
pub extern "C" fn ztlp_build_ack_v2(
    ack_seq: u64,
    window_kb: u16,
    out_buf: *mut u8,
    out_buf_len: usize,
    out_written: *mut usize,
) -> i32 {
    if out_buf.is_null() || out_written.is_null() {
        set_last_error("null argument");
        return ZtlpResult::InvalidArgument as i32;
    }
    const FRAME_ACK_V2_TYPE: u8 = 0x10;
    const NEED: usize = 11;
    if out_buf_len < NEED {
        set_last_error(&format!(
            "output buffer too small: need {} got {}",
            NEED, out_buf_len
        ));
        return ZtlpResult::InvalidArgument as i32;
    }
    let buf = unsafe { std::slice::from_raw_parts_mut(out_buf, out_buf_len) };
    buf[0] = FRAME_ACK_V2_TYPE;
    buf[1..9].copy_from_slice(&ack_seq.to_be_bytes());
    buf[9..11].copy_from_slice(&window_kb.to_be_bytes());
    unsafe { *out_written = NEED };
    0
}

// ── Sync NS Resolution (no tokio) ──────────────────────────────────────
//
// Blocking NS queries using std::net::UdpSocket — same pattern as
// ztlp_connect_sync. Available in both default and ios-sync builds.
// Replaces the tokio-gated ztlp_ns_resolve for the NE code path.

/// Default timeout for NS queries (5 seconds).
const NS_SYNC_DEFAULT_TIMEOUT_MS: u32 = 5000;

/// Maximum response buffer size for NS responses (4KB — ZTLP NS records
/// are small, typically <500 bytes).
const NS_SYNC_MAX_RESPONSE_SIZE: usize = 4096;

/// Result of a sync NS resolution query.
/// Owned by the caller; free with `ztlp_ns_result_free`.
#[repr(C)]
pub struct ZtlpNsResult {
    /// Number of records found.
    pub count: usize,
    /// Array of record type bytes (1=KEY, 2=SVC, 3=RELAY).
    /// Length = count. Owned, free with this struct.
    pub record_types: *mut u8,
    /// Array of C string pointers for record names.
    /// Length = count. Each string owned, free with this struct.
    pub record_names: *mut *mut c_char,
    /// Array of pointers to raw CBOR data for each record.
    /// Length = count. Each buffer owned, free with this struct.
    pub record_data: *mut *mut u8,
    /// Array of data lengths for each record's CBOR data.
    /// Length = count.
    pub record_data_lens: *mut usize,
    /// Error message (null if success). Owned, free with this struct.
    pub error: *mut c_char,
}

/// Result of relay-specific NS resolution.
/// Owned by the caller; free with `ztlp_relay_list_free`.
#[repr(C)]
pub struct ZtlpRelayList {
    /// Number of relays found.
    pub count: usize,
    /// Array of C string pointers for relay addresses ("ip:port").
    /// Length = count. Each string owned, free with this struct.
    pub addresses: *mut *mut c_char,
    /// Array of C string pointers for relay regions.
    /// Length = count. Each string owned, free with this struct.
    pub regions: *mut *mut c_char,
    /// Array of latency values (milliseconds).
    /// Length = count.
    pub latency_ms: *mut u32,
    /// Array of load percentages (0-100).
    /// Length = count.
    pub load_pct: *mut u8,
    /// Array of active connection counts.
    /// Length = count.
    pub active_connections: *mut u32,
    /// Array of health states (0=Healthy, 1=Degraded, 2=Dead, 3=Deprioritized).
    /// Length = count.
    pub health: *mut u8,
    /// Error message (null if success). Owned, free with this struct.
    pub error: *mut c_char,
}

/// Perform a sync NS resolution query.
///
/// Sends a single UDP query to the NS server and returns parsed records.
/// Uses `std::net::UdpSocket` — no tokio runtime needed.
/// Safe to call from the iOS Network Extension.
///
/// # Parameters
/// - `ns_server`: NS server address (e.g., "34.217.62.46:23096")
/// - `name`: ZTLP name to resolve (e.g., "beta.techrockstars")
/// - `record_type`: Record type (1=KEY, 2=SVC, 3=RELAY)
/// - `timeout_ms`: Query timeout in ms (0 = default 5000ms)
///
/// # Returns
/// Pointer to `ZtlpNsResult` on success (may have 0 records if not found).
/// NULL only on catastrophic failure (invalid args, socket creation failure).
/// Check `result->error` for partial failures.
///
/// Caller owns the result; free with `ztlp_ns_result_free`.
#[no_mangle]
pub extern "C" fn ztlp_ns_resolve_sync(
    ns_server: *const c_char,
    name: *const c_char,
    record_type: u8,
    timeout_ms: u32,
) -> *mut ZtlpNsResult {
    // Validate arguments
    if ns_server.is_null() || name.is_null() {
        set_last_error("ns_server or name is null");
        return std::ptr::null_mut();
    }

    let ns_addr_str = match unsafe { CStr::from_ptr(ns_server) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => {
            set_last_error("invalid UTF-8 in ns_server");
            return make_ns_result_error("invalid UTF-8 in ns_server");
        }
    };

    let name_str = match unsafe { CStr::from_ptr(name) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => {
            set_last_error("invalid UTF-8 in name");
            return make_ns_result_error("invalid UTF-8 in name");
        }
    };

    let timeout = if timeout_ms == 0 {
        NS_SYNC_DEFAULT_TIMEOUT_MS
    } else {
        timeout_ms
    };

    match do_ns_resolve_sync(&ns_addr_str, &name_str, record_type, timeout) {
        Ok(records) => make_ns_result_records(records),
        Err(e) => {
            set_last_error(&e);
            make_ns_result_error(&e)
        }
    }
}

/// Internal implementation of sync NS resolution.
fn do_ns_resolve_sync(
    ns_server: &str,
    name: &str,
    record_type: u8,
    timeout_ms: u32,
) -> Result<Vec<crate::ns_cbor::NsRecordPayload>, String> {
    let ns_addr: SocketAddr = ns_server
        .parse()
        .map_err(|e| format!("invalid NS server address '{}': {}", ns_server, e))?;

    let socket = std::net::UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("failed to bind UDP socket: {}", e))?;

    socket
        .set_read_timeout(Some(Duration::from_millis(timeout_ms as u64)))
        .map_err(|e| format!("failed to set socket timeout: {}", e))?;

    // Build query: [0x01] [name_len: u16 BE] [name: UTF-8] [record_type: u8]
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() as u16;
    let mut query = Vec::with_capacity(4 + name_bytes.len());
    query.push(0x01); // query opcode
    query.extend_from_slice(&name_len.to_be_bytes());
    query.extend_from_slice(name_bytes);
    query.push(record_type);

    socket
        .send_to(&query, ns_addr)
        .map_err(|e| format!("NS query send failed: {}", e))?;

    diag_log!(
        "[ZTLP] ns_resolve_sync: sent query name={} type={} to {}",
        name,
        record_type,
        ns_addr
    );

    // Read response(s) — NS may send one record per response.
    // Read up to a deadline to collect multiple records if available.
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let mut all_records = Vec::new();
    let mut buf = [0u8; NS_SYNC_MAX_RESPONSE_SIZE];

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }

        // Set remaining time as read timeout
        let timeout_remaining = std::cmp::max(Duration::from_millis(50), remaining);
        socket.set_read_timeout(Some(timeout_remaining)).ok();

        match socket.recv_from(&mut buf) {
            // SEC-193: only accept responses FROM the selected NS endpoint.
            // A reply injected by an unrelated sender must not replace the
            // lookup result (the caller trusts the returned records to
            // supply service/relay destinations).
            Ok((len, from)) if from == ns_addr => {
                let data = &buf[..len];
                if let Some(record) = crate::ns_cbor::parse_ns_record(data) {
                    // SEC-193: the record's name and type must match the
                    // pending query — a structurally valid record for a
                    // DIFFERENT name/type is not an answer to this lookup.
                    if record.status == crate::ns_cbor::NsResponseStatus::Found
                        && (record.name != name || record.record_type != record_type)
                    {
                        continue;
                    }
                    match record.status {
                        crate::ns_cbor::NsResponseStatus::Found => {
                            all_records.push(record);
                        }
                        crate::ns_cbor::NsResponseStatus::NotFound => {
                            // NOT_FOUND — no records exist for this name
                            break;
                        }
                        crate::ns_cbor::NsResponseStatus::Revoked => {
                            // REVOKED — record was explicitly revoked
                            break;
                        }
                    }
                }
                // If parse fails, skip and keep reading
            }
            Ok((_len, from)) => {
                // Unrelated sender: ignore, keep waiting within the deadline.
                diag_log!(
                    "[ZTLP] ns_resolve_sync: dropping reply from unrelated sender {} (expected {})",
                    from,
                    ns_addr
                );
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                {
                    // Timeout — done waiting for responses
                    break;
                }
                // Real socket error
                return Err(format!("NS query recv failed: {}", e));
            }
        }

        // If we've collected at least one record and this is a simple query
        // (not a multi-record response), break after first response.
        // For now, the NS server sends one record per query, so break after
        // first successful parse.
        if !all_records.is_empty() {
            break;
        }
    }

    if all_records.is_empty() && Instant::now() >= deadline {
        return Err(format!(
            "NS query timed out after {}ms (server: {}, name: {})",
            timeout_ms, ns_server, name
        ));
    }

    Ok(all_records)
}

/// Build a ZtlpNsResult with parsed records.
fn make_ns_result_records(records: Vec<crate::ns_cbor::NsRecordPayload>) -> *mut ZtlpNsResult {
    let count = records.len();
    if count == 0 {
        return make_ns_result_empty();
    }

    let mut record_types = Vec::with_capacity(count);
    let mut record_names = Vec::with_capacity(count);
    let mut record_data = Vec::with_capacity(count);
    let mut record_data_lens = Vec::with_capacity(count);

    for rec in &records {
        record_types.push(rec.record_type);

        let name_cstr =
            CString::new(rec.name.as_str()).unwrap_or_else(|_| CString::new("").unwrap());
        record_names.push(name_cstr.into_raw());

        let mut data = rec.data.clone();
        let data_len = data.len();
        let data_ptr = data.as_mut_ptr();
        std::mem::forget(data); // transfer ownership
        record_data.push(data_ptr);
        record_data_lens.push(data_len);
    }

    let types_ptr = record_types.leak().as_mut_ptr();
    let names_ptr = record_names.leak().as_mut_ptr();
    let data_ptr = record_data.leak().as_mut_ptr();
    let lens_ptr = record_data_lens.leak().as_mut_ptr();

    Box::into_raw(Box::new(ZtlpNsResult {
        count,
        record_types: types_ptr,
        record_names: names_ptr,
        record_data: data_ptr,
        record_data_lens: lens_ptr,
        error: std::ptr::null_mut(),
    }))
}

/// Build an empty ZtlpNsResult (0 records, no error).
fn make_ns_result_empty() -> *mut ZtlpNsResult {
    Box::into_raw(Box::new(ZtlpNsResult {
        count: 0,
        record_types: std::ptr::null_mut(),
        record_names: std::ptr::null_mut(),
        record_data: std::ptr::null_mut(),
        record_data_lens: std::ptr::null_mut(),
        error: std::ptr::null_mut(),
    }))
}

/// Build a ZtlpNsResult with an error message.
fn make_ns_result_error(msg: &str) -> *mut ZtlpNsResult {
    let error_cstr = CString::new(msg).unwrap_or_else(|_| CString::new("unknown error").unwrap());
    Box::into_raw(Box::new(ZtlpNsResult {
        count: 0,
        record_types: std::ptr::null_mut(),
        record_names: std::ptr::null_mut(),
        record_data: std::ptr::null_mut(),
        record_data_lens: std::ptr::null_mut(),
        error: error_cstr.into_raw(),
    }))
}

/// Free a ZtlpNsResult returned by `ztlp_ns_resolve_sync`.
#[no_mangle]
pub extern "C" fn ztlp_ns_result_free(result: *mut ZtlpNsResult) {
    if result.is_null() {
        return;
    }
    let r = unsafe { Box::from_raw(result) };
    if r.count > 0 {
        // Free record name strings
        if !r.record_names.is_null() {
            let names = unsafe { std::slice::from_raw_parts_mut(r.record_names, r.count) };
            for ptr in names.iter() {
                if !ptr.is_null() {
                    let _ = unsafe { CString::from_raw(*ptr) };
                }
            }
            unsafe { Vec::from_raw_parts(r.record_names, r.count, r.count) };
        }
        // Free record data buffers
        if !r.record_data.is_null() && !r.record_data_lens.is_null() {
            let data_ptrs = unsafe { std::slice::from_raw_parts_mut(r.record_data, r.count) };
            let lens = unsafe { std::slice::from_raw_parts(r.record_data_lens, r.count) };
            for (i, &ptr) in data_ptrs.iter().enumerate() {
                if !ptr.is_null() && lens[i] > 0 {
                    unsafe { Vec::from_raw_parts(ptr, lens[i], lens[i]) };
                }
            }
            unsafe { Vec::from_raw_parts(r.record_data, r.count, r.count) };
            unsafe { Vec::from_raw_parts(r.record_data_lens, r.count, r.count) };
        }
        // Free record types array
        if !r.record_types.is_null() {
            unsafe { Vec::from_raw_parts(r.record_types, r.count, r.count) };
        }
    }
    // Free error string
    if !r.error.is_null() {
        let _ = unsafe { CString::from_raw(r.error) };
    }
}

/// Get the address string from the first SVC record in an NS result.
///
/// Convenience function for the common case of resolving a service name
/// and getting its "ip:port" address. Returns null if no SVC record found
/// or if the CBOR data doesn't contain an "address" field.
///
/// Caller must free the returned string with `ztlp_string_free`.
#[no_mangle]
pub extern "C" fn ztlp_ns_result_get_address(result: *const ZtlpNsResult) -> *mut c_char {
    if result.is_null() {
        return std::ptr::null_mut();
    }
    let r = unsafe { &*result };

    if r.count == 0 || r.record_data.is_null() || r.record_data_lens.is_null() {
        return std::ptr::null_mut();
    }

    let data_ptrs = unsafe { std::slice::from_raw_parts(r.record_data, r.count) };
    let lens = unsafe { std::slice::from_raw_parts(r.record_data_lens, r.count) };
    let types = unsafe { std::slice::from_raw_parts(r.record_types, r.count) };

    for (i, &type_byte) in types.iter().enumerate() {
        if type_byte == 0x02 {
            // SVC record — extract "address" from CBOR
            if !data_ptrs[i].is_null() && lens[i] > 0 {
                let data = unsafe { std::slice::from_raw_parts(data_ptrs[i], lens[i]) };
                if let Some(addr) = crate::ns_cbor::cbor_extract_string(data, "address") {
                    return CString::new(addr)
                        .unwrap_or_else(|_| CString::new("").unwrap())
                        .into_raw();
                }
            }
        }
    }

    std::ptr::null_mut()
}

/// Resolve relays from NS and return parsed relay info.
///
/// Convenience wrapper that:
/// 1. Calls `ztlp_ns_resolve_sync` with record_type=3 (RELAY)
/// 2. Parses CBOR data from each record into typed relay info
/// 3. Returns `ZtlpRelayList` ready for `RelayPool.update_from_ns()`
///
/// # Expected CBOR format for RELAY records
/// Each relay's CBOR data is a map with keys:
/// - "address": string "ip:port"
/// - "region": string (e.g., "us-west-2")
/// - "latency_ms": string or uint (milliseconds)
/// - "load_pct": string or uint (0-100)
/// - "active_connections": string or uint
/// - "health": string ("healthy", "degraded", "dead")
///
/// # Parameters
/// - `ns_server`: NS server address
/// - `name`: Zone or service name (e.g., "techrockstars")
/// - `timeout_ms`: Query timeout (0 = default 5000ms)
///
/// Caller owns the result; free with `ztlp_relay_list_free`.
#[no_mangle]
pub extern "C" fn ztlp_ns_resolve_relays_sync(
    ns_server: *const c_char,
    name: *const c_char,
    timeout_ms: u32,
) -> *mut ZtlpRelayList {
    // Query NS for RELAY records (type 3)
    let ns_result = ztlp_ns_resolve_sync(ns_server, name, 0x03, timeout_ms);

    if ns_result.is_null() {
        return make_relay_list_error("NS resolution returned null");
    }

    let r = unsafe { &*ns_result };

    // Check for error
    if !r.error.is_null() {
        let err_cstr = unsafe { CStr::from_ptr(r.error) };
        let err_msg = err_cstr.to_string_lossy().to_string();
        ztlp_ns_result_free(ns_result as *mut ZtlpNsResult);
        return make_relay_list_error(&err_msg);
    }

    if r.count == 0 {
        ztlp_ns_result_free(ns_result as *mut ZtlpNsResult);
        return make_relay_list_empty();
    }

    // Parse CBOR data for each record into relay info
    let data_ptrs = unsafe { std::slice::from_raw_parts(r.record_data, r.count) };
    let lens = unsafe { std::slice::from_raw_parts(r.record_data_lens, r.count) };

    let mut addresses = Vec::new();
    let mut regions = Vec::new();
    let mut latency_ms = Vec::new();
    let mut load_pct = Vec::new();
    let mut active_connections = Vec::new();
    let mut health = Vec::new();

    for i in 0..r.count {
        if data_ptrs[i].is_null() || lens[i] == 0 {
            continue;
        }
        let data = unsafe { std::slice::from_raw_parts(data_ptrs[i], lens[i]) };

        // Extract fields from CBOR
        let addr_str = match crate::ns_cbor::cbor_extract_string(data, "address") {
            Some(s) => s,
            None => continue, // Skip records without address
        };
        let region_str = crate::ns_cbor::cbor_extract_string(data, "region")
            .unwrap_or_else(|| "unknown".to_string());
        let lat = crate::ns_cbor::cbor_extract_uint(data, "latency_ms")
            .or_else(|| {
                // Try parsing from string
                crate::ns_cbor::cbor_extract_string(data, "latency_ms")
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(999) as u32;
        let load = crate::ns_cbor::cbor_extract_uint(data, "load_pct")
            .or_else(|| {
                crate::ns_cbor::cbor_extract_string(data, "load_pct")
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(0) as u8;
        let conns = crate::ns_cbor::cbor_extract_uint(data, "active_connections")
            .or_else(|| {
                crate::ns_cbor::cbor_extract_string(data, "active_connections")
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(0) as u32;
        let health_byte = match crate::ns_cbor::cbor_extract_string(data, "health").as_deref() {
            Some("healthy") => 0u8,
            Some("degraded") => 1u8,
            Some("dead") => 2u8,
            Some("deprioritized") => 3u8,
            _ => 0u8, // Default to healthy
        };

        let addr_cstr = CString::new(addr_str).unwrap_or_else(|_| CString::new("").unwrap());
        addresses.push(addr_cstr.into_raw());
        let region_cstr =
            CString::new(region_str).unwrap_or_else(|_| CString::new("unknown").unwrap());
        regions.push(region_cstr.into_raw());
        latency_ms.push(lat);
        load_pct.push(load);
        active_connections.push(conns);
        health.push(health_byte);
    }

    ztlp_ns_result_free(ns_result as *mut ZtlpNsResult);

    let count = addresses.len();
    if count == 0 {
        return make_relay_list_empty();
    }

    let addrs_ptr = addresses.leak().as_mut_ptr();
    let regions_ptr = regions.leak().as_mut_ptr();
    let lat_ptr = latency_ms.leak().as_mut_ptr();
    let load_ptr = load_pct.leak().as_mut_ptr();
    let conns_ptr = active_connections.leak().as_mut_ptr();
    let health_ptr = health.leak().as_mut_ptr();

    Box::into_raw(Box::new(ZtlpRelayList {
        count,
        addresses: addrs_ptr,
        regions: regions_ptr,
        latency_ms: lat_ptr,
        load_pct: load_ptr,
        active_connections: conns_ptr,
        health: health_ptr,
        error: std::ptr::null_mut(),
    }))
}

/// Build an empty ZtlpRelayList (0 relays, no error).
fn make_relay_list_empty() -> *mut ZtlpRelayList {
    Box::into_raw(Box::new(ZtlpRelayList {
        count: 0,
        addresses: std::ptr::null_mut(),
        regions: std::ptr::null_mut(),
        latency_ms: std::ptr::null_mut(),
        load_pct: std::ptr::null_mut(),
        active_connections: std::ptr::null_mut(),
        health: std::ptr::null_mut(),
        error: std::ptr::null_mut(),
    }))
}

/// Build a ZtlpRelayList with an error message.
fn make_relay_list_error(msg: &str) -> *mut ZtlpRelayList {
    let error_cstr = CString::new(msg).unwrap_or_else(|_| CString::new("unknown error").unwrap());
    Box::into_raw(Box::new(ZtlpRelayList {
        count: 0,
        addresses: std::ptr::null_mut(),
        regions: std::ptr::null_mut(),
        latency_ms: std::ptr::null_mut(),
        load_pct: std::ptr::null_mut(),
        active_connections: std::ptr::null_mut(),
        health: std::ptr::null_mut(),
        error: error_cstr.into_raw(),
    }))
}

/// Free a ZtlpRelayList returned by `ztlp_ns_resolve_relays_sync`.
#[no_mangle]
pub extern "C" fn ztlp_relay_list_free(list: *mut ZtlpRelayList) {
    if list.is_null() {
        return;
    }
    let l = unsafe { Box::from_raw(list) };
    if l.count > 0 {
        // Free address strings
        if !l.addresses.is_null() {
            let addrs = unsafe { std::slice::from_raw_parts_mut(l.addresses, l.count) };
            for ptr in addrs.iter() {
                if !ptr.is_null() {
                    let _ = unsafe { CString::from_raw(*ptr) };
                }
            }
            unsafe { Vec::from_raw_parts(l.addresses, l.count, l.count) };
        }
        // Free region strings
        if !l.regions.is_null() {
            let regions = unsafe { std::slice::from_raw_parts_mut(l.regions, l.count) };
            for ptr in regions.iter() {
                if !ptr.is_null() {
                    let _ = unsafe { CString::from_raw(*ptr) };
                }
            }
            unsafe { Vec::from_raw_parts(l.regions, l.count, l.count) };
        }
        // Free numeric arrays
        if !l.latency_ms.is_null() {
            unsafe { Vec::from_raw_parts(l.latency_ms, l.count, l.count) };
        }
        if !l.load_pct.is_null() {
            unsafe { Vec::from_raw_parts(l.load_pct, l.count, l.count) };
        }
        if !l.active_connections.is_null() {
            unsafe { Vec::from_raw_parts(l.active_connections, l.count, l.count) };
        }
        if !l.health.is_null() {
            unsafe { Vec::from_raw_parts(l.health, l.count, l.count) };
        }
    }
    // Free error string
    if !l.error.is_null() {
        let _ = unsafe { CString::from_raw(l.error) };
    }
}

// ── RelayPool FFI ──────────────────────────────────────────────────────────
//
// The NE code path: ztlp_ns_resolve_relays_sync() → ZtlpRelayList
// → ztlp_relay_pool_update_from_ns() → ztlp_relay_pool_select()
// → connect to best relay. All testable on Linux, no tokio, no Xcode.

/// Opaque handle to a RelayPool.
/// Created by `ztlp_relay_pool_new`, freed by `ztlp_relay_pool_free`.
#[repr(C)]
pub struct ZtlpRelayPool {
    _private: [u8; 0], // opaque — actual RelayPool is Boxed behind the pointer
}

/// Create a new RelayPool with default configuration.
///
/// # Parameters
/// - `gateway_region`: Region string for relay selection tiebreak (e.g., "us-west-2").
///   Can be null or empty string to skip region preference.
///
/// # Returns
/// Pointer to a new ZtlpRelayPool. Caller owns it; free with `ztlp_relay_pool_free`.
/// Returns NULL on allocation failure.
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_new(gateway_region: *const c_char) -> *mut ZtlpRelayPool {
    let region = if gateway_region.is_null() {
        String::new()
    } else {
        match unsafe { CStr::from_ptr(gateway_region) }.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => String::new(),
        }
    };

    let config = crate::relay_pool::RelayPoolConfig {
        gateway_region: region,
        ..Default::default()
    };

    let pool = crate::relay_pool::RelayPool::new(config);
    let boxed = Box::new(pool);
    let raw = Box::into_raw(boxed);
    raw as *mut ZtlpRelayPool
}

/// Update the relay pool with NS-discovered relay data.
///
/// Converts a `ZtlpRelayList` (from `ztlp_ns_resolve_relays_sync`) into
/// `RelayInfo` structs and calls `RelayPool::update_from_ns_rich()`.
/// This preserves the health state of existing relays while adding new ones
/// and removing relays no longer in the NS response.
///
/// # Parameters
/// - `pool`: Pointer returned by `ztlp_relay_pool_new`. Must not be null.
/// - `relay_list`: Pointer returned by `ztlp_ns_resolve_relays_sync`. Can be null (no-op).
///
/// # Returns
/// 0 on success, -1 on error (null pool).
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_update_from_ns(
    pool: *mut ZtlpRelayPool,
    relay_list: *const ZtlpRelayList,
) -> i32 {
    if pool.is_null() {
        return -1;
    }

    let pool_ref = unsafe { &mut *(pool as *mut crate::relay_pool::RelayPool) };

    if relay_list.is_null() {
        return 0; // no-op, not an error
    }

    let list = unsafe { &*relay_list };

    // Check for error in the relay list
    if !list.error.is_null() {
        return 0; // NS query failed — don't update the pool, keep existing relays
    }

    if list.count == 0 {
        return 0; // no relays found — don't clear the pool
    }

    // Build RelayInfo vec from the parallel arrays
    let mut infos = Vec::with_capacity(list.count);

    let addrs = if list.addresses.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(list.addresses, list.count) }
    };
    let regions = if list.regions.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(list.regions, list.count) }
    };
    let latencies = if list.latency_ms.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(list.latency_ms, list.count) }
    };
    let loads = if list.load_pct.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(list.load_pct, list.count) }
    };
    let conns = if list.active_connections.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(list.active_connections, list.count) }
    };
    let healths = if list.health.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(list.health, list.count) }
    };

    for i in 0..list.count {
        let addr_str = if i < addrs.len() && !addrs[i].is_null() {
            match unsafe { CStr::from_ptr(addrs[i]) }.to_str() {
                Ok(s) => s.to_string(),
                Err(_) => continue,
            }
        } else {
            continue;
        };

        let addr: SocketAddr = match addr_str.parse() {
            Ok(a) => a,
            Err(_) => continue,
        };

        let region = if i < regions.len() && !regions[i].is_null() {
            match unsafe { CStr::from_ptr(regions[i]) }.to_str() {
                Ok(s) => s.to_string(),
                Err(_) => "unknown".to_string(),
            }
        } else {
            "unknown".to_string()
        };

        let latency = if i < latencies.len() {
            latencies[i]
        } else {
            999
        };
        let load = if i < loads.len() { loads[i] } else { 0 };
        let active_conns = if i < conns.len() { conns[i] } else { 0 };

        let health = if i < healths.len() {
            match healths[i] {
                0 => crate::relay_pool::RelayHealth::Healthy,
                1 => crate::relay_pool::RelayHealth::Degraded,
                2 => crate::relay_pool::RelayHealth::Dead,
                3 => crate::relay_pool::RelayHealth::Deprioritized,
                _ => crate::relay_pool::RelayHealth::Healthy,
            }
        } else {
            crate::relay_pool::RelayHealth::Healthy
        };

        infos.push(crate::relay_pool::RelayInfo {
            addr,
            region,
            latency_ms: latency,
            load_pct: load,
            active_connections: active_conns,
            health,
        });
    }

    if !infos.is_empty() {
        pool_ref.update_from_ns_rich(infos);
    }

    0
}

/// Select the best available relay from the pool.
///
/// Uses the relay pool's ranking algorithm (latency, load, region preference,
/// health state, backoff) to pick the optimal relay.
///
/// # Parameters
/// - `pool`: Pointer returned by `ztlp_relay_pool_new`. Must not be null.
///
/// # Returns
/// C string with the best relay address (e.g., "34.219.64.205:443").
/// Returns NULL if pool is null or no relay is available.
/// Caller must free the returned string with `ztlp_string_free`.
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_select(pool: *mut ZtlpRelayPool) -> *mut c_char {
    if pool.is_null() {
        return std::ptr::null_mut();
    }

    let pool_ref = unsafe { &*(pool as *const crate::relay_pool::RelayPool) };

    match pool_ref.select_best(&pool_ref.config().gateway_region) {
        Some(addr) => {
            let addr_str = addr.to_string();
            CString::new(addr_str)
                .unwrap_or_else(|_| CString::new("").unwrap())
                .into_raw()
        }
        None => std::ptr::null_mut(),
    }
}

/// Get the number of healthy relays in the pool.
///
/// Useful for diagnostics — shows how many relays are available for selection.
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_healthy_count(pool: *const ZtlpRelayPool) -> usize {
    if pool.is_null() {
        return 0;
    }
    let pool_ref = unsafe { &*(pool as *const crate::relay_pool::RelayPool) };
    pool_ref.healthy_count()
}

/// Get the total number of relays in the pool (including unhealthy).
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_total_count(pool: *const ZtlpRelayPool) -> usize {
    if pool.is_null() {
        return 0;
    }
    let pool_ref = unsafe { &*(pool as *const crate::relay_pool::RelayPool) };
    pool_ref.total_count()
}

/// Report a successful connection to a relay.
///
/// Updates the relay's latency and resets its failure counter.
/// Call this after a successful handshake or data transfer.
///
/// # Parameters
/// - `pool`: Pointer returned by `ztlp_relay_pool_new`. Must not be null.
/// - `addr`: Relay address string (e.g., "34.219.64.205:443").
/// - `latency_ms`: Measured round-trip latency in milliseconds.
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_report_success(
    pool: *mut ZtlpRelayPool,
    addr: *const c_char,
    latency_ms: u32,
) {
    if pool.is_null() || addr.is_null() {
        return;
    }

    let pool_ref = unsafe { &mut *(pool as *mut crate::relay_pool::RelayPool) };

    let addr_str = match unsafe { CStr::from_ptr(addr) }.to_str() {
        Ok(s) => s,
        Err(_) => return,
    };

    let socket_addr: SocketAddr = match addr_str.parse() {
        Ok(a) => a,
        Err(_) => return,
    };

    pool_ref.record_probe_success(socket_addr, Duration::from_millis(latency_ms as u64));
}

/// Report a failed connection to a relay.
///
/// Increments the relay's failure counter and may trigger deprioritization
/// or backoff. Call this after a failed handshake or timeout.
///
/// # Parameters
/// - `pool`: Pointer returned by `ztlp_relay_pool_new`. Must not be null.
/// - `addr`: Relay address string (e.g., "34.219.64.205:443").
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_report_failure(pool: *mut ZtlpRelayPool, addr: *const c_char) {
    if pool.is_null() || addr.is_null() {
        return;
    }

    let pool_ref = unsafe { &mut *(pool as *mut crate::relay_pool::RelayPool) };

    let addr_str = match unsafe { CStr::from_ptr(addr) }.to_str() {
        Ok(s) => s,
        Err(_) => return,
    };

    let socket_addr: SocketAddr = match addr_str.parse() {
        Ok(a) => a,
        Err(_) => return,
    };

    pool_ref.record_probe_failure(socket_addr);
}

/// Check if the pool needs an NS refresh.
///
/// Returns true if the pool's relay data is stale and should be refreshed
/// by calling `ztlp_ns_resolve_relays_sync` + `ztlp_relay_pool_update_from_ns`.
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_needs_refresh(pool: *const ZtlpRelayPool) -> bool {
    if pool.is_null() {
        return false;
    }
    let pool_ref = unsafe { &*(pool as *const crate::relay_pool::RelayPool) };
    pool_ref.needs_ns_refresh()
}

/// Free a ZtlpRelayPool returned by `ztlp_relay_pool_new`.
#[no_mangle]
pub extern "C" fn ztlp_relay_pool_free(pool: *mut ZtlpRelayPool) {
    if pool.is_null() {
        return;
    }
    let _ = unsafe { Box::from_raw(pool as *mut crate::relay_pool::RelayPool) };
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn test_result_codes_are_distinct() {
        let codes = [
            ZtlpResult::Ok as i32,
            ZtlpResult::InvalidArgument as i32,
            ZtlpResult::IdentityError as i32,
            ZtlpResult::HandshakeError as i32,
            ZtlpResult::ConnectionError as i32,
            ZtlpResult::Timeout as i32,
            ZtlpResult::SessionNotFound as i32,
            ZtlpResult::EncryptionError as i32,
            ZtlpResult::NatError as i32,
            ZtlpResult::AlreadyConnected as i32,
            ZtlpResult::NotConnected as i32,
            ZtlpResult::Rejected as i32,
            ZtlpResult::InternalError as i32,
        ];
        for i in 0..codes.len() {
            for j in (i + 1)..codes.len() {
                assert_ne!(
                    codes[i], codes[j],
                    "result codes at index {i} and {j} must differ"
                );
            }
        }
    }

    #[test]
    fn test_result_ok_is_zero() {
        assert_eq!(ZtlpResult::Ok as i32, 0);
    }

    #[test]
    fn test_result_errors_are_negative() {
        assert!((ZtlpResult::InvalidArgument as i32) < 0);
        assert!((ZtlpResult::IdentityError as i32) < 0);
        assert!((ZtlpResult::InternalError as i32) < 0);
        assert!((ZtlpResult::Rejected as i32) < 0);
    }

    #[test]
    fn test_version_returns_valid_string() {
        let ptr = ztlp_version();
        assert!(!ptr.is_null());
        let version = unsafe { CStr::from_ptr(ptr) };
        let version_str = version.to_str().expect("version should be valid UTF-8");
        assert_eq!(version_str, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn test_last_error_initially_null() {
        LAST_ERROR.with(|cell| {
            *cell.borrow_mut() = None;
        });
        let ptr = ztlp_last_error();
        assert!(ptr.is_null());
    }

    #[test]
    fn test_last_error_after_set() {
        set_last_error("test error message");
        let ptr = ztlp_last_error();
        assert!(!ptr.is_null());
        let err = unsafe { CStr::from_ptr(ptr) };
        assert_eq!(err.to_str().unwrap(), "test error message");
    }

    #[test]
    fn test_last_error_overwritten() {
        set_last_error("first error");
        set_last_error("second error");
        let ptr = ztlp_last_error();
        let err = unsafe { CStr::from_ptr(ptr) };
        assert_eq!(err.to_str().unwrap(), "second error");
    }

    #[test]
    fn test_init_shutdown() {
        let result = ztlp_init();
        assert_eq!(result, 0);
        ztlp_shutdown();
    }

    #[test]
    fn test_init_idempotent() {
        assert_eq!(ztlp_init(), 0);
        assert_eq!(ztlp_init(), 0);
        ztlp_shutdown();
    }

    #[test]
    fn test_identity_generate_and_free() {
        let identity = ztlp_identity_generate();
        assert!(!identity.is_null());
        ztlp_identity_free(identity);
    }

    #[test]
    fn test_identity_free_null_is_noop() {
        ztlp_identity_free(std::ptr::null_mut());
    }

    #[test]
    fn test_identity_generate_node_id() {
        let identity = ztlp_identity_generate();
        assert!(!identity.is_null());
        let node_id_ptr = ztlp_identity_node_id(identity);
        assert!(!node_id_ptr.is_null());
        let node_id = unsafe { CStr::from_ptr(node_id_ptr) };
        let node_id_str = node_id.to_str().unwrap();
        assert_eq!(node_id_str.len(), 32);
        assert!(node_id_str.chars().all(|c| c.is_ascii_hexdigit()));
        ztlp_identity_free(identity);
    }

    #[test]
    fn test_identity_generate_public_key() {
        let identity = ztlp_identity_generate();
        assert!(!identity.is_null());
        let pubkey_ptr = ztlp_identity_public_key(identity);
        assert!(!pubkey_ptr.is_null());
        let pubkey = unsafe { CStr::from_ptr(pubkey_ptr) };
        let pubkey_str = pubkey.to_str().unwrap();
        assert_eq!(pubkey_str.len(), 64);
        ztlp_identity_free(identity);
    }

    #[test]
    fn test_identity_node_id_null_handle() {
        let ptr = ztlp_identity_node_id(std::ptr::null());
        assert!(ptr.is_null());
    }

    #[test]
    fn test_identity_public_key_null_handle() {
        let ptr = ztlp_identity_public_key(std::ptr::null());
        assert!(ptr.is_null());
    }

    #[test]
    fn test_identity_save_and_load() {
        let identity = ztlp_identity_generate();
        assert!(!identity.is_null());
        let node_id_ptr = ztlp_identity_node_id(identity);
        let original_node_id = unsafe { CStr::from_ptr(node_id_ptr) }
            .to_str()
            .unwrap()
            .to_string();

        let tmp_dir = std::env::temp_dir();
        let tmp_path = tmp_dir.join("ztlp_ffi_test_identity.json");
        let path_str = tmp_path.to_str().unwrap();
        let path_cstr = CString::new(path_str).unwrap();

        let result = ztlp_identity_save(identity, path_cstr.as_ptr());
        assert_eq!(result, 0, "save should succeed");
        ztlp_identity_free(identity);

        let loaded = ztlp_identity_from_file(path_cstr.as_ptr());
        assert!(!loaded.is_null(), "load should succeed");
        let loaded_node_id_ptr = ztlp_identity_node_id(loaded);
        let loaded_node_id = unsafe { CStr::from_ptr(loaded_node_id_ptr) }
            .to_str()
            .unwrap();
        assert_eq!(loaded_node_id, original_node_id);
        ztlp_identity_free(loaded);
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_identity_from_file_null_path() {
        let ptr = ztlp_identity_from_file(std::ptr::null());
        assert!(ptr.is_null());
    }

    #[test]
    fn test_identity_from_file_nonexistent() {
        let path = CString::new("/nonexistent/path/to/identity.json").unwrap();
        let ptr = ztlp_identity_from_file(path.as_ptr());
        assert!(ptr.is_null());
        let err = ztlp_last_error();
        assert!(!err.is_null());
    }

    #[test]
    fn test_identity_from_hardware() {
        let ptr = ztlp_identity_from_hardware(1);
        assert!(!ptr.is_null());
        ztlp_identity_free(ptr);
    }

    #[test]
    fn test_identity_from_hardware_invalid() {
        let ptr = ztlp_identity_from_hardware(99);
        assert!(ptr.is_null());
    }

    #[test]
    fn test_identity_save_hardware_fails() {
        let ptr = ztlp_identity_from_hardware(1);
        assert!(!ptr.is_null());
        let path = CString::new("/tmp/ztlp_hw_test.json").unwrap();
        let result = ztlp_identity_save(ptr, path.as_ptr());
        assert_eq!(result, ZtlpResult::IdentityError as i32);
        ztlp_identity_free(ptr);
    }

    #[test]
    fn test_client_new_and_free() {
        let identity = ztlp_identity_generate();
        assert!(!identity.is_null());
        let client = ztlp_client_new(identity);
        assert!(!client.is_null());
        ztlp_client_free(client);
    }

    #[test]
    fn test_client_new_null_identity() {
        let ptr = ztlp_client_new(std::ptr::null_mut());
        assert!(ptr.is_null());
    }

    #[test]
    fn test_client_free_null_is_noop() {
        ztlp_client_free(std::ptr::null_mut());
    }

    #[test]
    fn test_config_new_and_free() {
        let config = ztlp_config_new();
        assert!(!config.is_null());
        ztlp_config_free(config);
    }

    #[test]
    fn test_config_free_null_is_noop() {
        ztlp_config_free(std::ptr::null_mut());
    }

    #[test]
    fn test_config_set_relay() {
        let config = ztlp_config_new();
        let addr = CString::new("relay.example.com:4433").unwrap();
        let result = ztlp_config_set_relay(config, addr.as_ptr());
        assert_eq!(result, 0);
        ztlp_config_free(config);
    }

    #[test]
    fn test_config_set_relay_null() {
        let result = ztlp_config_set_relay(std::ptr::null_mut(), std::ptr::null());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_config_set_stun() {
        let config = ztlp_config_new();
        let addr = CString::new("stun.l.google.com:19302").unwrap();
        let result = ztlp_config_set_stun_server(config, addr.as_ptr());
        assert_eq!(result, 0);
        ztlp_config_free(config);
    }

    #[test]
    fn test_config_set_nat_assist() {
        let config = ztlp_config_new();
        assert_eq!(ztlp_config_set_nat_assist(config, false), 0);
        assert_eq!(ztlp_config_set_nat_assist(config, true), 0);
        ztlp_config_free(config);
    }

    #[test]
    fn test_config_set_nat_assist_null() {
        let result = ztlp_config_set_nat_assist(std::ptr::null_mut(), true);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_config_set_timeout() {
        let config = ztlp_config_new();
        assert_eq!(ztlp_config_set_timeout_ms(config, 5000), 0);
        assert_eq!(ztlp_config_set_timeout_ms(config, 0), 0);
        ztlp_config_free(config);
    }

    #[test]
    fn test_config_set_service() {
        let config = ztlp_config_new();
        let svc = CString::new("beta").unwrap();
        let result = ztlp_config_set_service(config, svc.as_ptr());
        assert_eq!(result, 0);
        ztlp_config_free(config);
    }

    #[test]
    #[ignore = "Nebula-pivot R1: AdvancedCongestionController is a stub; restore when R3 lands"]
    fn test_config_set_service_long_name_ok() {
        // Option C: the on-wire dst_svc_hash is now a 16-byte truncated SHA-256
        // of the canonicalized name, so long human-readable names no longer
        // overflow the wire field. Anything that previously errored at >16 bytes
        // must now succeed.
        let config = ztlp_config_new();
        let svc = CString::new("this-is-a-much-longer-dns-style.acme.ztlp").unwrap();
        let result = ztlp_config_set_service(config, svc.as_ptr());
        assert_eq!(result, ZtlpResult::Ok as i32);
        ztlp_config_free(config);
    }

    #[test]
    fn test_config_set_service_null() {
        let result = ztlp_config_set_service(std::ptr::null_mut(), std::ptr::null());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_send_not_connected() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let data = b"hello";
        let result = ztlp_send(client, data.as_ptr(), data.len());
        assert_eq!(result, ZtlpResult::NotConnected as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_send_null_client() {
        let data = b"hello";
        let result = ztlp_send(std::ptr::null_mut(), data.as_ptr(), data.len());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_send_null_data() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result = ztlp_send(client, std::ptr::null(), 10);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_send_zero_length() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let data = b"hello";
        let result = ztlp_send(client, data.as_ptr(), 0);
        assert_eq!(result, ZtlpResult::Ok as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_session_peer_node_id_null() {
        let ptr = ztlp_session_peer_node_id(std::ptr::null());
        assert!(ptr.is_null());
    }

    #[test]
    fn test_session_id_null() {
        let ptr = ztlp_session_id(std::ptr::null());
        assert!(ptr.is_null());
    }

    #[test]
    fn test_session_peer_addr_null() {
        let ptr = ztlp_session_peer_addr(std::ptr::null());
        assert!(ptr.is_null());
    }

    #[test]
    fn test_session_handle_accessors() {
        let session = ZtlpSession {
            session_id: SessionId::generate(),
            peer_node_id: NodeId::generate(),
            peer_addr: "127.0.0.1:4433".parse().unwrap(),
            session_id_str: CString::new(hex::encode(SessionId::generate().as_bytes())).unwrap(),
            peer_node_id_str: CString::new(hex::encode(NodeId::generate().as_bytes())).unwrap(),
            peer_addr_str: CString::new("127.0.0.1:4433").unwrap(),
        };
        let session_ptr = &session as *const ZtlpSession;

        let sid = ztlp_session_id(session_ptr);
        assert!(!sid.is_null());
        let sid_str = unsafe { CStr::from_ptr(sid) }.to_str().unwrap();
        assert_eq!(sid_str.len(), 24);

        let peer_id = ztlp_session_peer_node_id(session_ptr);
        assert!(!peer_id.is_null());

        let peer_addr = ztlp_session_peer_addr(session_ptr);
        assert!(!peer_addr.is_null());
        let addr_str = unsafe { CStr::from_ptr(peer_addr) }.to_str().unwrap();
        assert_eq!(addr_str, "127.0.0.1:4433");
    }

    #[test]
    fn test_tunnel_start_null_client() {
        let host = CString::new("localhost").unwrap();
        let result = ztlp_tunnel_start(
            std::ptr::null_mut(),
            8080,
            host.as_ptr(),
            80,
            dummy_connect_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_tunnel_stop_null_client() {
        let result = ztlp_tunnel_stop(std::ptr::null_mut());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_tunnel_start_not_connected() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let host = CString::new("localhost").unwrap();
        let result = ztlp_tunnel_start(
            client,
            8080,
            host.as_ptr(),
            80,
            dummy_connect_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::NotConnected as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_string_free_null_is_noop() {
        ztlp_string_free(std::ptr::null_mut());
    }

    #[test]
    fn test_string_free_valid() {
        let s = CString::new("test string").unwrap();
        let ptr = s.into_raw();
        ztlp_string_free(ptr);
    }

    #[test]
    fn test_disconnect_not_connected() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result = ztlp_disconnect(client);
        assert_eq!(result, 0); // Disconnect when not connected is a no-op
        ztlp_client_free(client);
    }

    #[test]
    fn test_disconnect_null_client() {
        let result = ztlp_disconnect(std::ptr::null_mut());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_bytes_sent_no_session() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        assert_eq!(ztlp_bytes_sent(client), 0);
        ztlp_client_free(client);
    }

    #[test]
    fn test_bytes_received_no_session() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        assert_eq!(ztlp_bytes_received(client), 0);
        ztlp_client_free(client);
    }

    #[test]
    fn test_bytes_sent_null() {
        assert_eq!(ztlp_bytes_sent(std::ptr::null()), 0);
    }

    #[test]
    fn test_bytes_received_null() {
        assert_eq!(ztlp_bytes_received(std::ptr::null()), 0);
    }

    extern "C" fn dummy_connect_callback(
        _user_data: *mut c_void,
        _result: i32,
        _addr: *const c_char,
    ) {
    }

    #[test]
    fn test_connect_null_client() {
        let target = CString::new("127.0.0.1:4433").unwrap();
        let result = ztlp_connect(
            std::ptr::null_mut(),
            target.as_ptr(),
            std::ptr::null(),
            dummy_connect_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_connect_null_target() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result = ztlp_connect(
            client,
            std::ptr::null(),
            std::ptr::null(),
            dummy_connect_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_listen_null_client() {
        let addr = CString::new("0.0.0.0:4433").unwrap();
        let result = ztlp_listen(
            std::ptr::null_mut(),
            addr.as_ptr(),
            std::ptr::null(),
            dummy_connect_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    extern "C" fn dummy_recv_callback(
        _user_data: *mut c_void,
        _data: *const u8,
        _len: usize,
        _session: *mut ZtlpSession,
    ) {
    }

    extern "C" fn dummy_disconnect_callback(
        _user_data: *mut c_void,
        _session: *mut ZtlpSession,
        _reason: i32,
    ) {
    }

    #[test]
    fn test_set_recv_callback() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result = ztlp_set_recv_callback(client, dummy_recv_callback, std::ptr::null_mut());
        assert_eq!(result, 0);
        ztlp_client_free(client);
    }

    #[test]
    fn test_set_recv_callback_null_client() {
        let result = ztlp_set_recv_callback(
            std::ptr::null_mut(),
            dummy_recv_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_set_disconnect_callback() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result =
            ztlp_set_disconnect_callback(client, dummy_disconnect_callback, std::ptr::null_mut());
        assert_eq!(result, 0);
        ztlp_client_free(client);
    }

    #[test]
    fn test_set_disconnect_callback_null_client() {
        let result = ztlp_set_disconnect_callback(
            std::ptr::null_mut(),
            dummy_disconnect_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    // ── VIP Proxy tests ────────────────────────────────────────────────

    #[test]
    fn test_vip_add_service_null_client() {
        let name = CString::new("beta").unwrap();
        let vip = CString::new("127.0.55.1").unwrap();
        let result = ztlp_vip_add_service(std::ptr::null_mut(), name.as_ptr(), vip.as_ptr(), 80);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_vip_add_service_null_name() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let vip = CString::new("127.0.55.1").unwrap();
        let result = ztlp_vip_add_service(client, std::ptr::null(), vip.as_ptr(), 80);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_vip_add_service_null_vip() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("beta").unwrap();
        let result = ztlp_vip_add_service(client, name.as_ptr(), std::ptr::null(), 80);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_vip_add_service_invalid_ip() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("beta").unwrap();
        let vip = CString::new("not_an_ip").unwrap();
        let result = ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_vip_add_service_success() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("beta").unwrap();
        let vip = CString::new("127.0.55.1").unwrap();
        let result = ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80);
        assert_eq!(result, ZtlpResult::Ok as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_vip_add_service_multiple() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("beta").unwrap();
        let vip = CString::new("127.0.55.1").unwrap();
        assert_eq!(
            ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80),
            ZtlpResult::Ok as i32
        );
        assert_eq!(
            ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 443),
            ZtlpResult::Ok as i32
        );

        let name2 = CString::new("backstage").unwrap();
        let vip2 = CString::new("127.0.55.2").unwrap();
        assert_eq!(
            ztlp_vip_add_service(client, name2.as_ptr(), vip2.as_ptr(), 80),
            ZtlpResult::Ok as i32
        );
        ztlp_client_free(client);
    }

    #[test]
    fn test_vip_start_null_client() {
        let result = ztlp_vip_start(std::ptr::null_mut());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_vip_start_not_connected() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("beta").unwrap();
        let vip = CString::new("127.0.55.1").unwrap();
        ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80);
        let result = ztlp_vip_start(client);
        assert_eq!(result, ZtlpResult::NotConnected as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_vip_start_no_services() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        // Don't add any services — should fail
        let result = ztlp_vip_start(client);
        // Not connected, so we'll get NotConnected before checking services
        assert_eq!(result, ZtlpResult::NotConnected as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_vip_stop_null_client() {
        let result = ztlp_vip_stop(std::ptr::null_mut());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_vip_stop_no_proxy() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result = ztlp_vip_stop(client);
        assert_eq!(result, ZtlpResult::Ok as i32); // No-op is fine
        ztlp_client_free(client);
    }

    // ── DNS Resolver tests ─────────────────────────────────────────────

    /// Serialize tests that actually bind sockets and exchange packets.
    /// Without this, two parallel DNS tests inside the same test binary can
    /// race on UDP bind/recv (sockets get cleaned up asynchronously by tokio)
    /// and `ztlp_dns_start` flakes with ConnectionError (-4). See:
    /// https://github.com/priceflex/ztlp/issues — perf-gate failure on main.
    static DNS_BIND_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_dns_start_null_client() {
        let addr = CString::new("127.0.55.53:15353").unwrap();
        let result = ztlp_dns_start(std::ptr::null_mut(), addr.as_ptr());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_dns_start_null_addr() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result = ztlp_dns_start(client, std::ptr::null());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_dns_start_invalid_addr() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let addr = CString::new("not_a_valid_addr").unwrap();
        let result = ztlp_dns_start(client, addr.as_ptr());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_dns_start_and_stop() {
        let _guard = DNS_BIND_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);

        // Use a high port to avoid permission issues in tests
        let addr = CString::new("127.0.0.1:15353").unwrap();
        let result = ztlp_dns_start(client, addr.as_ptr());
        assert_eq!(result, ZtlpResult::Ok as i32);

        let result = ztlp_dns_stop(client);
        assert_eq!(result, ZtlpResult::Ok as i32);
        ztlp_client_free(client);
    }

    #[test]
    fn test_dns_stop_null_client() {
        let result = ztlp_dns_stop(std::ptr::null_mut());
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
    }

    #[test]
    fn test_dns_stop_no_server() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let result = ztlp_dns_stop(client);
        assert_eq!(result, ZtlpResult::Ok as i32); // No-op is fine
        ztlp_client_free(client);
    }

    #[test]
    fn test_dns_start_twice_replaces() {
        let _guard = DNS_BIND_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);

        let addr1 = CString::new("127.0.0.1:15354").unwrap();
        let result = ztlp_dns_start(client, addr1.as_ptr());
        assert_eq!(result, ZtlpResult::Ok as i32);

        // Start again on different port — should stop first and start new
        let addr2 = CString::new("127.0.0.1:15355").unwrap();
        let result = ztlp_dns_start(client, addr2.as_ptr());
        assert_eq!(result, ZtlpResult::Ok as i32);

        ztlp_dns_stop(client);
        ztlp_client_free(client);
    }

    #[test]
    fn test_dns_resolves_registered_service() {
        let _guard = DNS_BIND_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);

        // Register a service
        let name = CString::new("beta").unwrap();
        let vip = CString::new("127.0.55.1").unwrap();
        assert_eq!(
            ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80),
            ZtlpResult::Ok as i32
        );

        // Start DNS on a high port
        let addr = CString::new("127.0.0.1:15356").unwrap();
        assert_eq!(ztlp_dns_start(client, addr.as_ptr()), ZtlpResult::Ok as i32);

        // Give the DNS server a moment to start
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Send a DNS query and check the response
        let query = build_dns_test_query(0xABCD, "beta.techrockstars.ztlp");
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind test socket");
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("set timeout");
        sock.send_to(&query, "127.0.0.1:15356").expect("send query");

        let mut resp_buf = [0u8; 512];
        let (resp_len, _) = sock.recv_from(&mut resp_buf).expect("recv response");
        let response = &resp_buf[..resp_len];

        // Check: QR flag set, ANCOUNT = 1
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_ne!(flags & 0x8000, 0, "QR flag should be set");
        let ancount = u16::from_be_bytes([response[6], response[7]]);
        assert_eq!(ancount, 1, "should have 1 answer");

        // Extract the IP from the answer (last 4 bytes of response)
        let ip_bytes = &response[resp_len - 4..resp_len];
        assert_eq!(ip_bytes, &[127, 0, 55, 1], "should resolve to 127.0.55.1");

        ztlp_dns_stop(client);
        ztlp_client_free(client);
    }

    #[test]
    fn test_dns_nxdomain_for_unknown() {
        let _guard = DNS_BIND_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);

        let addr = CString::new("127.0.0.1:15357").unwrap();
        assert_eq!(ztlp_dns_start(client, addr.as_ptr()), ZtlpResult::Ok as i32);

        std::thread::sleep(std::time::Duration::from_millis(50));

        let query = build_dns_test_query(0x1234, "unknown.ztlp");
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("set timeout");
        sock.send_to(&query, "127.0.0.1:15357").expect("send");

        let mut resp_buf = [0u8; 512];
        let (resp_len, _) = sock.recv_from(&mut resp_buf).expect("recv");
        let response = &resp_buf[..resp_len];

        // Check NXDOMAIN
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x000F, 3, "should be NXDOMAIN");

        ztlp_dns_stop(client);
        ztlp_client_free(client);
    }

    /// Build a minimal DNS query for testing.
    fn build_dns_test_query(id: u16, name: &str) -> Vec<u8> {
        let mut packet = Vec::new();
        // Header
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes()); // Standard query
        packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        // Question: encode name
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0); // Root label

        // Type A, Class IN
        packet.extend_from_slice(&1u16.to_be_bytes()); // TYPE_A
        packet.extend_from_slice(&1u16.to_be_bytes()); // CLASS_IN

        packet
    }

    #[test]
    fn test_ns_resolve_null_args() {
        let server = CString::new("127.0.0.1:23096").unwrap();
        let result = ztlp_ns_resolve(std::ptr::null(), server.as_ptr(), 0);
        assert!(result.is_null());

        let name = CString::new("beta.test.ztlp").unwrap();
        let result = ztlp_ns_resolve(name.as_ptr(), std::ptr::null(), 0);
        assert!(result.is_null());
    }

    #[test]
    fn test_ns_resolve_timeout_on_bad_server() {
        let name = CString::new("beta.test.ztlp").unwrap();
        // Use a non-routable address that will timeout
        let server = CString::new("192.0.2.1:23096").unwrap();
        let result = ztlp_ns_resolve(name.as_ptr(), server.as_ptr(), 500);
        assert!(result.is_null());
        // Should have a timeout error
        let err = ztlp_last_error();
        assert!(!err.is_null());
    }

    // ── Security audit tests ────────────────────────────────────────────

    /// SECURITY: Verify that oversized target addresses are rejected.
    /// Without this check, a malicious FFI caller could pass an extremely
    /// long string causing unbounded allocation.
    #[test]
    fn test_connect_rejects_oversized_address() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);

        // Create an address longer than MAX_FFI_ADDRESS_LEN (256 bytes)
        let long_addr = "A".repeat(300);
        let target = CString::new(long_addr).unwrap();

        extern "C" fn noop_callback(_ud: *mut c_void, _result: i32, _addr: *const c_char) {}

        let result = ztlp_connect(
            client,
            target.as_ptr(),
            std::ptr::null(),
            noop_callback,
            std::ptr::null_mut(),
        );
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);

        // Verify the error message mentions the length
        let err = ztlp_last_error();
        assert!(!err.is_null());
        let err_str = unsafe { CStr::from_ptr(err) }.to_str().unwrap();
        assert!(
            err_str.contains("too long"),
            "error should mention address is too long, got: {}",
            err_str
        );

        ztlp_client_free(client);
    }

    /// SECURITY: Verify that valid-length addresses are NOT rejected.
    /// Ensures the length check doesn't break normal operation.
    #[test]
    fn test_connect_accepts_normal_address() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);

        // A normal IPv6 address with port — well under 256 bytes
        let target = CString::new("[::1]:12345").unwrap();

        extern "C" fn noop_callback(_ud: *mut c_void, _result: i32, _addr: *const c_char) {}

        // This will fail to connect (no server), but it should NOT fail
        // with InvalidArgument — it should attempt the connection.
        let result = ztlp_connect(
            client,
            target.as_ptr(),
            std::ptr::null(),
            noop_callback,
            std::ptr::null_mut(),
        );
        // Should be Ok (async connection attempt started) or a connection error,
        // but NOT InvalidArgument
        assert_ne!(result, ZtlpResult::InvalidArgument as i32);

        ztlp_client_free(client);
    }

    /// SECURITY: Verify that non-loopback VIP addresses are rejected.
    /// This prevents the VIP proxy from being used for SSRF/port scanning.
    #[test]
    fn test_vip_add_service_rejects_non_loopback() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("evil").unwrap();

        // Try to bind to a non-loopback address
        let vip = CString::new("10.0.0.1").unwrap();
        let result = ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);

        // Verify the error message mentions loopback
        let err = ztlp_last_error();
        assert!(!err.is_null());
        let err_str = unsafe { CStr::from_ptr(err) }.to_str().unwrap();
        assert!(
            err_str.contains("loopback"),
            "error should mention loopback requirement, got: {}",
            err_str
        );

        ztlp_client_free(client);
    }

    /// SECURITY: Verify that 0.0.0.0 is rejected as a VIP address.
    #[test]
    fn test_vip_add_service_rejects_wildcard() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("evil").unwrap();
        let vip = CString::new("0.0.0.0").unwrap();
        let result = ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);
        ztlp_client_free(client);
    }

    /// SECURITY: Verify that private network addresses are rejected as VIPs.
    #[test]
    fn test_vip_add_service_rejects_private_network() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        let name = CString::new("evil").unwrap();

        // 192.168.x.x is private but NOT loopback
        let vip = CString::new("192.168.1.1").unwrap();
        let result = ztlp_vip_add_service(client, name.as_ptr(), vip.as_ptr(), 80);
        assert_eq!(result, ZtlpResult::InvalidArgument as i32);

        ztlp_client_free(client);
    }

    /// SECURITY: Verify that process_recv_packet handles all frame types.
    #[test]
    fn test_process_recv_packet_keepalive() {
        // Keepalive frame (single byte 0x01) should result in Continue
        let keepalive = vec![0x01u8];
        let inner = Arc::new(std::sync::Mutex::new(create_test_inner()));
        let session_id = crate::packet::SessionId::generate();
        let peer_node_id = crate::identity::NodeId::from_bytes([0u8; 16]);
        let peer_addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();

        let action = process_recv_packet(&keepalive, session_id, peer_node_id, peer_addr, &inner);
        assert!(matches!(action, RecvAction::Continue));
    }

    // ── Sync FFI tests (Phase 1+2: Strip Tokio) ─────────────────────────

    /// Create a test crypto context with known keys for encrypt/decrypt testing.
    fn make_test_crypto_context() -> ZtlpCryptoContext {
        let send_key = [0x42u8; 32];
        let recv_key = [0x99u8; 32];
        let send_seq = Arc::new(AtomicU64::new(0));
        let recv_window = crate::session::ReplayWindow::new(crate::session::DEFAULT_REPLAY_WINDOW);
        let session_id = SessionId::generate();
        let peer_addr: SocketAddr = "127.0.0.1:23095".parse().unwrap();
        let session_id_str = CString::new(session_id.to_string()).unwrap_or_default();
        let peer_addr_str = CString::new(peer_addr.to_string()).unwrap_or_default();

        ZtlpCryptoContext {
            send_key,
            recv_key,
            format: crate::transport_keys::DataFormat::V1,
            send_header_key: [0u8; 32],
            recv_header_key: [0u8; 32],
            send_seq,
            recv_window,
            session_id,
            peer_addr,
            session_id_str,
            peer_addr_str,
        }
    }

    /// TEST: ztlp_frame_data builds correct envelope, ztlp_parse_frame extracts it.
    #[test]
    fn test_sync_frame_data_roundtrip() {
        let payload = b"Hello, ZTLP tunnel!";
        let data_seq: u64 = 42;

        let mut frame_buf = [0u8; 9 + 64];
        let mut written: usize = 0;
        let rc = ztlp_frame_data(
            payload.as_ptr(),
            payload.len(),
            frame_buf.as_mut_ptr(),
            frame_buf.len(),
            &mut written,
            data_seq,
        );
        assert_eq!(rc, 0, "frame_data should succeed");
        assert_eq!(
            written,
            1 + 8 + payload.len(),
            "frame length should be 1+8+payload"
        );

        // Verify structure: [0x00 | data_seq(8 BE) | payload]
        assert_eq!(frame_buf[0], 0x00, "first byte should be FRAME_DATA");
        let parsed_seq = u64::from_be_bytes(frame_buf[1..9].try_into().unwrap());
        assert_eq!(parsed_seq, data_seq, "data_seq should match");
        assert_eq!(
            &frame_buf[9..9 + payload.len()],
            payload,
            "payload should match"
        );

        // Now parse it back
        let mut frame_type: u8 = 0;
        let mut seq: u64 = 0;
        let mut payload_ptr: *const u8 = std::ptr::null();
        let mut payload_len: usize = 0;
        let rc = ztlp_parse_frame(
            frame_buf.as_ptr(),
            written,
            &mut frame_type,
            &mut seq,
            &mut payload_ptr,
            &mut payload_len,
        );
        assert_eq!(rc, 0, "parse_frame should succeed");
        assert_eq!(frame_type, 0x00, "frame type should be FRAME_DATA");
        assert_eq!(seq, data_seq, "parsed seq should match");
        assert_eq!(payload_len, payload.len(), "payload length should match");

        let parsed_payload = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };
        assert_eq!(
            parsed_payload, payload,
            "parsed payload should match original"
        );
    }

    /// TEST: ztlp_build_ack creates correct 9-byte ACK frame.
    #[test]
    fn test_sync_build_ack() {
        let mut buf = [0u8; 9];
        let mut written: usize = 0;
        let rc = ztlp_build_ack(12345u64, buf.as_mut_ptr(), buf.len(), &mut written);
        assert_eq!(rc, 0);
        assert_eq!(written, 9);
        assert_eq!(buf[0], 0x01, "first byte should be FRAME_ACK");
        let acked_seq = u64::from_be_bytes(buf[1..9].try_into().unwrap());
        assert_eq!(acked_seq, 12345u64);

        // Verify it parses correctly
        let mut frame_type: u8 = 0;
        let mut seq: u64 = 0;
        let mut payload_ptr: *const u8 = std::ptr::null();
        let mut payload_len: usize = 0;
        let rc = ztlp_parse_frame(
            buf.as_ptr(),
            9,
            &mut frame_type,
            &mut seq,
            &mut payload_ptr,
            &mut payload_len,
        );
        assert_eq!(rc, 0);
        assert_eq!(frame_type, 0x01, "should be FRAME_ACK");
        assert_eq!(seq, 12345u64);
    }

    /// TEST: ztlp_build_ack rejects buffer too small.
    #[test]
    fn test_sync_build_ack_buffer_too_small() {
        let mut buf = [0u8; 8]; // needs 9
        let mut written: usize = 0;
        let rc = ztlp_build_ack(1, buf.as_mut_ptr(), buf.len(), &mut written);
        assert_ne!(rc, 0, "should fail with small buffer");
    }

    /// TEST: ztlp_encrypt_packet produces valid output, ztlp_decrypt_packet recovers original.
    #[test]
    fn test_sync_encrypt_decrypt_roundtrip() {
        // Create two contexts: client (for encryption) and server (for decryption)
        // In real usage: client encrypts with send_key (server's recv_key),
        // server decrypts with recv_key (client's send_key).
        let shared_key = [0xABu8; 32];

        let mut client_ctx = make_test_crypto_context();
        client_ctx.send_key = shared_key; // client encrypts with this
        let mut server_ctx = make_test_crypto_context();
        server_ctx.recv_key = shared_key; // server decrypts with this

        // Also set server's send_key and client's recv_key for the reverse direction
        let shared_key2 = [0xCDu8; 32];
        client_ctx.recv_key = shared_key2;
        server_ctx.send_key = shared_key2;

        let plaintext = b"Test payload for ZTLP sync encrypt/decrypt!";

        // Encrypt
        let mut pkt_buf = [0u8; 65536];
        let mut pkt_written: usize = 0;
        let rc_enc = ztlp_encrypt_packet(
            &mut client_ctx,
            plaintext.as_ptr(),
            plaintext.len(),
            pkt_buf.as_mut_ptr(),
            pkt_buf.len(),
            &mut pkt_written,
        );
        assert_eq!(rc_enc, 0, "encrypt should succeed");
        assert!(
            pkt_written > plaintext.len(),
            "encrypted packet should be larger than plaintext (header + auth tag)"
        );

        // Decrypt
        let mut out_buf = [0u8; 65536];
        let mut out_written: usize = 0;
        let rc_dec = ztlp_decrypt_packet(
            &mut server_ctx,
            pkt_buf.as_ptr(),
            pkt_written,
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut out_written,
        );
        assert_eq!(rc_dec, 0, "decrypt should succeed");
        assert_eq!(
            out_written,
            plaintext.len(),
            "decrypted length should match original"
        );

        let decrypted = &out_buf[..out_written];
        assert_eq!(decrypted, plaintext, "decrypted text should match original");
    }

    /// TEST: Seq counter increments on each encrypt.
    #[test]
    fn test_sync_encrypt_increments_seq() {
        let mut ctx = make_test_crypto_context();
        let payload = [0x55u8; 10];

        let mut pkt1 = [0u8; 65536];
        let mut w1: usize = 0;
        assert_eq!(
            ztlp_encrypt_packet(
                &mut ctx,
                payload.as_ptr(),
                payload.len(),
                pkt1.as_mut_ptr(),
                pkt1.len(),
                &mut w1
            ),
            0
        );

        let mut pkt2 = [0u8; 65536];
        let mut w2: usize = 0;
        assert_eq!(
            ztlp_encrypt_packet(
                &mut ctx,
                payload.as_ptr(),
                payload.len(),
                pkt2.as_mut_ptr(),
                pkt2.len(),
                &mut w2
            ),
            0
        );

        // Both packets should have different seq numbers in the header
        // Parse the packet sequence from the data header
        let parse_header1 = crate::packet::DataHeader::deserialize(&pkt1[..w1]);
        let parse_header2 = crate::packet::DataHeader::deserialize(&pkt2[..w2]);
        assert!(parse_header1.is_ok());
        assert!(parse_header2.is_ok());
        let seq1 = parse_header1.unwrap().packet_seq;
        let seq2 = parse_header2.unwrap().packet_seq;
        assert_eq!(seq1, 0, "first encrypt should use seq 0");
        assert_eq!(seq2, 1, "second encrypt should use seq 1");
    }

    /// TEST: Decrypt rejects replayed packets (same seq twice).
    #[test]
    fn test_sync_decrypt_rejects_replay() {
        let mut client_ctx = make_test_crypto_context();
        let mut server_ctx = make_test_crypto_context();
        client_ctx.send_key = [0xFFu8; 32];
        server_ctx.recv_key = [0xFFu8; 32];

        let payload = b"Replay test message";

        let mut pkt = [0u8; 65536];
        let mut pkt_written: usize = 0;
        let rc = ztlp_encrypt_packet(
            &mut client_ctx,
            payload.as_ptr(),
            payload.len(),
            pkt.as_mut_ptr(),
            pkt.len(),
            &mut pkt_written,
        );
        assert_eq!(rc, 0);

        // First decrypt succeeds
        let mut out1 = [0u8; 65536];
        let mut w1: usize = 0;
        let rc1 = ztlp_decrypt_packet(
            &mut server_ctx,
            pkt.as_ptr(),
            pkt_written,
            out1.as_mut_ptr(),
            out1.len(),
            &mut w1,
        );
        assert_eq!(rc1, 0, "first decrypt should succeed");
        assert_eq!(&out1[..w1], payload);

        // Second decrypt with same packet should fail (replay)
        let mut out2 = [0u8; 65536];
        let mut w2: usize = 0;
        let rc2 = ztlp_decrypt_packet(
            &mut server_ctx,
            pkt.as_ptr(),
            pkt_written,
            out2.as_mut_ptr(),
            out2.len(),
            &mut w2,
        );
        assert_ne!(rc2, 0, "second decrypt should fail (replay detected)");
    }

    /// TEST: Out-of-order decrypt works within replay window.
    #[test]
    fn test_sync_decrypt_out_of_order_within_window() {
        let mut client_ctx = make_test_crypto_context();
        let key = [0xEEu8; 32];
        client_ctx.send_key = key;

        let mut server_ctx = make_test_crypto_context();
        server_ctx.recv_key = key;

        // Encrypt packets 0, 1, 2
        let mut packets: Vec<(Vec<u8>, usize)> = Vec::new();
        for i in 0..3 {
            let payload = format!("packet {}", i);
            let mut pkt = [0u8; 65536];
            let mut w: usize = 0;
            let rc = ztlp_encrypt_packet(
                &mut client_ctx,
                payload.as_ptr(),
                payload.len(),
                pkt.as_mut_ptr(),
                pkt.len(),
                &mut w,
            );
            assert_eq!(rc, 0);
            packets.push((pkt.to_vec(), w));
        }

        // Decrypt in order 2, 0, 1 (all should succeed within window of 64)
        let order = [2, 0, 1];
        for &idx in &order {
            let (pkt, pkt_len) = &packets[idx];
            let mut out = [0u8; 65536];
            let mut w: usize = 0;
            let rc = ztlp_decrypt_packet(
                &mut server_ctx,
                pkt.as_ptr(),
                *pkt_len,
                out.as_mut_ptr(),
                out.len(),
                &mut w,
            );
            assert_eq!(rc, 0, "decrypt of packet {} should succeed", idx);
            let expected = format!("packet {}", idx);
            assert_eq!(
                &out[..w],
                expected.as_bytes(),
                "packet {} content should match",
                idx
            );
        }
    }

    /// TEST: Null argument handling for sync functions.
    #[test]
    fn test_sync_null_args() {
        // ztlp_frame_data — null payload
        assert_ne!(
            ztlp_frame_data(std::ptr::null(), 10, std::ptr::null_mut(), 100, &mut 0, 0),
            0
        );

        // ztlp_frame_data — null out_written
        let payload = [0u8; 5];
        let mut out = [0u8; 20];
        assert_ne!(
            ztlp_frame_data(
                payload.as_ptr(),
                payload.len(),
                out.as_mut_ptr(),
                out.len(),
                std::ptr::null_mut(),
                0
            ),
            0
        );

        // ztlp_frame_data — valid call should succeed
        let mut w: usize = 0;
        assert_eq!(
            ztlp_frame_data(
                payload.as_ptr(),
                payload.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut w,
                42
            ),
            0
        );
        assert_eq!(w, 1 + 8 + payload.len(), "frame should have correct length");

        // ztlp_build_ack — null out_buf
        assert_ne!(ztlp_build_ack(1, std::ptr::null_mut(), 9, &mut 0), 0);

        // ztlp_build_ack — null out_written
        let mut buf = [0u8; 9];
        assert_ne!(
            ztlp_build_ack(1, buf.as_mut_ptr(), buf.len(), std::ptr::null_mut()),
            0
        );
    }

    /// TEST: ztlp_encrypt_packet rejects output buffer too small.
    #[test]
    fn test_sync_encrypt_buffer_too_small() {
        let mut ctx = make_test_crypto_context();
        let payload = [0x11u8; 100];
        let mut tiny_buf = [0u8; 10]; // way too small for header + encrypted payload
        let mut written: usize = 0;
        let rc = ztlp_encrypt_packet(
            &mut ctx,
            payload.as_ptr(),
            payload.len(),
            tiny_buf.as_mut_ptr(),
            tiny_buf.len(),
            &mut written,
        );
        assert_ne!(rc, 0, "encrypt should fail with tiny buffer");
    }

    /// TEST: ztlp_decrypt_packet rejects malformed packet (too short).
    #[test]
    fn test_sync_decrypt_malformed_packet() {
        let mut ctx = make_test_crypto_context();
        let mut out = [0u8; 65536];
        let mut written: usize = 0;

        // 5 bytes is way too short for a 46-byte data header
        let short_pkt = [0x37u8, 0x5A, 0x01, 0x00, 0x00];
        let rc = ztlp_decrypt_packet(
            &mut ctx,
            short_pkt.as_ptr(),
            short_pkt.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        );
        assert_ne!(rc, 0, "decrypt should fail with too-short packet");
    }

    /// TEST: ztlp_encrypt_packet + ztlp_decrypt_packet with full frame data envelope.
    #[test]
    fn test_sync_full_data_frame_roundtrip() {
        // Simulates the full Swift path: frame_data → encrypt → decrypt → parse_frame
        let mut client_ctx = make_test_crypto_context();
        let mut server_ctx = make_test_crypto_context();
        let key = [0xDDu8; 32];
        client_ctx.send_key = key;
        server_ctx.recv_key = key;

        // Build FRAME_DATA envelope
        let payload = b"Some IP packet data would go here";
        let data_seq: u64 = 7;
        let mut frame_buf = [0u8; 2048];
        let mut frame_len: usize = 0;
        let rc = ztlp_frame_data(
            payload.as_ptr(),
            payload.len(),
            frame_buf.as_mut_ptr(),
            frame_buf.len(),
            &mut frame_len,
            data_seq,
        );
        assert_eq!(rc, 0);
        assert_eq!(frame_len, 1 + 8 + payload.len());

        // Encrypt the frame
        let mut pkt_buf = [0u8; 65536];
        let mut pkt_len: usize = 0;
        let rc = ztlp_encrypt_packet(
            &mut client_ctx,
            frame_buf.as_ptr(),
            frame_len,
            pkt_buf.as_mut_ptr(),
            pkt_buf.len(),
            &mut pkt_len,
        );
        assert_eq!(rc, 0);
        assert!(pkt_len > payload.len());

        // Decrypt
        let mut out_buf = [0u8; 65536];
        let mut out_len: usize = 0;
        let rc = ztlp_decrypt_packet(
            &mut server_ctx,
            pkt_buf.as_ptr(),
            pkt_len,
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut out_len,
        );
        assert_eq!(rc, 0);
        assert_eq!(out_len, frame_len);

        // Parse frame
        let mut frame_type: u8 = 0;
        let mut seq: u64 = 0;
        let mut payload_ptr: *const u8 = std::ptr::null();
        let mut payload_len: usize = 0;
        let rc = ztlp_parse_frame(
            out_buf.as_ptr(),
            out_len,
            &mut frame_type,
            &mut seq,
            &mut payload_ptr,
            &mut payload_len,
        );
        assert_eq!(rc, 0);
        assert_eq!(frame_type, 0x00, "should be FRAME_DATA");
        assert_eq!(seq, data_seq, "seq should match");
        assert_eq!(payload_len, payload.len());

        let parsed = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };
        assert_eq!(parsed, payload, "final payload should match original");
    }

    /// TEST: ztlp_connect_sync fails gracefully with invalid target.
    #[test]
    fn test_sync_connect_invalid_target() {
        let identity = ztlp_identity_generate();
        assert!(!identity.is_null());

        let config = ztlp_config_new();
        let target = CString::new("not-an-address").unwrap();
        let ctx = ztlp_connect_sync(
            identity,
            config,
            target.as_ptr(),
            500, // 500ms timeout
        );

        // Should return NULL (not a valid address format)
        assert!(
            ctx.is_null(),
            "connect with invalid target should return NULL"
        );
        let err = ztlp_last_error();
        assert!(!err.is_null(), "should have error message");

        // Clean up
        ztlp_config_free(config);
        ztlp_identity_free(identity);
    }

    /// TEST: ztlp_connect_sync fails with timeout on unreachable target.
    #[test]
    fn test_sync_connect_timeout_unreachable() {
        let identity = ztlp_identity_generate();
        assert!(!identity.is_null());

        let config = ztlp_config_new();
        // Use a non-routable address that will timeout
        let target = CString::new("192.0.2.1:23095").unwrap();

        let start = std::time::Instant::now();
        let ctx = ztlp_connect_sync(
            identity,
            config,
            target.as_ptr(),
            500, // 500ms timeout
        );
        let elapsed = start.elapsed();

        assert!(
            ctx.is_null(),
            "connect to unreachable target should return NULL"
        );
        assert!(
            elapsed.as_millis() < 5000,
            "should timeout quickly, took {}ms",
            elapsed.as_millis()
        );

        ztlp_config_free(config);
        ztlp_identity_free(identity);
    }

    /// TEST: ztlp_crypto_context_extract returns NULL when no active session.
    #[test]
    fn test_crypto_context_extract_no_session() {
        let identity = ztlp_identity_generate();
        let client = ztlp_client_new(identity);
        // identity ownership transferred to client — do NOT free it separately

        let ctx = ztlp_crypto_context_extract(client);
        assert!(
            ctx.is_null(),
            "extract should return NULL with no active session"
        );

        ztlp_client_free(client);
    }

    /// TEST: ztlp_crypto_context_accessors return null for null context.
    #[test]
    fn test_crypto_context_null_accessors() {
        assert!(ztlp_crypto_context_session_id(std::ptr::null()).is_null());
        assert!(ztlp_crypto_context_peer_addr(std::ptr::null()).is_null());
    }

    /// TEST: ztlp_encrypt_packet detects null context.
    #[test]
    fn test_encrypt_null_context() {
        let payload = [0u8; 10];
        let mut out = [0u8; 65536];
        let mut w: usize = 0;
        let rc = ztlp_encrypt_packet(
            std::ptr::null_mut(),
            payload.as_ptr(),
            payload.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut w,
        );
        assert_ne!(rc, 0);
    }

    /// TEST: ztlp_decrypt_packet detects null context.
    #[test]
    fn test_decrypt_null_context() {
        let pkt = [0u8; 100];
        let mut out = [0u8; 65536];
        let mut w: usize = 0;
        let rc = ztlp_decrypt_packet(
            std::ptr::null_mut(),
            pkt.as_ptr(),
            pkt.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut w,
        );
        assert_ne!(rc, 0);
    }

    /// Helper to create a minimal ZtlpClientInner for testing.
    fn create_test_inner() -> ZtlpClientInner {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let identity = crate::mobile::SoftwareIdentityProvider::generate().unwrap();
        ZtlpClientInner {
            runtime,
            identity: Box::new(identity),
            state: ConnectionState::Disconnected,
            config: crate::mobile::MobileConfig::default(),
            active_session: None,
            recv_callback: None,
            disconnect_callback: None,
            ack_send_callback: None,
            vip_proxy: None,
            dns_server: None,
            vip_registry: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            packet_router: None,
        }
    }

    // ── Sync NS resolver tests ───────────────────────────────────────────

    #[test]
    fn test_ns_resolve_sync_null_args() {
        let result = ztlp_ns_resolve_sync(std::ptr::null(), std::ptr::null(), 2, 0);
        assert!(result.is_null());
    }

    #[test]
    fn test_ns_resolve_sync_null_name() {
        let server = CString::new("1.2.3.4:23096").unwrap();
        let result = ztlp_ns_resolve_sync(server.as_ptr(), std::ptr::null(), 2, 0);
        assert!(result.is_null());
    }

    #[test]
    fn test_ns_resolve_sync_invalid_server() {
        let server = CString::new("not-a-valid-addr").unwrap();
        let name = CString::new("test").unwrap();
        let result = ztlp_ns_resolve_sync(server.as_ptr(), name.as_ptr(), 2, 100);
        assert!(!result.is_null());
        let r = unsafe { &*result };
        assert!(!r.error.is_null());
        ztlp_ns_result_free(result);
    }

    #[test]
    fn test_ns_resolve_sync_timeout_on_bad_server() {
        let server = CString::new("127.0.0.1:1").unwrap();
        let name = CString::new("test.record").unwrap();
        let result = ztlp_ns_resolve_sync(server.as_ptr(), name.as_ptr(), 2, 200);
        assert!(!result.is_null());
        let r = unsafe { &*result };
        assert!(!r.error.is_null());
        ztlp_ns_result_free(result);
    }

    #[test]
    fn test_ns_result_free_null_safe() {
        ztlp_ns_result_free(std::ptr::null_mut());
    }

    #[test]
    fn test_relay_list_free_null_safe() {
        ztlp_relay_list_free(std::ptr::null_mut());
    }

    #[test]
    fn test_ns_result_get_address_null_safe() {
        let addr = ztlp_ns_result_get_address(std::ptr::null());
        assert!(addr.is_null());
    }

    #[test]
    fn test_ns_resolve_relays_sync_null_args() {
        let result = ztlp_ns_resolve_relays_sync(std::ptr::null(), std::ptr::null(), 0);
        assert!(!result.is_null());
        let r = unsafe { &*result };
        assert!(r.count == 0);
        ztlp_relay_list_free(result);
    }

    // ── RelayPool FFI tests ──────────────────────────────────────────

    #[test]
    fn test_relay_pool_new_and_free() {
        let region = CString::new("us-west-2").unwrap();
        let pool = ztlp_relay_pool_new(region.as_ptr());
        assert!(!pool.is_null());
        ztlp_relay_pool_free(pool);
    }

    #[test]
    fn test_relay_pool_new_null_region() {
        let pool = ztlp_relay_pool_new(std::ptr::null());
        assert!(!pool.is_null());
        ztlp_relay_pool_free(pool);
    }

    #[test]
    fn test_relay_pool_free_null_safe() {
        ztlp_relay_pool_free(std::ptr::null_mut());
    }

    #[test]
    fn test_relay_pool_select_empty() {
        let pool = ztlp_relay_pool_new(std::ptr::null());
        let addr = ztlp_relay_pool_select(pool);
        assert!(addr.is_null(), "empty pool should return null");
        ztlp_relay_pool_free(pool);
    }

    #[test]
    fn test_relay_pool_healthy_count_empty() {
        let pool = ztlp_relay_pool_new(std::ptr::null());
        assert_eq!(ztlp_relay_pool_healthy_count(pool), 0);
        assert_eq!(ztlp_relay_pool_total_count(pool), 0);
        ztlp_relay_pool_free(pool);
    }

    #[test]
    fn test_relay_pool_update_from_ns_null_args() {
        let pool = ztlp_relay_pool_new(std::ptr::null());
        assert_eq!(
            ztlp_relay_pool_update_from_ns(std::ptr::null_mut(), std::ptr::null()),
            -1
        );
        assert_eq!(ztlp_relay_pool_update_from_ns(pool, std::ptr::null()), 0);
        ztlp_relay_pool_free(pool);
    }

    #[test]
    fn test_relay_pool_update_and_select() {
        use crate::relay_pool::{RelayHealth, RelayInfo, RelayPool, RelayPoolConfig};

        // Test via the Rust API directly — the FFI is a thin wrapper around this
        let config = RelayPoolConfig {
            gateway_region: "us-west-2".to_string(),
            ..Default::default()
        };
        let mut pool = RelayPool::new(config);

        let addr: SocketAddr = "34.219.64.205:443".parse().unwrap();
        let info = RelayInfo {
            addr,
            region: "us-west-2".to_string(),
            latency_ms: 25,
            load_pct: 30,
            active_connections: 5,
            health: RelayHealth::Healthy,
        };

        pool.update_from_ns_rich(vec![info]);

        assert_eq!(pool.healthy_count(), 1);
        let best = pool.select_best("us-west-2");
        assert!(best.is_some());
        assert_eq!(best.unwrap(), addr);

        // Also test the FFI round-trip
        let region = CString::new("us-west-2").unwrap();
        let pool_ptr = ztlp_relay_pool_new(region.as_ptr());
        assert!(!pool_ptr.is_null());

        // Build a synthetic ZtlpRelayList
        let addr_cstr = CString::new("34.219.64.205:443").unwrap();
        let region_cstr = CString::new("us-west-2").unwrap();
        let mut addresses = vec![addr_cstr.into_raw()];
        let mut regions = vec![region_cstr.into_raw()];
        let latency_arr = vec![25u32];
        let load_arr = vec![30u8];
        let conns_arr = vec![5u32];
        let health_arr = vec![0u8]; // Healthy

        let relay_list = Box::into_raw(Box::new(ZtlpRelayList {
            count: 1,
            addresses: addresses.as_mut_ptr(),
            regions: regions.as_mut_ptr(),
            latency_ms: latency_arr.as_ptr() as *mut u32,
            load_pct: load_arr.as_ptr() as *mut u8,
            active_connections: conns_arr.as_ptr() as *mut u32,
            health: health_arr.as_ptr() as *mut u8,
            error: std::ptr::null_mut(),
        }));

        std::mem::forget(addresses);
        std::mem::forget(regions);
        std::mem::forget(latency_arr);
        std::mem::forget(load_arr);
        std::mem::forget(conns_arr);
        std::mem::forget(health_arr);

        let rc = ztlp_relay_pool_update_from_ns(pool_ptr, relay_list);
        assert_eq!(rc, 0);

        assert_eq!(ztlp_relay_pool_healthy_count(pool_ptr), 1);

        let addr = ztlp_relay_pool_select(pool_ptr);
        assert!(!addr.is_null());
        let addr_str = unsafe { CStr::from_ptr(addr) }.to_str().unwrap();
        assert_eq!(addr_str, "34.219.64.205:443");
        let _ = unsafe { CString::from_raw(addr as *mut i8) };

        ztlp_relay_pool_free(pool_ptr);
    }

    #[test]
    fn test_relay_pool_report_success_failure_null_safe() {
        ztlp_relay_pool_report_success(std::ptr::null_mut(), std::ptr::null(), 10);
        ztlp_relay_pool_report_failure(std::ptr::null_mut(), std::ptr::null());
    }

    #[test]
    fn test_relay_pool_needs_refresh_null() {
        assert!(!ztlp_relay_pool_needs_refresh(std::ptr::null()));
    }
}
