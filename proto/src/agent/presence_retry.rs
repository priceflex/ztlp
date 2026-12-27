// ═══════════════════════════════════════════════════════════════════════════
// HW-5: Agent-side HTTP 428 Precondition Required auto-retry helper
// ═══════════════════════════════════════════════════════════════════════════

use super::hardware_key::{
    KeyAssurance, PresenceCache, PresenceChallenge, PresenceInspect, PresenceRetryError,
    PresenceRetryHandler, ZtlpKeyHandle,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

/// Result of attempting to forward an HTTP request with presence retry.
#[derive(Debug)]
pub enum ForwardResult {
    /// Request forwarded successfully (no 428 or 428 answered).
    Success,
    /// Request forwarded but 428 could not be answered (unanswerable or signing failed).
    Forwarded428,
    /// Client closed before request completed.
    ClientClosed,
    /// Forwarding failed.
    Error(String),
}

/// Forward an HTTP request over a tunnel with automatic 428 presence retry.
///
/// This helper:
/// 1. Proactively attaches a cached `X-ZTLP-Presence-Attestation` header if available
/// 2. Sends the request and reads the first response chunk
/// 3. If the response is a 428 with an answerable challenge:
///    - Mints a fresh hardware-backed attestation (via `PresenceRetryHandler`)
///    - Retries the request with the attestation attached
/// 4. Forwards the final response to the client
///
/// # Arguments
/// * `client_read` - Client's read half (for streaming request body)
/// * `client_write` - Client's write half (for forwarding response)
/// * `q_send` - QUIC send stream to tunnel
/// * `q_recv` - QUIC recv stream from tunnel
/// * `initial_request` - Already-buffered request head (up to and including CRLFCRLF)
/// * `handler` - Presence retry handler (holds cache + key handle + callback)
/// * `target_service` - The service FQDN (e.g., "whoami.example.ztlp")
///
/// # Returns
/// `ForwardResult::Success` on success, or an error variant describing what happened.
pub async fn forward_http_with_presence_retry<R, W>(
    mut client_read: R,
    mut client_write: W,
    mut q_send: quinn::SendStream,
    mut q_recv: quinn::RecvStream,
    initial_request: &[u8],
    handler: Arc<PresenceRetryHandler>,
    target_service: String,
) -> ForwardResult
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    use crate::agent::hardware_key::PresenceRetryHandler;

    // Step 1: Proactively attach cached attestation if available.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut request_to_send = initial_request.to_vec();
    if let Some(att_wire) =
        handler.proactive_attestation_header(&target_service, KeyAssurance::Tpm, now)
    {
        match handler.attach_attestation_to_request(&request_to_send, &att_wire) {
            Ok(rewritten) => {
                request_to_send = rewritten;
                debug!(
                    "Proactively attached cached presence attestation for {}",
                    target_service
                );
            }
            Err(e) => {
                warn!("Failed to attach proactive attestation: {}", e);
                // Continue without proactive attestation; reactive 428 path will handle it.
            }
        }
    }

    // Step 2: Send the request to the tunnel.
    if let Err(e) =
        crate::quic_transport::noise_stream::write_ztlp_frame(&mut q_send, &request_to_send).await
    {
        return ForwardResult::Error(format!("failed to send request: {}", e));
    }

    // Step 3: Read the first response frame from the tunnel.
    let first_response =
        match crate::quic_transport::noise_stream::read_ztlp_frame(&mut q_recv).await {
            Ok(payload) => payload,
            Err(e) => {
                return ForwardResult::Error(format!("failed to read first response frame: {}", e));
            }
        };

    // Step 4: Check if the response is a 428 presence challenge.
    let inspection = handler.inspect_response(&first_response);
    match inspection {
        PresenceInspect::Passthrough => {
            // Not a 428: forward the response and continue normal bridging.
            if let Err(e) = client_write.write_all(&first_response).await {
                return ForwardResult::Error(format!("failed to write response to client: {}", e));
            }
            ForwardResult::Success
        }
        PresenceInspect::Unanswerable(reason) => {
            // 428 but unanswerable (malformed, unavailable): forward the 428 untouched.
            debug!("428 challenge unanswerable: {}", reason);
            if let Err(e) = client_write.write_all(&first_response).await {
                return ForwardResult::Error(format!("failed to write 428 to client: {}", e));
            }
            ForwardResult::Forwarded428
        }
        PresenceInspect::Challenge(challenge) => {
            // 428 with answerable challenge: mint attestation and retry.
            debug!(
                "Received answerable 428 challenge for service {}",
                challenge.service
            );

            // Check if the request had a large body that we can't retry.
            // For simplicity, we only retry if the request was a complete head (no body yet).
            // In a real implementation, we'd buffer the body or check Content-Length.
            let has_body = request_to_send.windows(4).any(|w| w == b"\r\n\r\n")
                && request_to_send.len()
                    > request_to_send
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .unwrap()
                        + 4;

            if has_body {
                debug!("Cannot retry request with body (not implemented in this helper)");
                if let Err(e) = client_write.write_all(&first_response).await {
                    return ForwardResult::Error(format!("failed to write 428 to client: {}", e));
                }
                return ForwardResult::Forwarded428;
            }

            // Mint the attestation (this may prompt the user).
            let att_wire = match handler.answer_challenge(&challenge, now) {
                Ok(wire) => wire,
                Err(PresenceRetryError::Expired(ts)) => {
                    warn!("Presence challenge expired at {}", ts);
                    if let Err(e) = client_write.write_all(&first_response).await {
                        return ForwardResult::Error(format!(
                            "failed to write 428 to client: {}",
                            e
                        ));
                    }
                    return ForwardResult::Forwarded428;
                }
                Err(e) => {
                    warn!("Failed to mint presence attestation: {}", e);
                    if let Err(e) = client_write.write_all(&first_response).await {
                        return ForwardResult::Error(format!(
                            "failed to write 428 to client: {}",
                            e
                        ));
                    }
                    return ForwardResult::Forwarded428;
                }
            };

            // Attach the attestation to the request and retry.
            let retried_request =
                match handler.attach_attestation_to_request(&request_to_send, &att_wire) {
                    Ok(rewritten) => rewritten,
                    Err(e) => {
                        warn!("Failed to attach attestation to retry request: {}", e);
                        if let Err(e) = client_write.write_all(&first_response).await {
                            return ForwardResult::Error(format!(
                                "failed to write 428 to client: {}",
                                e
                            ));
                        }
                        return ForwardResult::Forwarded428;
                    }
                };

            // Send the retried request.
            if let Err(e) =
                crate::quic_transport::noise_stream::write_ztlp_frame(&mut q_send, &retried_request)
                    .await
            {
                return ForwardResult::Error(format!("failed to send retried request: {}", e));
            }

            // Read the retried response.
            let retried_response =
                match crate::quic_transport::noise_stream::read_ztlp_frame(&mut q_recv).await {
                    Ok(payload) => payload,
                    Err(e) => {
                        return ForwardResult::Error(format!(
                            "failed to read retried response: {}",
                            e
                        ));
                    }
                };

            // Forward the retried response to the client.
            if let Err(e) = client_write.write_all(&retried_response).await {
                return ForwardResult::Error(format!(
                    "failed to write retried response to client: {}",
                    e
                ));
            }

            debug!("Successfully answered 428 challenge and forwarded retried response");
            ForwardResult::Success
        }
    }
}

/// Test helper: create a mock PresenceRetryHandler for unit testing.
#[cfg(test)]
pub fn create_test_presence_handler() -> Arc<PresenceRetryHandler> {
    use crate::agent::hardware_key::{MockHardwareKeyHandle, NoUiPresenceCallback, PresenceCache};

    let cache = Arc::new(PresenceCache::new());
    let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
    let callback = Arc::new(NoUiPresenceCallback);

    Arc::new(PresenceRetryHandler::new(cache, handle, callback))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::hardware_key::{
        AssuranceAttestation, KeyAssurance, MockHardwareKeyHandle, NoUiPresenceCallback,
        PresenceCache, PresenceCallback, PresenceChallenge, PresenceRetryHandler, ZtlpKeyHandle,
    };
    use std::sync::Arc;

    /// A presence callback that always accepts (test-only).
    struct AutoAcceptCallback;
    impl PresenceCallback for AutoAcceptCallback {
        fn request_presence(
            &self,
            _challenge: &PresenceChallenge,
        ) -> Result<(), crate::agent::hardware_key::HardwareKeyError> {
            Ok(())
        }
    }

    /// Test that the presence retry handler can mint and cache attestations.
    #[test]
    fn test_presence_retry_handler_mints_and_caches() {
        let cache = Arc::new(PresenceCache::new());
        let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
        let callback = Arc::new(AutoAcceptCallback);
        let handler = PresenceRetryHandler::new(cache.clone(), handle.clone(), callback);

        let now = 1_700_000_000u64;
        let challenge = PresenceChallenge {
            nonce: vec![1, 2, 3, 4],
            service: "test.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: now,
            expires_at: now + 300,
        };

        // First call: should mint a new attestation (cache miss).
        let att1 = handler.answer_challenge(&challenge, now).unwrap();
        assert!(!att1.is_empty(), "first call must mint attestation");

        // Second call with same challenge: should use cached attestation (cache hit).
        let att2 = handler.answer_challenge(&challenge, now + 10).unwrap();
        assert_eq!(att1, att2, "second call must reuse cached attestation");

        // Proactive path: should return the cached attestation.
        let proactive =
            handler.proactive_attestation_header("test.example.ztlp", KeyAssurance::Tpm, now + 20);
        assert!(
            proactive.is_some(),
            "proactive must return cached attestation"
        );
        assert_eq!(
            proactive.unwrap(),
            att1,
            "proactive must match cached attestation"
        );
    }

    /// Test that the presence retry handler rejects expired challenges.
    #[test]
    fn test_presence_retry_handler_rejects_expired_challenge() {
        let cache = Arc::new(PresenceCache::new());
        let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
        let callback = Arc::new(AutoAcceptCallback);
        let handler = PresenceRetryHandler::new(cache, handle, callback);

        let now = 1_700_000_000u64;
        let expired_challenge = PresenceChallenge {
            nonce: vec![1, 2, 3, 4],
            service: "test.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: now - 400,
            expires_at: now - 100, // Already expired
        };

        let result = handler.answer_challenge(&expired_challenge, now);
        assert!(result.is_err(), "expired challenge must be rejected");
    }

    /// Test that attach_attestation_to_request correctly rewrites the request.
    #[test]
    fn test_attach_attestation_to_request() {
        let cache = Arc::new(PresenceCache::new());
        let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
        let callback = Arc::new(AutoAcceptCallback);
        let handler = PresenceRetryHandler::new(cache, handle, callback);

        let request = b"GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let attestation_wire = "deadbeef1234567890";

        let rewritten = handler
            .attach_attestation_to_request(request, attestation_wire)
            .unwrap();

        let rewritten_str = String::from_utf8(rewritten).unwrap();
        assert!(
            rewritten_str.contains("X-ZTLP-Presence-Attestation: deadbeef1234567890"),
            "must attach attestation header: {rewritten_str}"
        );
        assert!(
            rewritten_str.starts_with("GET /admin HTTP/1.1\r\n"),
            "must preserve request line: {rewritten_str}"
        );
    }
}
