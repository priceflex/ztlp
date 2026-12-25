#![cfg(feature = "quic-transport")]

use tokio::runtime::Runtime;
use ztlp_proto::quic_transport::{tokio_endpoint::QuicEndpoint, QuicEndpointConfig};

fn main() {
    let rt = Runtime::new().unwrap();
    let server_cfg = QuicEndpointConfig {
        bind: Some("0.0.0.0:23097".parse().unwrap()),
        ..Default::default()
    };

    let server = rt.block_on(QuicEndpoint::bind(server_cfg)).unwrap();
    println!("Server listening on {}", server.inner.local_addr().unwrap());

    rt.block_on(async move {
        loop {
            // SEC-85 fix: Match on the accept result to handle individual
            // handshake failures without terminating the server. Log the error
            // and continue accepting new connections.
            match server.accept().await {
                Ok(conn) => {
                    tokio::spawn(async move {
                        loop {
                            if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                                tokio::spawn(async move {
                                    let mut buf = vec![0u8; 65536];
                                    loop {
                                        match recv.read(&mut buf).await {
                                            Ok(Some(_)) => {}
                                            Ok(None) | Err(_) => break,
                                        }
                                    }
                                    let _ = send.write_all(b"ACK").await;
                                    let _ = send.finish();
                                });
                            } else {
                                break;
                            }
                        }
                    });
                }
                Err(e) => {
                    // Log the handshake/connection failure and continue
                    eprintln!("Connection acceptance failed: {}", e);
                    // Continue the loop to accept more connections
                }
            }
        }
    });
}
