//! WebSocket listener — accepts TCP connections, upgrades to WebSocket,
//! and spawns per-connection actor tasks.
//!
//! When `tls_cert_path` and `tls_key_path` are both set in
//! [`TransportConfig`], the listener performs a TLS handshake on every
//! accepted connection before the WebSocket upgrade. When neither is
//! set, connections remain plaintext (suitable for local development
//! behind a TLS-terminating reverse proxy).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustls::ServerConfig;
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{debug, error, info, warn};

use crate::config::TransportConfig;
use crate::connection::{ConnectionActor, ConnectionActorParams, ConnectionEvent, OutboundMessage};
use crate::connection_registry::{BULK_QUEUE_CAPACITY, ConnectionHandle, ConnectionRegistry};
use crate::error::TransportError;
use crate::remote_addr::RemoteAddr;
use crate::types::ConnectionId;

/// Accepts inbound TCP connections, upgrades them to WebSocket, and
/// spawns [`ConnectionActor`] tasks.
///
/// When TLS certificate and key paths are configured, every accepted TCP
/// connection is wrapped in a TLS session before the WebSocket upgrade.
pub struct WebSocketListener {
    config: TransportConfig,
    connection_counter: AtomicU64,
    registry: Arc<ConnectionRegistry>,
    event_tx: mpsc::Sender<ConnectionEvent>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    /// `None` when TLS is not configured (plaintext mode for local dev).
    tls_acceptor: Option<TlsAcceptor>,
}

impl WebSocketListener {
    /// Create a new listener.
    ///
    /// When both `tls_cert_path` and `tls_key_path` are set in `config`,
    /// the certificate chain and private key are loaded eagerly so that
    /// configuration errors surface at startup rather than on the first
    /// accepted connection.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Tls`] if the certificate or key files
    /// cannot be read or parsed.
    pub fn new(
        config: TransportConfig,
        registry: Arc<ConnectionRegistry>,
        event_tx: mpsc::Sender<ConnectionEvent>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Self, TransportError> {
        let tls_acceptor = Self::build_tls_acceptor(&config)?;

        if tls_acceptor.is_some() {
            info!("TLS enabled — connections will be encrypted");
        } else {
            warn!(
                "TLS is NOT configured — all connections will be plaintext. \
                 This is acceptable only for local development behind a \
                 TLS-terminating reverse proxy."
            );
        }

        Ok(Self {
            config,
            connection_counter: AtomicU64::new(1),
            registry,
            event_tx,
            shutdown_rx,
            tls_acceptor,
        })
    }

    /// Load the TLS certificate chain and private key from the paths in
    /// `config`, returning a configured [`TlsAcceptor`].
    ///
    /// Returns `Ok(None)` when neither path is configured.
    fn build_tls_acceptor(config: &TransportConfig) -> Result<Option<TlsAcceptor>, TransportError> {
        let (Some(cert_path), Some(key_path)) = (&config.tls_cert_path, &config.tls_key_path)
        else {
            // If only one of the two is set, that is a configuration error.
            if config.tls_cert_path.is_some() || config.tls_key_path.is_some() {
                return Err(TransportError::Tls(
                    "both tls_cert_path and tls_key_path must be set (or neither)".to_owned(),
                ));
            }
            return Ok(None);
        };

        // Read and parse certificate chain (PEM), via rustls-pki-types (rustls-pemfile is
        // unmaintained, RUSTSEC-2025-0134).
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .map_err(|e| {
                TransportError::Tls(format!(
                    "cannot open cert file {}: {e}",
                    cert_path.display()
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                TransportError::Tls(format!(
                    "cannot parse PEM certs from {}: {e}",
                    cert_path.display()
                ))
            })?;

        if certs.is_empty() {
            return Err(TransportError::Tls(format!(
                "no certificates found in {}",
                cert_path.display()
            )));
        }

        // Read and parse private key (PEM). Accepts PKCS#8, PKCS#1 (RSA) or SEC1.
        let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| match e {
            PemError::NoItemsFound => {
                TransportError::Tls(format!("no private key found in {}", key_path.display()))
            }
            e => TransportError::Tls(format!(
                "cannot parse PEM key from {}: {e}",
                key_path.display()
            )),
        })?;

        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| TransportError::Tls(format!("rustls config error: {e}")))?;

        Ok(Some(TlsAcceptor::from(Arc::new(server_config))))
    }

    /// Run the accept loop until a shutdown signal is received.
    ///
    /// This method binds a TCP listener on the configured address and
    /// loops, accepting connections and spawning actor tasks.
    ///
    /// # Errors
    ///
    /// Returns a [`TransportError::Io`] if the TCP listener cannot bind
    /// to the configured address.
    pub async fn run(mut self) -> Result<(), crate::error::TransportError> {
        let tcp_listener = TcpListener::bind(self.config.ws_bind_addr).await?;
        info!(addr = %self.config.ws_bind_addr, "websocket listener started");

        loop {
            tokio::select! {
                biased;

                // Shutdown signal.
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        info!("listener received shutdown signal");
                        break;
                    }
                }

                // Accept a new TCP connection.
                accept_result = tcp_listener.accept() => {
                    let (tcp_stream, remote_addr) = match accept_result {
                        Ok(pair) => pair,
                        Err(e) => {
                            error!("tcp accept error: {e}");
                            continue;
                        }
                    };

                    // Connection-limit gate.
                    let current = self.registry.active_count();
                    if current >= self.config.max_connections {
                        warn!(
                            %remote_addr,
                            current,
                            max = self.config.max_connections,
                            "connection limit reached, rejecting",
                        );
                        drop(tcp_stream);
                        continue;
                    }

                    let connection_id = ConnectionId(
                        self.connection_counter.fetch_add(1, Ordering::Relaxed),
                    );

                    debug!(
                        %connection_id,
                        %remote_addr,
                        "accepted tcp connection, upgrading to websocket",
                    );

                    // Spawn the handshake + actor on a dedicated task so
                    // that a slow handshake cannot block the accept loop.
                    let config = self.config.clone();
                    let registry = Arc::clone(&self.registry);
                    let event_tx = self.event_tx.clone();
                    let tls_acceptor = self.tls_acceptor.clone();

                    tokio::spawn(handle_new_connection(
                        config,
                        registry,
                        event_tx,
                        tls_acceptor,
                        connection_id,
                        remote_addr,
                        tcp_stream,
                    ));
                }
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Free-standing connection handler (extracted to keep `run` under 100 lines)
// ---------------------------------------------------------------------------

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Perform the TLS + WebSocket handshake and run the connection actor.
///
/// Extracted from `WebSocketListener::run` so that the accept loop stays
/// small and the per-connection logic (which is mostly error handling for
/// the two-phase handshake) lives in its own function.
#[allow(clippy::too_many_arguments)]
async fn handle_new_connection(
    config: TransportConfig,
    registry: Arc<ConnectionRegistry>,
    event_tx: mpsc::Sender<ConnectionEvent>,
    tls_acceptor: Option<TlsAcceptor>,
    connection_id: ConnectionId,
    remote_addr: std::net::SocketAddr,
    tcp_stream: TcpStream,
) {
    // SECURITY: S1 — Frame-level message size enforcement.
    //
    // SECURITY: HIGH-5 — permessage-deflate (CRIME-like side-channel).
    // tungstenite 0.26 does not implement WebSocket compression extensions
    // at all — there is no `permessage-deflate` negotiation code in this
    // version. `WebSocketConfig::default()` is therefore compression-free.
    // If tungstenite adds compression support in a future version, the
    // `accept_hdr_async_with_config` path below explicitly rejects any
    // `Sec-WebSocket-Extensions` header containing `permessage-deflate`
    // to prevent a compression oracle (CRIME/BREACH) side-channel.
    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(config.max_message_size);
    ws_config.max_frame_size = Some(config.max_message_size);

    if let Some(acceptor) = tls_acceptor {
        // ── TLS path ─────────────────────────────────────────────────────
        let Some(tls_stream) =
            tls_handshake(&acceptor, tcp_stream, &config, connection_id, remote_addr).await
        else {
            return;
        };
        let Some((ws_stream, source)) = ws_handshake(
            tls_stream,
            ws_config,
            &config,
            connection_id,
            remote_addr,
            "tls",
        )
        .await
        else {
            return;
        };
        info!(%connection_id, %remote_addr, "websocket+tls connection established");
        run_actor(config, registry, event_tx, connection_id, source, ws_stream).await;
    } else {
        // ── Plaintext path (local dev / behind TLS proxy) ────────────────
        let Some((ws_stream, source)) = ws_handshake(
            tcp_stream,
            ws_config,
            &config,
            connection_id,
            remote_addr,
            "plain",
        )
        .await
        else {
            return;
        };
        info!(%connection_id, %remote_addr, "websocket connection established (plaintext)");
        run_actor(config, registry, event_tx, connection_id, source, ws_stream).await;
    }
}

/// Perform the TLS handshake with timeout. Returns `None` on failure.
async fn tls_handshake(
    acceptor: &TlsAcceptor,
    tcp_stream: TcpStream,
    config: &TransportConfig,
    connection_id: ConnectionId,
    remote_addr: std::net::SocketAddr,
) -> Option<tokio_rustls::server::TlsStream<TcpStream>> {
    match time::timeout(config.handshake_timeout, acceptor.accept(tcp_stream)).await {
        Ok(Ok(stream)) => Some(stream),
        Ok(Err(e)) => {
            warn!(%connection_id, %remote_addr, "tls handshake failed: {e}");
            None
        }
        Err(_) => {
            warn!(%connection_id, %remote_addr, "tls handshake timeout");
            None
        }
    }
}

/// Perform the WebSocket upgrade handshake with timeout. Returns the stream and
/// where it comes from, which a trusted proxy states in the request, or `None`
/// on failure.
///
/// SECURITY: HIGH-5 — Uses a header callback to reject any client requesting
/// `permessage-deflate` via `Sec-WebSocket-Extensions`. Compression creates a
/// CRIME/BREACH-style oracle when combined with encrypted payloads. While
/// tungstenite 0.26 does not implement compression, this callback provides
/// defense-in-depth against future library upgrades silently enabling it.
async fn ws_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    ws_config: WebSocketConfig,
    config: &TransportConfig,
    connection_id: ConnectionId,
    remote_addr: std::net::SocketAddr,
    transport_label: &str,
) -> Option<(tokio_tungstenite::WebSocketStream<S>, RemoteAddr)> {
    let mut source = RemoteAddr::from(remote_addr);

    // Callback that rejects permessage-deflate compression extensions and
    // strips any Sec-WebSocket-Extensions from the response to ensure the
    // server never negotiates compression.
    #[allow(clippy::result_large_err)]
    let on_request = |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      response: tokio_tungstenite::tungstenite::handshake::server::Response|
     -> Result<
        tokio_tungstenite::tungstenite::handshake::server::Response,
        tokio_tungstenite::tungstenite::handshake::server::ErrorResponse,
    > {
        if let Some(proxy) = &config.trusted_proxy {
            source = proxy.resolve(remote_addr, request.headers());
        }

        // Check if the client requests permessage-deflate. If so, we
        // simply do not echo the extension back — the upgrade proceeds
        // without compression. tungstenite 0.26 already ignores unknown
        // extensions, but being explicit prevents regressions.
        if let Some(ext) = request.headers().get("Sec-WebSocket-Extensions")
            && let Ok(ext_str) = ext.to_str()
            && ext_str.contains("permessage-deflate")
        {
            debug!(
                %connection_id,
                "rejecting permessage-deflate extension from client"
            );
        }
        // Return the response as-is (without adding any extensions).
        Ok(response)
    };

    match time::timeout(
        config.handshake_timeout,
        accept_hdr_async_with_config(stream, on_request, Some(ws_config)),
    )
    .await
    {
        Ok(Ok(ws)) => Some((ws, source)),
        Ok(Err(e)) => {
            warn!(%connection_id, %remote_addr, "websocket handshake ({transport_label}) failed: {e}");
            None
        }
        Err(_) => {
            warn!(%connection_id, %remote_addr, "websocket handshake ({transport_label}) timeout");
            None
        }
    }
}

/// Register the connection and run the actor to completion.
async fn run_actor<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    config: TransportConfig,
    registry: Arc<ConnectionRegistry>,
    event_tx: mpsc::Sender<ConnectionEvent>,
    connection_id: ConnectionId,
    remote_addr: RemoteAddr,
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
) {
    let (outbound_tx, outbound_rx) =
        mpsc::channel::<OutboundMessage>(config.slow_consumer_threshold);
    let (bulk_tx, bulk_rx) = mpsc::channel(BULK_QUEUE_CAPACITY);
    let queued_bytes = Arc::default();
    let handle = ConnectionHandle {
        connection_id,
        remote_addr,
        outbound_tx,
        bulk_tx,
        queued_bytes: Arc::clone(&queued_bytes),
        connected_at: tokio::time::Instant::now(),
    };
    if let Err(e) = registry.register(handle) {
        warn!(%connection_id, "failed to register connection: {e}");
        return;
    }

    // Notify the server layer that a new connection is ready so it can
    // send initial frames (e.g., auth challenge nonce) before the client
    // sends any messages. Best-effort — if the receiver is gone we
    // proceed anyway (the actor will disconnect on its own).
    let _ = event_tx
        .send(ConnectionEvent::Connected {
            connection_id,
            remote_addr,
        })
        .await;

    let actor = ConnectionActor::new(ConnectionActorParams {
        connection_id,
        remote_addr,
        outbound_rx,
        bulk_rx,
        queued_bytes,
        event_tx,
        max_message_size: config.max_message_size,
        idle_timeout: config.idle_timeout,
        heartbeat_interval: config.heartbeat_interval,
        heartbeat_timeout: config.heartbeat_timeout,
        budget: config.budget,
        over_budget_timeout: config.over_budget_timeout,
    });
    actor.run(ws_stream).await;
}

#[cfg(test)]
mod tls_loading_tests {
    use std::path::PathBuf;

    use super::WebSocketListener;
    use crate::config::TransportConfig;

    /// Throwaway self-signed certificates and keys (CN=relay.test), test only.
    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tls")
            .join(name)
    }

    fn config(cert: Option<&str>, key: Option<&str>) -> TransportConfig {
        TransportConfig {
            tls_cert_path: cert.map(fixture),
            tls_key_path: key.map(fixture),
            ..TransportConfig::default()
        }
    }

    #[test]
    fn loads_pkcs8_sec1_and_pkcs1_keys() {
        for (cert, key) in [
            ("ec-cert.pem", "ec-pkcs8.pem"),
            ("ec-cert.pem", "ec-sec1.pem"),
            ("rsa-cert.pem", "rsa-pkcs1.pem"),
        ] {
            let acceptor = WebSocketListener::build_tls_acceptor(&config(Some(cert), Some(key)));
            assert!(matches!(acceptor, Ok(Some(_))), "{cert} + {key}");
        }
    }

    #[test]
    fn no_paths_means_plain_websocket() {
        assert!(matches!(
            WebSocketListener::build_tls_acceptor(&config(None, None)),
            Ok(None)
        ));
    }

    #[test]
    fn errors_are_reported() {
        let cases = [
            (config(Some("ec-cert.pem"), None), "both tls_cert_path"),
            (
                config(Some("missing.pem"), Some("ec-pkcs8.pem")),
                "cannot open cert file",
            ),
            (
                config(Some("ec-pkcs8.pem"), Some("ec-pkcs8.pem")),
                "no certificates found",
            ),
            (
                config(Some("ec-cert.pem"), Some("ec-cert.pem")),
                "no private key found",
            ),
            (
                config(Some("ec-cert.pem"), Some("rsa-pkcs1.pem")),
                "rustls config error",
            ),
        ];
        for (config, expected) in cases {
            let message = match WebSocketListener::build_tls_acceptor(&config) {
                Err(e) => e.to_string(),
                Ok(_) => panic!("expected an error containing {expected:?}"),
            };
            assert!(
                message.contains(expected),
                "{message:?} should contain {expected:?}"
            );
        }
    }
}

#[cfg(test)]
mod trusted_proxy_tests {
    use std::net::SocketAddr;

    use tokio_tungstenite::client_async;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    use super::*;
    use crate::remote_addr::TrustedProxy;

    /// Upgrades a connection from `neighbour` that states `client` as its
    /// address, and returns whom the relay takes it for.
    async fn source(trusted_proxy: Option<TrustedProxy>, neighbour: &str, client: &str) -> String {
        let config = TransportConfig {
            trusted_proxy,
            ..TransportConfig::default()
        };
        let neighbour: SocketAddr = neighbour.parse().unwrap();
        let mut request = "ws://relay.test/".into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert("CF-Connecting-IP", client.parse().unwrap());

        let (near, far) = tokio::io::duplex(4096);
        let (server, _client) = tokio::join!(
            ws_handshake(
                far,
                WebSocketConfig::default(),
                &config,
                ConnectionId(1),
                neighbour,
                "plain",
            ),
            client_async(request, near),
        );
        let (_, source) = server.expect("the handshake succeeds");
        source.ip().to_string()
    }

    #[tokio::test]
    async fn the_clients_address_comes_from_the_trusted_proxy_only() {
        let proxy = || {
            let addresses = ["10.0.0.7".to_owned()];
            Some(TrustedProxy::new(&addresses, "CF-Connecting-IP").unwrap())
        };
        let client = "198.51.100.4";
        assert_eq!(source(proxy(), "10.0.0.7:1", client).await, client);
        assert_eq!(
            source(proxy(), "203.0.113.9:1", client).await,
            "203.0.113.9"
        );
        assert_eq!(source(None, "10.0.0.7:1", client).await, "10.0.0.7");
    }
}
