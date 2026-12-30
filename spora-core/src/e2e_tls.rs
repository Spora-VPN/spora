//! End-to-end TLS between two peers over a byte stream — the stream-native
//! carrier's E2E layer (used by the TCP/TLS relay in `carrier`).
//!
//! This mirrors `e2e.rs` (the QUIC path) but over a plain `AsyncRead + AsyncWrite`
//! stream instead of QUIC datagrams: the SAME cert pinning
//! (`CertHashVerifier`), the SAME identity cert, and the SAME hello exchange
//! proving the share's secret both ways ([`crate::hello`]), bound to this TLS
//! session. On success both ends wrap the TLS stream in a framed
//! `StreamPeerTransport` of IP packets.
//!
//! The relay only forwards these encrypted bytes (it holds no keys), so the TLS
//! here is genuinely end-to-end: the peer is pinned to the routing key and
//! proves the secret, exactly as on the QUIC path — the relay is never trusted.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::hello::{self, Binding, ClientSide};
use crate::identity::{CertHash, CertHashVerifier, ShareIdentity};
use crate::kx;
use crate::record::{Fault, Reason};
use crate::transport::IpTransport;
use crate::transport::stream::StreamPeerTransport;

/// Present as HTTP/3 rather than a product token (matches `e2e.rs`).
const E2E_ALPN: &[u8] = b"h3";
/// rustls verification name; SNI is suppressed and the verifier ignores it.
const SERVER_NAME: &str = "spora.peer";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Byte the server writes once the secret of a client from before hellos
/// verifies (mirrors `e2e::AUTH_ACK`).
const AUTH_ACK: u8 = 0x01;

/// The TLS error inside what tokio-rustls hands back from a handshake.
fn tls_error(e: &std::io::Error) -> Option<&rustls::Error> {
    e.get_ref()?.downcast_ref::<rustls::Error>()
}

/// The session's binding for the hello proofs, exported from the TLS
/// handshake. TLS 1.3 only: its exporter covers the whole handshake, and
/// both ends have always offered it (the key exchange a hello stands for
/// exists in no other version).
fn binding(
    conn: &rustls::CommonState,
    export: impl FnOnce(Binding) -> Result<Binding, rustls::Error>,
) -> Result<Binding, Fault> {
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(Fault::new(
            Reason::HandshakeRejected,
            "the far end did not negotiate TLS 1.3",
        ));
    }
    export([0u8; hello::BINDING_LEN]).map_err(|e| {
        Fault::new(
            Reason::CryptoError,
            format!("keying material for the hello: {e}"),
        )
    })
}

/// Server (A): TLS-accept `stream` with the identity cert, exchange hellos
/// (or take the secret of a client from before them, on a share that serves
/// such clients), and return the IP-packet transport with the session's
/// protocol generation.
pub async fn accept<S>(stream: S, identity: &ShareIdentity) -> Result<(IpTransport, u8), Fault>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(kx::sharer(identity))
        .with_protocol_versions(kx::VERSIONS)
        .map_err(|e| Fault::new(Reason::CryptoError, format!("tls server version: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert_der()], identity.key_der())
        .map_err(|e| Fault::new(Reason::CryptoError, format!("tls server config: {e}")))?;
    server_crypto.alpn_protocols = vec![E2E_ALPN.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_crypto));

    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| {
            Fault::new(
                Reason::HandshakeTimeout,
                format!("tls accept timed out after {HANDSHAKE_TIMEOUT:?}"),
            )
        })?
        .map_err(|e| match tls_error(&e) {
            Some(tls) if kx::is_incompatible(tls) => kx::outdated(tls),
            _ => Fault::new(Reason::HandshakeRejected, format!("tls accept: {e}")),
        })?;

    // The hello exchange, mirroring e2e::authenticate_incoming. A refused
    // client gets the stream closed (dropped here) instead of an answer.
    let binding = {
        let conn = tls.get_ref().1;
        binding(conn, |out| {
            conn.export_keying_material(out, hello::BINDING_LABEL, None)
        })?
    };
    let generation = tokio::time::timeout(AUTH_TIMEOUT, async {
        let (mut recv, mut send) = tokio::io::split(&mut tls);
        hello::accept(&mut recv, &mut send, identity, &binding, Some(AUTH_ACK)).await
    })
    .await
    .map_err(|_| {
        Fault::new(
            Reason::AuthTimeout,
            format!("hello timed out after {AUTH_TIMEOUT:?}"),
        )
    })??;
    Ok((Box::new(StreamPeerTransport::new(tls)), generation))
}

/// Client (B): TLS-connect over `stream` pinning the server cert to
/// `cert_hash`, exchange hellos, and return the transport with the session's
/// protocol generation.
pub async fn connect<S>(
    stream: S,
    cert_hash: CertHash,
    client: &ClientSide,
) -> Result<(IpTransport, u8), Fault>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_with(stream, cert_hash, client, kx::client()).await
}

async fn connect_with<S>(
    stream: S,
    cert_hash: CertHash,
    client: &ClientSide,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<(IpTransport, u8), Fault>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let verifier = Arc::new(CertHashVerifier::new(cert_hash, provider.clone()));
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(kx::VERSIONS)
        .map_err(|e| Fault::new(Reason::CryptoError, format!("tls client version: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![E2E_ALPN.to_vec()];
    // Pin is by routing key (cert fingerprint); the server name carries no
    // security weight, so suppress SNI (matches the QUIC client).
    client_crypto.enable_sni = false;
    let connector = TlsConnector::from(Arc::new(client_crypto));
    let name = rustls::pki_types::ServerName::try_from(SERVER_NAME)
        .map_err(|e| Fault::new(Reason::Misconfigured, format!("server name: {e}")))?;

    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, stream))
        .await
        .map_err(|_| {
            Fault::new(
                Reason::HandshakeTimeout,
                format!("tls connect timed out after {HANDSHAKE_TIMEOUT:?}"),
            )
        })?
        .map_err(|e| match tls_error(&e) {
            // A sharer from before generation 1 has no key exchange we offer.
            Some(tls) if kx::is_incompatible(tls) => kx::outdated(tls),
            // The pinned-certificate check fails here too; rustls does not
            // hand back a distinguishable error, so this cannot claim more
            // than "the handshake was refused".
            _ => Fault::new(
                Reason::HandshakeRejected,
                format!("tls connect (cert pin/handshake): {e}"),
            ),
        })?;

    let binding = {
        let conn = tls.get_ref().1;
        binding(conn, |out| {
            conn.export_keying_material(out, hello::BINDING_LABEL, None)
        })?
    };
    let generation = tokio::time::timeout(AUTH_TIMEOUT, async {
        let (mut recv, mut send) = tokio::io::split(&mut tls);
        hello::present(&mut recv, &mut send, client, &binding).await
    })
    .await
    .map_err(|_| {
        Fault::new(
            Reason::AuthTimeout,
            format!("hello timed out after {AUTH_TIMEOUT:?}"),
        )
    })??;
    Ok((Box::new(StreamPeerTransport::new(tls)), generation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};

    fn client_of(identity: &ShareIdentity) -> ClientSide {
        ClientSide::of_share(identity)
    }

    #[tokio::test]
    async fn e2e_tls_handshake_auth_and_ip_round_trip() {
        let _ = env_logger::builder().is_test(true).try_init();
        let identity = ShareIdentity::generate();
        let pin = identity.cert_hash;
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        let server_id = identity.clone();
        let server = tokio::spawn(async move { accept(server_io, &server_id).await });
        let (mut client, generation) = connect(client_io, pin, &client_of(&identity))
            .await
            .expect("client connects");
        let (mut server, served_at) = server.await.unwrap().expect("server accepts");
        assert_eq!(generation, crate::identity::GENERATION);
        assert_eq!(served_at, crate::identity::GENERATION);

        let up = vec![0x45u8, 0, 0, 0x14, 1, 2, 3, 4];
        client.send(up.clone()).await.unwrap();
        assert_eq!(server.next().await.unwrap().unwrap(), up);

        let down = vec![0x45u8, 0, 0, 0x14, 9, 9, 9, 9];
        server.send(down.clone()).await.unwrap();
        assert_eq!(client.next().await.unwrap().unwrap(), down);
    }

    #[tokio::test]
    async fn e2e_tls_rejects_a_bad_secret() {
        let _ = env_logger::builder().is_test(true).try_init();
        let identity = ShareIdentity::generate();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_id = identity.clone();
        let server = tokio::spawn(async move { accept(server_io, &server_id).await });

        let mut bad = client_of(&identity);
        bad.secret = crate::identity::Secret::generate();
        let r = connect(client_io, identity.cert_hash, &bad).await;
        assert!(r.is_err(), "client must not get an answer for a bad secret");
        assert!(
            server.await.unwrap().is_err(),
            "server must reject the bad secret"
        );
    }

    /// The TLS handshake of a client from before generation 1: ring's key
    /// exchanges, any TLS version.
    async fn connect_before_generation_1(
        identity: &ShareIdentity,
        io: tokio::io::DuplexStream,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
        let provider = kx::before_generation_1();
        let verifier = Arc::new(CertHashVerifier::new(identity.cert_hash, provider.clone()));
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = vec![E2E_ALPN.to_vec()];
        config.enable_sni = false;
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).unwrap();
        TlsConnector::from(Arc::new(config)).connect(name, io).await
    }

    /// A client from before hellos, on a share that serves such clients:
    /// X25519, the 16-byte secret, the ack byte, generation 0.
    #[tokio::test]
    async fn e2e_tls_serves_a_client_from_before_hellos_on_a_legacy_share() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = env_logger::builder().is_test(true).try_init();
        let identity = ShareIdentity::generate_legacy();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_id = identity.clone();
        let server = tokio::spawn(async move { accept(server_io, &server_id).await });

        let mut tls = connect_before_generation_1(&identity, client_io)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519
        );
        tls.write_all(identity.secret.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut ack = [0u8; 1];
        tls.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], AUTH_ACK);
        let (_transport, generation) = server.await.unwrap().expect("server accepts");
        assert_eq!(generation, 0);
    }

    /// The same share gives a current client the hybrid: having X25519
    /// beside it for old clients changes nothing for one that offers only
    /// the hybrid.
    #[tokio::test]
    async fn e2e_tls_a_legacy_share_serves_a_current_client_at_its_generation() {
        let identity = ShareIdentity::generate_legacy();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_id = identity.clone();
        let server = tokio::spawn(async move { accept(server_io, &server_id).await });
        let (_client, generation) = connect(client_io, identity.cert_hash, &client_of(&identity))
            .await
            .expect("client connects");
        assert_eq!(generation, crate::identity::GENERATION);
        let (_server, served_at) = server.await.unwrap().expect("server accepts");
        assert_eq!(served_at, crate::identity::GENERATION);
    }

    /// What every handshake of a current client negotiates.
    #[tokio::test]
    async fn e2e_tls_the_key_exchange_is_the_hybrid() {
        let identity = ShareIdentity::generate();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let provider = kx::sharer(&identity);
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(kx::VERSIONS)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert_der()], identity.key_der())
            .unwrap();
        config.alpn_protocols = vec![E2E_ALPN.to_vec()];
        let server =
            tokio::spawn(
                async move { TlsAcceptor::from(Arc::new(config)).accept(server_io).await },
            );

        let provider = kx::client();
        let verifier = Arc::new(CertHashVerifier::new(identity.cert_hash, provider.clone()));
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(kx::VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = vec![E2E_ALPN.to_vec()];
        config.enable_sni = false;
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).unwrap();
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, client_io)
            .await
            .unwrap();
        for group in [
            tls.get_ref().1.negotiated_key_exchange_group(),
            server
                .await
                .unwrap()
                .unwrap()
                .get_ref()
                .1
                .negotiated_key_exchange_group(),
        ] {
            assert_eq!(group.unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
        }
    }

    /// No client from before generation 1 has a link to a share made since,
    /// and such a share has no key exchange for one.
    #[tokio::test]
    async fn e2e_tls_a_new_share_has_no_key_exchange_for_an_old_client() {
        let identity = ShareIdentity::generate();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_id = identity.clone();
        let server = tokio::spawn(async move { accept(server_io, &server_id).await });
        assert!(
            connect_before_generation_1(&identity, client_io)
                .await
                .is_err()
        );
        let err = server.await.unwrap().err().expect("refused");
        assert_eq!(err.reason, Reason::PeerOutdated, "{err}");
    }

    /// A sharer from before generation 1 has no key exchange a current
    /// client offers: the client is told what that means, and nothing of
    /// the secret has gone out.
    #[tokio::test]
    async fn e2e_tls_a_sharer_from_before_generation_1_is_reported_outdated() {
        let identity = ShareIdentity::generate_legacy();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut config = rustls::ServerConfig::builder_with_provider(kx::before_generation_1())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert_der()], identity.key_der())
            .unwrap();
        config.alpn_protocols = vec![E2E_ALPN.to_vec()];
        let server =
            tokio::spawn(
                async move { TlsAcceptor::from(Arc::new(config)).accept(server_io).await },
            );
        let err = connect(client_io, identity.cert_hash, &client_of(&identity))
            .await
            .err()
            .expect("refused");
        assert_eq!(err.reason, Reason::PeerOutdated, "{err}");
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn e2e_tls_client_rejects_a_mismatched_cert_hash() {
        let _ = env_logger::builder().is_test(true).try_init();
        // Server presents A's cert; the client pins B's (different) cert hash.
        let a = ShareIdentity::generate();
        let b = ShareIdentity::generate();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { accept(server_io, &a).await });

        let r = connect(client_io, b.cert_hash, &client_of(&b)).await;
        assert!(
            r.is_err(),
            "cert pinning must reject a mismatched cert hash"
        );
        let _ = server.await;
    }
}
