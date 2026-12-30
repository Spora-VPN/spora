//! The key exchange of the end-to-end TLS handshakes (the QUIC and the TLS
//! carriers; nz has its own, see [`crate::e2e_noise`]).
//!
//! From protocol generation 1 it is X25519MLKEM768, the hybrid of X25519 and
//! ML-KEM-768: a session's keys stay secret unless both are broken, so
//! traffic recorded today is not readable by whoever can break X25519 later.
//!
//! - **A client offers the hybrid and nothing else.** There is no classical
//!   group to fall back to and so none to be pushed back to; a sharer that
//!   has none in common (one from before generation 1) refuses the handshake,
//!   which the client reports as [`Reason::PeerOutdated`].
//! - **A sharer accepts the hybrid alone**, except on a share from before
//!   generation 1 ([`ShareIdentity::accepts_legacy_clients`]), where plain
//!   X25519 stays beside it for the clients that have that share's link and
//!   know nothing else. The server takes the first group in the client's
//!   order that it has, and a current client lists only the hybrid, so
//!   having X25519 there does nothing to a current client's session.
//!
//! The hybrid comes from aws-lc-rs (ring has no ML-KEM). Everything else in
//! the handshake, the ciphers and the signature checks, stays ring's, as in
//! the rest of the core.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

use crate::identity::ShareIdentity;
use crate::record::{Fault, Reason};

/// TLS 1.3 only: the hybrid exists in no other version, and the hello's
/// binding ([`crate::hello`]) is that version's exporter.
pub(crate) const VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn hybrid() -> &'static dyn rustls::crypto::SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
}

/// The provider of a client's handshakes.
pub(crate) fn client() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![hybrid()],
        ..rustls::crypto::ring::default_provider()
    })
}

/// The provider of the handshakes a share answers.
pub(crate) fn sharer(identity: &ShareIdentity) -> Arc<CryptoProvider> {
    let mut kx_groups = vec![hybrid()];
    if identity.accepts_legacy_clients() {
        kx_groups.push(rustls::crypto::ring::kx_group::X25519);
    }
    Arc::new(CryptoProvider {
        kx_groups,
        ..rustls::crypto::ring::default_provider()
    })
}

/// The provider for TLS to servers that are not Spora ends (the device API
/// behind its fronts): the hybrid first, so a server that has it uses it,
/// and ring's classical groups after it for one that does not. Unlike a
/// tunnel's ends, such a server is not ours to hold to the hybrid.
pub fn web_client() -> Arc<CryptoProvider> {
    let ring = rustls::crypto::ring::default_provider();
    let mut kx_groups = vec![hybrid()];
    kx_groups.extend(ring.kx_groups.iter().copied());
    Arc::new(CryptoProvider { kx_groups, ..ring })
}

/// What an end from before generation 1 runs its handshakes with (tests).
#[cfg(test)]
pub(crate) fn before_generation_1() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The TLS alert an end answers with when the two have no key exchange in
/// common (`handshake_failure`), and its code as a QUIC crypto error.
const HANDSHAKE_FAILURE: u8 = 40;
pub(crate) const QUIC_HANDSHAKE_FAILURE: u64 = 0x0100 + HANDSHAKE_FAILURE as u64;

/// What a handshake refused for want of a common key exchange is reported
/// as: the far end is a Spora from before generation 1 (or, to a sharer, a
/// client that offered a new share no hybrid).
pub(crate) fn outdated(detail: impl std::fmt::Display) -> Fault {
    Fault::new(
        Reason::PeerOutdated,
        format!(
            "no key exchange in common: the far end runs a Spora from before protocol \
             generation 1 and needs an update ({detail})"
        ),
    )
}

/// Whether `e` is a TLS handshake refused for want of anything in common,
/// seen from either end: the alert as received, or the refusal as made.
pub(crate) fn is_incompatible(e: &rustls::Error) -> bool {
    matches!(
        e,
        rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
            | rustls::Error::PeerIncompatible(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    fn names(p: &CryptoProvider) -> Vec<NamedGroup> {
        p.kx_groups.iter().map(|g| g.name()).collect()
    }

    #[test]
    fn a_client_offers_the_hybrid_alone() {
        assert_eq!(names(&client()), [NamedGroup::X25519MLKEM768]);
    }

    #[test]
    fn a_share_keeps_x25519_only_for_clients_from_before_generation_1() {
        assert_eq!(
            names(&sharer(&ShareIdentity::generate())),
            [NamedGroup::X25519MLKEM768]
        );
        assert_eq!(
            names(&sharer(&ShareIdentity::generate_legacy())),
            [NamedGroup::X25519MLKEM768, NamedGroup::X25519]
        );
    }

    #[test]
    fn a_web_client_prefers_the_hybrid_and_keeps_the_classical_groups() {
        let groups = names(&web_client());
        assert_eq!(groups[0], NamedGroup::X25519MLKEM768);
        assert!(groups[1..].contains(&NamedGroup::X25519));
        assert!(groups[1..].contains(&NamedGroup::secp256r1));
    }

    /// One TLS handshake in memory, as a web client and a web server run it
    /// (any protocol version both have); the group they settled on.
    fn handshake(client: Arc<CryptoProvider>, server: Arc<CryptoProvider>) -> NamedGroup {
        let identity = ShareIdentity::generate();
        let server_config = rustls::ServerConfig::builder_with_provider(server)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert_der()], identity.key_der())
            .unwrap();
        let verifier = Arc::new(crate::identity::CertHashVerifier::new(
            identity.cert_hash,
            client.clone(),
        ));
        let client_config = rustls::ClientConfig::builder_with_provider(client)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("api.example").unwrap();
        let mut c = rustls::ClientConnection::new(Arc::new(client_config), name).unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        while c.is_handshaking() || s.is_handshaking() {
            let mut to_server = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut to_server).unwrap();
            }
            let mut rest = &to_server[..];
            while !rest.is_empty() {
                s.read_tls(&mut rest).unwrap();
                s.process_new_packets().unwrap();
            }
            let mut to_client = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut to_client).unwrap();
            }
            let mut rest = &to_client[..];
            while !rest.is_empty() {
                c.read_tls(&mut rest).unwrap();
                c.process_new_packets().unwrap();
            }
        }
        c.negotiated_key_exchange_group().unwrap().name()
    }

    /// The device API's client against a server that has the hybrid, and
    /// against one that has only the classical groups: the second costs a
    /// round trip more (the server asks for another key share) and works.
    #[test]
    fn a_web_client_gets_the_hybrid_where_the_server_has_it_and_x25519_where_not() {
        assert_eq!(
            handshake(web_client(), sharer(&ShareIdentity::generate())),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            handshake(web_client(), before_generation_1()),
            NamedGroup::X25519
        );
    }
}
