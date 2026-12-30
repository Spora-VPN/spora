//! The hello: what two peers say to each other first, once a carrier's
//! handshake is done, and how they prove the share's secret to each other.
//!
//! A hello names the sender's protocol generation ([`GENERATION`]) and its
//! capabilities, and leaves room for more. Both ends send one on every
//! carrier, so whatever the protocol gains later can be negotiated here
//! instead of guessed.
//!
//! # On the TLS carriers (QUIC, TLS over TCP)
//!
//! The client speaks first, on the stream that then carries the signaling:
//!
//! ```text
//! frame  := MAGIC(4) | body_len(2, BE) | body | proof(32)
//! body   := generation(1) | capabilities(4, BE) | extension*
//! extension := type(1) | len(2, BE) | value
//! ```
//!
//! The sharer checks the client's proof and answers with a frame of its own.
//! Unknown capability bits and extension types are ignored; anything a peer
//! must not ignore is a new generation.
//!
//! The proofs are what authenticates the session. Neither end sends the
//! secret: each sends an HMAC-SHA256 keyed by it over the session's
//! **binding**, a value both ends export from the TLS handshake they just
//! ran ([`BINDING_LABEL`]), and over everything said so far:
//!
//! ```text
//! client proof := HMAC(secret, CLIENT_ROLE | routing hash | binding | client frame without its proof)
//! sharer proof := HMAC(secret, SHARER_ROLE | routing hash | binding | client frame | sharer frame without its proof)
//! ```
//!
//! The binding is known only to the two ends of one handshake and differs for
//! every handshake, the offered and chosen key exchange included. So someone
//! in the middle, who has to run one handshake with each side, cannot carry a
//! proof from one to the other, and cannot make either side settle for a
//! weaker key exchange unnoticed. That holds for as long as the secret is
//! secret, whatever becomes of the certificate's signature. The secret being
//! proven and never sent, a session that is recorded gives it away to no one
//! later either.
//!
//! # A client from before hellos
//!
//! Such a client writes the share's 16-byte secret as the first bytes of the
//! stream and, through a relay, waits for one byte back. A sharer still
//! serves it, on a share that has a 16-byte secret: no other share's link is
//! one such a client reads ([`ShareIdentity::accepts_legacy_clients`]). So a
//! sharer reads 16 bytes before it knows which it has. A hello is never
//! shorter than that, and its first bytes are the secret only for someone
//! who holds it.
//!
//! A client never does the reverse: it does not fall back to sending the
//! secret, to any sharer. A sharer from before hellos does not get as far as
//! a hello: it has no key exchange a current client offers ([`crate::kx`]),
//! and the client reports the failed handshake as [`Reason::PeerOutdated`].
//! Were one to read a hello, it would take it for a wrong secret and close
//! saying so, which the client reports the same way.
//!
//! # On nz
//!
//! The Noise handshake mixes the secret in before anything else (`psk0`), so
//! both ends have proven it once the handshake is done and a hello carries no
//! proof there: the client's body is the payload of its first handshake
//! message, the sharer's leads its cert-auth message (see
//! [`crate::e2e_noise`]).

use ring::hmac;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::identity::{GENERATION, RoutingHash, Secret, ShareIdentity};
use crate::record::{Fault, Reason};

/// The label a session's binding is exported from the TLS handshake under
/// (RFC 8446, 7.5), with an empty context.
pub(crate) const BINDING_LABEL: &[u8] = b"EXPORTER-spora-hello-v1";
pub(crate) const BINDING_LEN: usize = 32;
/// A session's binding: see the module docs.
pub(crate) type Binding = [u8; BINDING_LEN];

/// The first bytes of a hello frame.
const MAGIC: [u8; 4] = [b's', b'p', b'H', 1];
/// `MAGIC | body_len`.
const HEAD_LEN: usize = MAGIC.len() + 2;
const PROOF_LEN: usize = 32;
/// `generation | capabilities`: what every body starts with.
const BODY_FIXED_LEN: usize = 5;
/// What a sharer reads before it knows whether a hello or a legacy client's
/// secret is coming: that secret's whole length.
const FIRST_READ: usize = Secret::LEGACY_LEN;

/// The detail of the fault a sharer refuses a non-hello with, and of the one
/// it refuses a hello's proof with: a carrier tells its client which it was.
pub(crate) const BAD_SECRET: &str = "bad secret";
pub(crate) const BAD_PROOF: &str = "bad proof of the secret";

const CLIENT_ROLE: &[u8] = b"spora hello v1 client\0";
const SHARER_ROLE: &[u8] = b"spora hello v1 sharer\0";

// A frame is never shorter than a sharer's first read.
const _: () = assert!(HEAD_LEN + BODY_FIXED_LEN + PROOF_LEN >= FIRST_READ);

/// What one end says of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hello {
    /// The sender's [`GENERATION`], 1 or more: generation 0 has no hello.
    pub generation: u8,
    /// Capability bits. None is defined yet; unknown ones are ignored.
    pub capabilities: u32,
}

impl Hello {
    /// This build's hello.
    pub(crate) fn ours() -> Self {
        Self {
            generation: GENERATION,
            capabilities: 0,
        }
    }

    /// The body: what nz carries as it is and a frame wraps.
    pub(crate) fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BODY_FIXED_LEN);
        out.push(self.generation);
        out.extend_from_slice(&self.capabilities.to_be_bytes());
        out
    }

    /// Parse a body. Extensions are walked, so a body that does not add up
    /// is refused, and skipped, this build knowing none.
    pub(crate) fn parse(body: &[u8]) -> Result<Self, Fault> {
        let bad = |what: &str| Fault::new(Reason::ProtocolViolation, format!("hello: {what}"));
        if body.len() < BODY_FIXED_LEN {
            return Err(bad("truncated"));
        }
        let generation = body[0];
        if generation == 0 {
            return Err(bad("generation 0"));
        }
        let capabilities = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
        let mut rest = &body[BODY_FIXED_LEN..];
        while !rest.is_empty() {
            if rest.len() < 3 {
                return Err(bad("truncated extension"));
            }
            let len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            if rest.len() < 3 + len {
                return Err(bad("truncated extension"));
            }
            rest = &rest[3 + len..];
        }
        Ok(Self {
            generation,
            capabilities,
        })
    }

    /// `MAGIC | body_len | body`: a frame without its proof.
    fn frame_head(&self) -> Vec<u8> {
        let body = self.body();
        let mut out = Vec::with_capacity(HEAD_LEN + body.len() + PROOF_LEN);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// The generation a session between this build and the sender runs at.
    pub(crate) fn session_generation(&self) -> u8 {
        self.generation.min(GENERATION)
    }
}

fn mac(
    secret: &Secret,
    role: &[u8],
    routing_hash: &RoutingHash,
    binding: &Binding,
    said: &[&[u8]],
) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(role);
    ctx.update(routing_hash);
    ctx.update(binding);
    for part in said {
        ctx.update(part);
    }
    ctx.sign()
}

/// What a client proves the secret with and holds the sharer to.
#[derive(Clone, Copy)]
pub struct ClientSide {
    pub secret: Secret,
    pub routing_hash: RoutingHash,
    /// The lowest generation the sharer may speak
    /// ([`crate::identity::Token::required_generation`]).
    pub required: u8,
}

impl ClientSide {
    /// The client of a link.
    pub fn of_token(token: &crate::identity::Token) -> Self {
        Self {
            secret: token.secret,
            routing_hash: token.routing_hash(),
            required: token.required_generation(),
        }
    }

    /// The client a share's own link makes (tests and the lab).
    pub fn of_share(identity: &ShareIdentity) -> Self {
        Self {
            secret: identity.secret,
            routing_hash: identity.routing_hash,
            required: identity.floor.max(1),
        }
    }
}

/// Client: send the hello with the proof of the secret, then read the
/// sharer's and check its proof. Returns the session's generation.
///
/// The caller bounds the time and, on a QUIC connection the far end closed
/// meanwhile, reads the close for what it says (see [`crate::e2e`]).
pub(crate) async fn present<R, W>(
    recv: &mut R,
    send: &mut W,
    client: &ClientSide,
    binding: &Binding,
) -> Result<u8, Fault>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut frame = Hello::ours().frame_head();
    let proof = mac(
        &client.secret,
        CLIENT_ROLE,
        &client.routing_hash,
        binding,
        &[&frame],
    );
    frame.extend_from_slice(proof.as_ref());
    send.write_all(&frame)
        .await
        .map_err(|e| Fault::new(Reason::SendFailed, format!("write hello: {e}")))?;
    send.flush()
        .await
        .map_err(|e| Fault::new(Reason::SendFailed, format!("write hello: {e}")))?;

    // A sharer that refuses the proof closes instead of answering, so a read
    // error here is the shape a refused link arrives in.
    let mut head = [0u8; HEAD_LEN];
    recv.read_exact(&mut head).await.map_err(|e| {
        Fault::new(
            Reason::AuthRejected,
            format!("hello not answered (bad or expired link?): {e}"),
        )
    })?;
    if head[..MAGIC.len()] != MAGIC {
        return Err(Fault::new(
            Reason::ProtocolViolation,
            "the answer to the hello is not a hello",
        ));
    }
    let body_len = u16::from_be_bytes([head[4], head[5]]) as usize;
    let mut rest = vec![0u8; body_len + PROOF_LEN];
    recv.read_exact(&mut rest)
        .await
        .map_err(|e| Fault::new(Reason::RecvFailed, format!("read hello: {e}")))?;
    let (body, their_proof) = rest.split_at(body_len);
    let expected = mac(
        &client.secret,
        SHARER_ROLE,
        &client.routing_hash,
        binding,
        &[&frame, &head, body],
    );
    if !bool::from(expected.as_ref().ct_eq(their_proof)) {
        return Err(Fault::new(
            Reason::ProofMismatch,
            "the far end did not prove it holds the link's secret",
        ));
    }
    // Parsed only now: nothing unauthenticated is read as a hello.
    let theirs = Hello::parse(body)?;
    if theirs.generation < client.required {
        return Err(Fault::new(
            Reason::PeerOutdated,
            format!(
                "the sharer speaks protocol generation {}, the link needs {}",
                theirs.generation, client.required
            ),
        ));
    }
    Ok(theirs.session_generation())
}

/// Sharer: read what the client presents, a hello with its proof or (on a
/// share that still serves such clients) a legacy client's secret, and
/// answer it. Returns the session's generation, 0 for a legacy client.
///
/// `legacy_ack` is the byte a legacy client waits for where it waits for one
/// (through a relay, not on a direct upgrade).
pub(crate) async fn accept<R, W>(
    recv: &mut R,
    send: &mut W,
    identity: &ShareIdentity,
    binding: &Binding,
    legacy_ack: Option<u8>,
) -> Result<u8, Fault>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let send_failed = |e: std::io::Error| Fault::new(Reason::SendFailed, format!("answer: {e}"));
    let mut first = [0u8; FIRST_READ];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| Fault::new(Reason::RecvFailed, format!("read hello: {e}")))?;

    // Constant-time, so the secret cannot be recovered by timing the answer.
    if identity.accepts_legacy_clients() && bool::from(first[..].ct_eq(identity.secret.as_bytes()))
    {
        if let Some(ack) = legacy_ack {
            send.write_all(&[ack]).await.map_err(send_failed)?;
            send.flush().await.map_err(send_failed)?;
        }
        return Ok(0);
    }
    if first[..MAGIC.len()] != MAGIC {
        return Err(Fault::new(Reason::AuthRejected, BAD_SECRET));
    }
    let body_len = u16::from_be_bytes([first[4], first[5]]) as usize;
    if body_len < BODY_FIXED_LEN {
        return Err(Fault::new(Reason::ProtocolViolation, "hello: truncated"));
    }
    let have = FIRST_READ - HEAD_LEN;
    let mut rest = vec![0u8; body_len + PROOF_LEN];
    rest[..have].copy_from_slice(&first[HEAD_LEN..]);
    recv.read_exact(&mut rest[have..])
        .await
        .map_err(|e| Fault::new(Reason::RecvFailed, format!("read hello: {e}")))?;
    let head = &first[..HEAD_LEN];
    let (body, proof) = rest.split_at(body_len);
    let expected = mac(
        &identity.secret,
        CLIENT_ROLE,
        &identity.routing_hash,
        binding,
        &[head, body],
    );
    if !bool::from(expected.as_ref().ct_eq(proof)) {
        return Err(Fault::new(Reason::AuthRejected, BAD_PROOF));
    }
    // Parsed only now: nothing unauthenticated is read as a hello.
    let theirs = Hello::parse(body)?;

    let mut answer = Hello::ours().frame_head();
    let tag = mac(
        &identity.secret,
        SHARER_ROLE,
        &identity.routing_hash,
        binding,
        &[head, body, proof, &answer],
    );
    answer.extend_from_slice(tag.as_ref());
    send.write_all(&answer).await.map_err(send_failed)?;
    send.flush().await.map_err(send_failed)?;
    Ok(theirs.session_generation())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn client_of(identity: &ShareIdentity) -> ClientSide {
        ClientSide::of_share(identity)
    }

    /// Run both ends over an in-memory stream, each with its own binding.
    async fn run(
        identity: &ShareIdentity,
        client: ClientSide,
        client_binding: Binding,
        sharer_binding: Binding,
    ) -> (Result<u8, Fault>, Result<u8, Fault>) {
        let (c, s) = duplex(4096);
        let (mut cr, mut cw) = tokio::io::split(c);
        let (mut sr, mut sw) = tokio::io::split(s);
        let sharer = async {
            let r = accept(&mut sr, &mut sw, identity, &sharer_binding, Some(1)).await;
            if r.is_err() {
                // What a sharer does on a refusal: close.
                drop(sw);
                drop(sr);
            }
            r
        };
        let client = present(&mut cr, &mut cw, &client, &client_binding);
        let (c, s) = tokio::join!(client, sharer);
        (c, s)
    }

    #[tokio::test]
    async fn both_ends_agree_on_the_generation() {
        let identity = ShareIdentity::generate();
        let b = [7u8; BINDING_LEN];
        let (c, s) = run(&identity, client_of(&identity), b, b).await;
        assert_eq!(c.unwrap(), GENERATION);
        assert_eq!(s.unwrap(), GENERATION);
    }

    #[tokio::test]
    async fn a_wrong_secret_is_refused_by_the_sharer() {
        let identity = ShareIdentity::generate();
        let mut client = client_of(&identity);
        client.secret = Secret::generate();
        let b = [7u8; BINDING_LEN];
        let (c, s) = run(&identity, client, b, b).await;
        assert_eq!(s.unwrap_err().reason, Reason::AuthRejected);
        assert_eq!(c.unwrap_err().reason, Reason::AuthRejected);
    }

    /// Someone in the middle runs two handshakes, so the two ends hold
    /// different bindings: the client's proof does not verify at the sharer.
    #[tokio::test]
    async fn a_proof_does_not_carry_to_another_session() {
        let identity = ShareIdentity::generate();
        let (c, s) = run(
            &identity,
            client_of(&identity),
            [1u8; BINDING_LEN],
            [2u8; BINDING_LEN],
        )
        .await;
        assert_eq!(s.unwrap_err().reason, Reason::AuthRejected);
        assert!(c.is_err());
    }

    /// The other half of that: a far end that answers without the secret
    /// (it replays a frame made for another session) is refused by the
    /// client.
    #[tokio::test]
    async fn a_sharer_without_the_secret_is_refused_by_the_client() {
        let identity = ShareIdentity::generate();
        let client = client_of(&identity);
        let (c, s) = duplex(4096);
        let (mut cr, mut cw) = tokio::io::split(c);
        let (mut sr, mut sw) = tokio::io::split(s);
        let impostor = async {
            let mut got = vec![0u8; HEAD_LEN + BODY_FIXED_LEN + PROOF_LEN];
            sr.read_exact(&mut got).await.unwrap();
            let mut answer = Hello::ours().frame_head();
            answer.extend_from_slice(&[0x5a; PROOF_LEN]);
            sw.write_all(&answer).await.unwrap();
        };
        let binding = [3u8; BINDING_LEN];
        let (r, ()) = tokio::join!(present(&mut cr, &mut cw, &client, &binding), impostor);
        assert_eq!(r.unwrap_err().reason, Reason::ProofMismatch);
    }

    #[tokio::test]
    async fn a_sharer_under_the_links_floor_is_refused() {
        let identity = ShareIdentity::generate();
        let mut client = client_of(&identity);
        client.required = GENERATION + 1;
        let b = [7u8; BINDING_LEN];
        let (c, s) = run(&identity, client, b, b).await;
        // The sharer has done its part; the client is the one that refuses.
        assert!(s.is_ok());
        assert_eq!(c.unwrap_err().reason, Reason::PeerOutdated);
    }

    /// A client from before hellos: the 16-byte secret, then the ack byte.
    #[tokio::test]
    async fn a_legacy_share_serves_a_client_that_sends_the_secret() {
        let identity = ShareIdentity::generate_legacy();
        let (c, s) = duplex(4096);
        let (mut cr, mut cw) = tokio::io::split(c);
        let (mut sr, mut sw) = tokio::io::split(s);
        let binding = [9u8; BINDING_LEN];
        let old_client = async {
            cw.write_all(identity.secret.as_bytes()).await.unwrap();
            let mut ack = [0u8; 1];
            cr.read_exact(&mut ack).await.unwrap();
            ack[0]
        };
        let (ack, r) = tokio::join!(
            old_client,
            accept(&mut sr, &mut sw, &identity, &binding, Some(0x01))
        );
        assert_eq!(ack, 0x01);
        assert_eq!(r.unwrap(), 0);
    }

    /// The same share serves a client that says hello, at generation 1.
    #[tokio::test]
    async fn a_legacy_share_serves_a_hello_too() {
        let identity = ShareIdentity::generate_legacy();
        let b = [7u8; BINDING_LEN];
        let (c, s) = run(&identity, client_of(&identity), b, b).await;
        assert_eq!(c.unwrap(), GENERATION);
        assert_eq!(s.unwrap(), GENERATION);
    }

    /// No share made since takes the secret itself, not even its first 16
    /// bytes.
    #[tokio::test]
    async fn a_new_share_refuses_the_secret_itself() {
        let identity = ShareIdentity::generate();
        let (c, s) = duplex(4096);
        let (_cr, mut cw) = tokio::io::split(c);
        let (mut sr, mut sw) = tokio::io::split(s);
        let binding = [9u8; BINDING_LEN];
        cw.write_all(identity.secret.as_bytes()).await.unwrap();
        let r = accept(&mut sr, &mut sw, &identity, &binding, Some(0x01)).await;
        assert_eq!(r.unwrap_err().reason, Reason::AuthRejected);
    }

    #[test]
    fn a_body_with_extensions_this_build_does_not_know_parses() {
        let mut body = Hello {
            generation: 3,
            capabilities: 0x8000_0001,
        }
        .body();
        body.extend_from_slice(&[0x42, 0, 3, 1, 2, 3]);
        body.extend_from_slice(&[0x43, 0, 0]);
        let h = Hello::parse(&body).unwrap();
        assert_eq!(h.generation, 3);
        assert_eq!(h.capabilities, 0x8000_0001);
        assert_eq!(h.session_generation(), GENERATION);

        // One that does not add up is refused.
        body.extend_from_slice(&[0x44, 0, 9, 1]);
        assert!(Hello::parse(&body).is_err());
        assert!(Hello::parse(&[0, 0, 0, 0, 0]).is_err(), "generation 0");
        assert!(Hello::parse(&[1, 0, 0]).is_err(), "truncated");
    }
}
