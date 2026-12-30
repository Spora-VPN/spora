//! Client-side relay protocols ("carriers"): pluggable ways to reach a peer.
//!
//! Each [`RelayClient`] reaches a peer over one relay protocol and returns an
//! authenticated, end-to-end-encrypted [`PeerSession`]. The postcondition is
//! *always* an end-to-end channel — the far end is pinned to the routing key
//! (its self-signed cert's fingerprint) and proves the secret — so the relay is
//! never trusted, in any protocol.
//!
//! Carriers today:
//! - `UdpQuic` — the dumb UDP relay carrying end-to-end QUIC (the default).
//! - `Direct` — relay-less: dial the sharer's own listener (same QUIC dial).
//! - `TcpTls` — a TCP relay carrying end-to-end TLS (stream-native, for
//!   transport diversity). Its E2E is `e2e_tls` over a `StreamPeerTransport`,
//!   NOT QUIC-over-a-stream.
//! - `NoiseUdp` — the dumb UDP relay carrying an end-to-end Noise datagram
//!   session, for networks that fingerprint or throttle QUIC.
//!
//! QUIC carriers retain a quinn connection for dynamic MTU; QUIC and Noise
//! relay carriers yield a signal channel for hole-punch upgrade. Stream
//! carriers have neither (no upgrade, fixed MTU).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use quinn::Connection;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::e2e::{E2eSession, client_authenticate, client_handshake, client_start};
use crate::e2e_tls;
use crate::hello::ClientSide;
use crate::identity::{CertHash, RelayProtocol};
use crate::record::{Carrier, Fault, PathKind, Reason, Recorder, StepHandle, StepKind};
use crate::signal::SignalChannel;
use crate::transport::IpTransport;
use crate::{SocketProtector, Timings, bind_local_udp, check_udp_route};

/// Tunnel MTU reported for a stream carrier. A byte stream has no per-packet
/// datagram limit (framing + TCP handle any size), but the inner netstack still
/// needs an MTU; a conservative value keeps the inner TCP MSS sane end to end.
pub(crate) const STREAM_TUNNEL_MTU: u16 = 1400;

/// An established, end-to-end-authenticated peer session — carrier-agnostic.
pub(crate) struct PeerSession {
    pub transport: IpTransport,
    /// Remote address of the bootstrap connection (the relay, or the peer for
    /// `Direct`) — used for events and the connection log.
    pub remote_addr: SocketAddr,
    /// The QUIC connection when the carrier is QUIC — read for the dynamic
    /// PMTUD MTU. `None` for stream/Noise carriers, which use `fixed_mtu`.
    pub quic_conn: Option<Connection>,
    /// The hole-punch signal channel, when the carrier supports a direct upgrade
    /// (QUIC or Noise). `None` for `TcpTls`. Its variant also tells the upgrade
    /// which carrier to rebuild the direct path with.
    pub signal: Option<SignalChannel>,
    /// Fixed tunnel MTU to report when there is no QUIC connection to read a
    /// PMTUD-converged datagram size from (stream and Noise carriers). Ignored
    /// when `quic_conn` is `Some` (PMTUD drives the MTU there).
    pub fixed_mtu: u16,
    /// The protocol generation the two ends run the session at
    /// ([`crate::identity::GENERATION`]).
    pub generation: u8,
}

impl PeerSession {
    /// Which carrier this session arrived on. The carrier is implicit in
    /// which fields are set — QUIC brings a connection, nz brings a Noise
    /// signal channel, a stream carrier brings neither — so the mapping is
    /// written down once, here.
    pub fn carrier(&self) -> Carrier {
        match (&self.quic_conn, &self.signal) {
            (Some(_), _) => Carrier::Quic,
            (None, Some(sig)) if sig.is_noise() => Carrier::NoiseUdp,
            (None, Some(_)) => Carrier::Quic,
            (None, None) => Carrier::TcpTls,
        }
    }

    /// Wrap an established QUIC end-to-end session.
    pub fn from_quic(session: E2eSession) -> Self {
        let E2eSession {
            conn,
            transport,
            signal,
            generation,
        } = session;
        Self {
            remote_addr: conn.remote_address(),
            transport: Box::new(transport),
            quic_conn: Some(conn),
            signal: Some(signal),
            fixed_mtu: STREAM_TUNNEL_MTU, // unused: PMTUD drives a QUIC session's MTU
            generation,
        }
    }
}

/// Inputs a client-side dial needs. `target` is the relay's address for relayed
/// protocols, or the peer's own address for `Direct`.
pub(crate) struct DialCtx<'a> {
    pub target: SocketAddr,
    /// The sharer's device, as the URL names it: what the handshake pins.
    pub cert_hash: CertHash,
    /// The link's secret, what the far end is held to, and where the relay
    /// routes us (`client.routing_hash`: the DCID, the nz prefix, the CONNECT
    /// key).
    pub client: ClientSide,
    pub protector: &'a SocketProtector,
    pub timings: &'a Timings,
    /// Where this dial's steps are written. Classification has to happen
    /// here, at the innermost site: by the time an error has been flattened
    /// into the caller's `io::Error` its kind is already gone.
    pub rec: &'a Recorder,
}

pub(crate) type SessionFut<'a> =
    Pin<Box<dyn Future<Output = Result<PeerSession, Fault>> + Send + 'a>>;

/// A client-side relay protocol: given a target, establish an authenticated
/// end-to-end session with the peer.
pub(crate) trait RelayClient: Send + Sync {
    fn dial<'a>(&'a self, ctx: DialCtx<'a>) -> SessionFut<'a>;
}

/// Whether a dial of this protocol may run beside another attempt of the
/// same dial (see `dial_relays`): only where the client sees the handshake
/// finish before anything proves the secret, so that it can prove the
/// secret on one attempt alone. The QUIC carriers ([`quic_start`]) do. nz
/// proves the secret in its first message (the pre-shared key), and the
/// TCP carrier dials in one go, so those run alone.
pub(crate) fn may_overlap(protocol: RelayProtocol) -> bool {
    matches!(protocol, RelayProtocol::UdpQuic | RelayProtocol::Direct)
}

/// The dialer for a protocol.
pub(crate) fn relay_client_for(protocol: RelayProtocol) -> Box<dyn RelayClient> {
    match protocol {
        RelayProtocol::UdpQuic => Box::new(UdpQuicRelayClient),
        RelayProtocol::Direct => Box::new(DirectRelayClient),
        RelayProtocol::TcpTls => Box::new(TcpTlsRelayClient),
        RelayProtocol::NoiseUdp => Box::new(NoiseUdpRelayClient),
    }
}

/// A QUIC dial (UDP relay or Direct) whose first Initial is out, and nothing
/// secret yet: [`client_handshake`] completes it, and only then does the
/// caller decide whether to prove the secret there ([`client_authenticate`]).
pub(crate) struct QuicStart {
    pub connecting: quinn::Connecting,
    /// The dial's `handshake` step, started: it covers the authentication
    /// too, and the caller concludes it.
    pub handshake: StepHandle,
}

/// The first half of a QUIC dial (UDP relay + Direct): bind a local UDP
/// socket in the target's family, pin the cert to `cert_hash`, send the first
/// Initial. `rk_dcid` gives that Initial the relay's routing ID (the routing
/// prefix and a random tail, see `e2e::client_endpoint_with_dcid`): required
/// on the relay path, where it is how the dumb relay routes the Initial; a
/// Direct dial keeps quinn's random ID.
pub(crate) fn quic_start(ctx: &DialCtx<'_>, rk_dcid: bool) -> Result<QuicStart, Fault> {
    let path = if rk_dcid {
        PathKind::Relay
    } else {
        PathKind::DirectAdvertised
    };
    let bind = ctx.rec.step(StepKind::SocketBind).via(ctx.target);
    // quinn would take an unroutable target's send errors for loss and wait
    // out the handshake timeout; the route check fails such a dial at once.
    let std_socket = match bind_local_udp(ctx.protector, ctx.target)
        .and_then(|s| check_udp_route(ctx.protector, ctx.target).map(|()| s))
    {
        Ok(s) => {
            match s.local_addr() {
                Ok(a) => bind.local(a).ok(),
                Err(_) => bind.ok(),
            }
            s
        }
        Err(e) => {
            bind.fail_with(&e);
            return Err(e);
        }
    };
    let endpoint = crate::e2e::client_endpoint_with_dcid(
        std_socket,
        ctx.cert_hash,
        ctx.client.routing_hash,
        ctx.timings,
        rk_dcid,
    )?;
    // Handshake and authentication are one step: the codes they fail with
    // already tell them apart.
    let handshake = ctx
        .rec
        .step_now(StepKind::Handshake)
        .via(ctx.target)
        .carrier(Carrier::Quic)
        .path(path);
    match client_start(&endpoint, ctx.target) {
        Ok(connecting) => Ok(QuicStart {
            connecting,
            handshake,
        }),
        Err(e) => {
            handshake.fail_with(&e);
            Err(e)
        }
    }
}

/// A whole QUIC dial in one go (see [`quic_start`]): the handshake within
/// the dial's `relay_dial_timeout`, then the hellos.
async fn quic_dial(ctx: DialCtx<'_>, rk_dcid: bool) -> Result<PeerSession, Fault> {
    let QuicStart {
        connecting,
        handshake,
    } = quic_start(&ctx, rk_dcid)?;
    let budget = ctx.timings.relay_dial_timeout;
    let result = match tokio::time::timeout(budget, client_handshake(connecting, || {})).await {
        Ok(Ok(conn)) => client_authenticate(conn, &ctx.client).await,
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Fault::new(
            Reason::HandshakeTimeout,
            format!("QUIC client handshake timed out after {budget:?}"),
        )),
    };
    match result {
        Ok(session) => {
            handshake.peer(session.conn.remote_address()).ok();
            Ok(PeerSession::from_quic(session))
        }
        Err(e) => {
            handshake.fail_with(&e);
            Err(e)
        }
    }
}

/// TCP/TLS relay dial: connect to the relay, send the CONNECT preamble (routing
/// key), then run the end-to-end TLS handshake + hellos over the spliced stream.
async fn tcp_tls_dial(ctx: DialCtx<'_>) -> Result<PeerSession, Fault> {
    let connect = ctx
        .rec
        .step_now(StepKind::SocketBind)
        .via(ctx.target)
        .carrier(Carrier::TcpTls);
    let mut tcp = match TcpStream::connect(ctx.target).await {
        Ok(t) => {
            connect.ok();
            t
        }
        Err(e) => {
            let f = Fault::from_io(&e).context(&format!("tcp connect {}", ctx.target));
            connect.fail_with(&f);
            return Err(f);
        }
    };
    let _ = tcp.set_nodelay(true);
    protect_tcp(ctx.protector, &tcp);
    // Clients do not authenticate to relays: their auth is the E2E secret.
    tcp.write_all(&relay_client::tcp::build_connect(&ctx.client.routing_hash))
        .await
        .map_err(|e| Fault::from_io(&e).context("tcp preamble write"))?;
    // End-to-end TLS (pinned to cert_hash) + hellos over the spliced stream.
    // The relay forwards ciphertext only; this is the E2E channel.
    let hs = ctx
        .rec
        .step_now(StepKind::Handshake)
        .via(ctx.target)
        .carrier(Carrier::TcpTls)
        .path(PathKind::Relay);
    let (transport, generation) = match e2e_tls::connect(tcp, ctx.cert_hash, &ctx.client).await {
        Ok(t) => {
            hs.ok();
            t
        }
        Err(e) => {
            hs.fail_with(&e);
            return Err(e);
        }
    };
    Ok(PeerSession {
        transport,
        remote_addr: ctx.target,
        quic_conn: None,
        signal: None,
        fixed_mtu: STREAM_TUNNEL_MTU,
        generation,
    })
}

/// Noise UDP relay dial: bind a local UDP socket in the relay's family, run the
/// NNpsk0 handshake to the sharer through the relay (routed by `routing_hash` on
/// the first packet), verify A's cert-auth, and hand back the data-plane
/// transport. Non-QUIC-shaped on the wire; the relay stays dumb and keyless.
async fn noise_dial(ctx: DialCtx<'_>) -> Result<PeerSession, Fault> {
    let bind = ctx
        .rec
        .step(StepKind::SocketBind)
        .via(ctx.target)
        .carrier(Carrier::NoiseUdp);
    let std_socket = match bind_local_udp(ctx.protector, ctx.target) {
        Ok(s) => {
            match s.local_addr() {
                Ok(a) => bind.local(a).ok(),
                Err(_) => bind.ok(),
            }
            s
        }
        Err(e) => {
            bind.fail_with(&e);
            return Err(e);
        }
    };
    let socket = std::sync::Arc::new(
        tokio::net::UdpSocket::from_std(std_socket)
            .map_err(|e| Fault::from_io(&e).context("nz socket"))?,
    );
    let hs = ctx
        .rec
        .step_now(StepKind::Handshake)
        .via(ctx.target)
        .carrier(Carrier::NoiseUdp)
        .path(PathKind::Relay);
    let mut transport = match crate::transport::noise::noise_connect(
        socket,
        ctx.target,
        &ctx.cert_hash,
        &ctx.client,
        ctx.timings.relay_dial_timeout,
        ctx.timings.quic_idle_timeout,
    )
    .await
    {
        Ok(t) => {
            hs.ok();
            t
        }
        Err(e) => {
            hs.fail_with(&e);
            return Err(e);
        }
    };
    // The in-band signal channel drives the hole-punch direct upgrade.
    let signal = transport.take_signal().map(SignalChannel::noise);
    let generation = transport.generation();
    Ok(PeerSession {
        transport: Box::new(transport),
        remote_addr: ctx.target,
        quic_conn: None,
        signal,
        fixed_mtu: crate::transport::noise::NZ_TUNNEL_MTU,
        generation,
    })
}

/// Protect a TCP socket (VPN bypass); no-op without a protector.
pub(crate) fn protect_tcp(protector: &SocketProtector, tcp: &TcpStream) {
    if let Some(f) = protector {
        f(crate::raw_socket_handle(tcp));
    }
}

/// The dumb UDP relay carrying end-to-end QUIC (today's default).
pub(crate) struct UdpQuicRelayClient;
impl RelayClient for UdpQuicRelayClient {
    fn dial<'a>(&'a self, ctx: DialCtx<'a>) -> SessionFut<'a> {
        Box::pin(quic_dial(ctx, true))
    }
}

/// Relay-less direct dial: `target` is the sharer's own listener. Same pinned
/// QUIC dial as `UdpQuic`; the sharer serves it without a relay.
pub(crate) struct DirectRelayClient;
impl RelayClient for DirectRelayClient {
    fn dial<'a>(&'a self, ctx: DialCtx<'a>) -> SessionFut<'a> {
        Box::pin(quic_dial(ctx, false))
    }
}

/// A TCP relay carrying end-to-end TLS (stream-native; transport diversity).
pub(crate) struct TcpTlsRelayClient;
impl RelayClient for TcpTlsRelayClient {
    fn dial<'a>(&'a self, ctx: DialCtx<'a>) -> SessionFut<'a> {
        Box::pin(tcp_tls_dial(ctx))
    }
}

/// A dumb UDP relay carrying an end-to-end Noise datagram session — the
/// non-QUIC-shaped carrier for censored networks.
pub(crate) struct NoiseUdpRelayClient;
impl RelayClient for NoiseUdpRelayClient {
    fn dial<'a>(&'a self, ctx: DialCtx<'a>) -> SessionFut<'a> {
        Box::pin(noise_dial(ctx))
    }
}
