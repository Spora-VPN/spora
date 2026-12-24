//! TCP/TLS relay carrier server.
//!
//! A dumb byte-splicer, the TCP analogue of the UDP relay: sharers PARK
//! connections at their routing key; a client CONNECTs and the relay splices it
//! 1:1 to a parked sharer connection. The end-to-end TLS runs A<->B *through*
//! the splice, so the relay holds no keys and reads no plaintext (parity with
//! the UDP relay — see `lib.rs`).
//!
//! The sharer keeps a small pool of parked connections; the relay pops one per
//! client and blind-splices. No multiplexing (each client is its own splice),
//! no reverse-tunnel control channel — the sharer simply parks another
//! connection to refill the pool after one is consumed.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use log::{debug, info, warn};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use relay_client::protocol::{self, CertHash, PARK_SIG_DOMAIN, hex};
use relay_client::tcp::{self, Preamble};

use crate::RoutingHash;
use crate::authz::{self, Authorizer, Carrier, RegistrationCtx};
use crate::sessionlog::{SessionLog, SessionState};

/// How long a parked connection stays eligible. A sharer may be gone with
/// no FIN (its host lost power, it moved to another network), and nothing
/// here would show it, so an older connection is discarded on pop instead of
/// being handed to a client. Sharers do not refresh their pools: one parks
/// again when a connection of its is taken or closed. A pool that has waited
/// longer than this is therefore dropped whole by the first client to come,
/// who waits [`CONNECT_WAIT`] for the park that follows. The relay closes no
/// connection for its age alone: sharers up to 0.3.4 wait twice as long
/// after every close by the relay, up to a minute, with nothing parked
/// meanwhile.
pub const PARK_TTL: Duration = Duration::from_secs(90);
/// How long a CONNECT waits for a parked sharer connection to appear (covers
/// the sharer refilling its pool, or parking again after its connections were
/// discarded as older than [`PARK_TTL`]).
pub const CONNECT_WAIT: Duration = Duration::from_secs(3);
/// Cap on parked connections held per routing hash.
pub const MAX_PARKED: usize = 32;
/// Time-box the preamble read so a silent connection can't pin a task.
const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a routing hash's last park timestamp is remembered: the UDP
/// registration expiry, so the replay window is the same on both carriers
/// and the map cannot grow without bound.
pub const PARK_TS_TTL: Duration = crate::REGISTRATION_TIMEOUT;
/// The map is pruned at most this often (on a park), not on every park.
const PARK_TS_PRUNE_EVERY: Duration = Duration::from_secs(5);
/// How often parked connections their sharers have closed are dropped (a
/// sharer that stopped or restarted, or gave a connection up): otherwise
/// each stays, a socket held for nobody, until a client comes for that share
/// or the relay restarts.
const PARK_SWEEP_EVERY: Duration = Duration::from_secs(10);

struct Parked {
    conn: TcpStream,
    at: Instant,
    /// Where the sharer parked it from, and which device it is (for the
    /// session log).
    source: SocketAddr,
    cert_hash: CertHash,
}

/// The replay guard of parks: per routing hash, the last signed timestamp
/// accepted and when.
struct ParkStamps {
    last: HashMap<RoutingHash, (u64, Instant)>,
    pruned: Instant,
}

/// Shared state: parked sharer connections keyed by routing hash, the parks'
/// replay guard, and who may park.
pub struct TcpRelayState {
    parked: Mutex<HashMap<RoutingHash, VecDeque<Parked>>>,
    stamps: Mutex<ParkStamps>,
    authorizer: Arc<dyn Authorizer>,
    /// Records each splice, as the UDP relay does each matched flow.
    session_log: Option<SessionLog>,
}

impl TcpRelayState {
    /// Parks every signed preamble (the [`authz::Open`] authorizer).
    pub fn new() -> Arc<Self> {
        Self::with_authorizer(Arc::new(authz::Open))
    }

    /// Parks what `authorizer` allows.
    pub fn with_authorizer(authorizer: Arc<dyn Authorizer>) -> Arc<Self> {
        Self::with_authorizer_and_log(authorizer, None)
    }

    /// Parks what `authorizer` allows, and records every splice in
    /// `session_log`: the log the relay's UDP side writes, if it has one.
    pub fn with_authorizer_and_log(
        authorizer: Arc<dyn Authorizer>,
        session_log: Option<SessionLog>,
    ) -> Arc<Self> {
        Arc::new(Self {
            parked: Mutex::new(HashMap::new()),
            stamps: Mutex::new(ParkStamps {
                last: HashMap::new(),
                pruned: Instant::now(),
            }),
            authorizer,
            session_log,
        })
    }

    fn park(&self, rk: RoutingHash, conn: TcpStream, source: SocketAddr, cert_hash: CertHash) {
        let mut map = self.parked.lock().unwrap();
        let q = map.entry(rk).or_default();
        while q.len() >= MAX_PARKED {
            q.pop_front(); // drop the oldest rather than grow without bound
        }
        q.push_back(Parked {
            conn,
            at: Instant::now(),
            source,
            cert_hash,
        });
    }

    /// Pop a *fresh* parked connection for `rk`, discarding any that expired
    /// and any its sharer has closed: after a sharer restarts, what its old
    /// process parked is still here, ahead of what the new one parks.
    fn take_fresh(&self, rk: &RoutingHash) -> Option<Parked> {
        let mut map = self.parked.lock().unwrap();
        let q = map.get_mut(rk)?;
        while let Some(p) = q.pop_front() {
            if p.at.elapsed() < PARK_TTL && sharer_still_there(&p.conn) {
                return Some(p);
            }
            // else: stale, or closed — discard and keep looking
        }
        None
    }

    /// Drop every parked connection its sharer has closed, and forget
    /// routing hashes with none left. Returns how many were dropped.
    fn sweep_closed(&self) -> usize {
        let mut map = self.parked.lock().unwrap();
        let mut dropped = 0;
        map.retain(|_, q| {
            let before = q.len();
            q.retain(|p| sharer_still_there(&p.conn));
            dropped += before - q.len();
            !q.is_empty()
        });
        dropped
    }

    /// Take `ts` as the last park timestamp of `rk` if it is fresh
    /// (strictly above the last one taken): checked and taken under one
    /// lock, since parks are read concurrently and a replayed preamble may
    /// race its original. `Err(())` when stale; `Ok(previous)` otherwise,
    /// for [`TcpRelayState::give_back_stamp`] should the park be refused.
    fn take_stamp(
        &self,
        rk: RoutingHash,
        ts: u64,
        now: Instant,
    ) -> Result<Option<(u64, Instant)>, ()> {
        let mut st = self.stamps.lock().unwrap();
        if now.duration_since(st.pruned) >= PARK_TS_PRUNE_EVERY {
            st.last
                .retain(|_, (_, at)| now.duration_since(*at) < PARK_TS_TTL);
            st.pruned = now;
        }
        let previous = st.last.get(&rk).copied();
        if let Some((last, at)) = previous
            && ts <= last
            && now.duration_since(at) < PARK_TS_TTL
        {
            return Err(());
        }
        st.last.insert(rk, (ts, now));
        Ok(previous)
    }

    /// A refused park gives its timestamp back (unless a later park has
    /// taken another since): a refusal must not make the share's own next
    /// park look stale.
    fn give_back_stamp(&self, rk: RoutingHash, ts: u64, previous: Option<(u64, Instant)>) {
        let mut st = self.stamps.lock().unwrap();
        if st.last.get(&rk).is_some_and(|(t, _)| *t == ts) {
            match previous {
                Some(p) => {
                    st.last.insert(rk, p);
                }
                None => {
                    st.last.remove(&rk);
                }
            }
        }
    }

    /// Number of routing hashes with at least one parked connection (for tests).
    pub fn parked_key_count(&self) -> usize {
        self.parked
            .lock()
            .unwrap()
            .values()
            .filter(|q| !q.is_empty())
            .count()
    }

    /// Number of routing hashes whose last park timestamp is remembered (for
    /// tests).
    pub fn stamp_count(&self) -> usize {
        self.stamps.lock().unwrap().last.len()
    }
}

/// Whether the sharer's end of a parked connection is still open, as far as
/// this host has heard: false once its FIN or a reset is in. Asks the socket
/// (a peek that never waits) and takes nothing from it. A sharer that is
/// gone without either still looks open: that is what [`PARK_TTL`] is for.
fn sharer_still_there(conn: &TcpStream) -> bool {
    let mut byte = [std::mem::MaybeUninit::<u8>::uninit()];
    match socket2::SockRef::from(conn).peek(&mut byte) {
        Ok(0) => false,
        // Bytes ahead of any client are not what a sharer sends, but the
        // connection is open, and they are the client's to judge.
        Ok(_) => true,
        Err(e) => matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ),
    }
}

/// Accept loop, and the sweep of parked connections their sharers closed.
/// Runs forever.
pub async fn serve_tcp(listener: TcpListener, state: Arc<TcpRelayState>) {
    serve_tcp_sweeping(listener, state, PARK_SWEEP_EVERY).await
}

async fn serve_tcp_sweeping(listener: TcpListener, state: Arc<TcpRelayState>, every: Duration) {
    match listener.local_addr() {
        Ok(a) => info!("tcp-relay listening on {a}"),
        Err(_) => info!("tcp-relay listening"),
    }
    // The first sweep comes one period after the start, not at it. Nothing
    // is parked at the start, and a tick due at once does not come at once:
    // the runtime delivers it when it next turns its timers, after the
    // first connections are in. A test that closes a parked connection and
    // needs it still held, for a client to pass over, counts on no sweep in
    // the first period.
    let mut sweep = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((conn, addr)) => {
                    let _ = conn.set_nodelay(true);
                    tokio::spawn(handle_conn(conn, addr, state.clone()));
                }
                Err(e) => warn!("tcp accept error: {e}"),
            },
            _ = sweep.tick() => {
                let dropped = state.sweep_closed();
                if dropped > 0 {
                    debug!("tcp: dropped {dropped} parked connection(s) closed by their sharers");
                }
            }
        }
    }
}

async fn handle_conn(mut conn: TcpStream, source: SocketAddr, state: Arc<TcpRelayState>) {
    let preamble = match tcp::read_preamble(&mut conn, PREAMBLE_TIMEOUT).await {
        Ok(p) => p,
        Err(e) => {
            debug!("tcp: bad preamble from {source}: {e:?}");
            return;
        }
    };
    match preamble {
        Preamble::Park { signed, token } => {
            let verified = protocol::parse_signed(&signed)
                .filter(|(_, rest)| rest.is_empty())
                .ok_or(protocol::RegisterVerifyError::Malformed)
                .and_then(|(reg, _)| reg.verify(PARK_SIG_DOMAIN));
            let reg = match verified {
                Ok(r) => r,
                Err(e) => {
                    debug!("tcp: rejecting park from {source}: {e:?}");
                    return;
                }
            };
            let rk = reg.routing_hash;
            let now = Instant::now();
            // Replay guard: without it, anyone who saw one park preamble (it
            // is cleartext) could park connections for that share at will.
            let Ok(previous) = state.take_stamp(rk, reg.timestamp_millis, now) else {
                debug!(
                    "tcp: rejecting stale/replayed park for rh {} from {source}",
                    hex(&rk[..4])
                );
                return;
            };
            let ctx = RegistrationCtx {
                cert_hash: reg.cert_hash,
                share_id: reg.share_id,
                routing_hash: rk,
                source,
                carrier: Carrier::Tcp,
            };
            if !state.authorizer.authorize(&ctx, &token, SystemTime::now()) {
                state.give_back_stamp(rk, reg.timestamp_millis, previous);
                debug!(
                    "tcp: refusing unauthorized park for rh {} (device {}) from {source}",
                    hex(&rk[..4]),
                    hex(&reg.cert_hash[..4])
                );
                return;
            }
            debug!("tcp park rh {} from {source}", hex(&rk[..4]));
            // Park the connection; it lives in the queue until a client pops it.
            state.park(rk, conn, source, reg.cert_hash);
        }
        Preamble::Connect(rk) => {
            debug!("tcp CONNECT rh {}", hex(&rk[..4]));
            let deadline = Instant::now() + CONNECT_WAIT;
            let sharer = loop {
                if let Some(s) = state.take_fresh(&rk) {
                    break Some(s);
                }
                if Instant::now() >= deadline {
                    break None;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            let Some(mut sharer) = sharer else {
                debug!(
                    "tcp: no parked sharer for rh {}; dropping client",
                    hex(&rk[..4])
                );
                return;
            };
            let logged = state.session_log.as_ref().map(|log| LoggedSplice {
                session: log.open_session(&rk, &sharer.cert_hash, source, sharer.source),
                log: log.clone(),
            });
            let session = logged.as_ref().map(|l| l.session.clone());
            // Blind 1:1 splice — the E2E TLS runs A<->B through here; the relay
            // sees only ciphertext.
            let done = tokio::io::copy_bidirectional(
                &mut Counted {
                    conn: &mut conn,
                    session: session.clone(),
                    from_client: true,
                },
                &mut Counted {
                    conn: &mut sharer.conn,
                    session,
                    from_client: false,
                },
            )
            .await;
            if let Some(l) = &logged {
                l.log
                    .close_session(&l.session, if done.is_ok() { "closed" } else { "error" });
            }
            match done {
                Ok((c2s, s2c)) => {
                    debug!("tcp splice done rh {}: c2s={c2s} s2c={s2c}", hex(&rk[..4]))
                }
                Err(e) => debug!("tcp splice ended rh {}: {e}", hex(&rk[..4])),
            }
        }
    }
}

/// A splice's session in the log. Dropped with the splice still running (the
/// relay is stopping), it closes the session as `shutdown`; one already
/// closed stays as it is.
struct LoggedSplice {
    log: SessionLog,
    session: Arc<SessionState>,
}

impl Drop for LoggedSplice {
    fn drop(&mut self) {
        self.log.close_session(&self.session, "shutdown");
    }
}

/// One end of a splice, counting what is read from it as it is read: the
/// copy itself says how much it moved only when both ends finish cleanly.
struct Counted<'a> {
    conn: &'a mut TcpStream,
    session: Option<Arc<SessionState>>,
    from_client: bool,
}

impl AsyncRead for Counted<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut *self.conn).poll_read(cx, buf);
        let read = buf.filled().len() - before;
        if read > 0
            && let Some(session) = &self.session
        {
            session.add_stream(self.from_client, read as u64);
        }
        polled
    }
}

impl AsyncWrite for Counted<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.conn).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.conn).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.conn).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_client::protocol::RegisterSigner;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn start_with(state: Arc<TcpRelayState>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_tcp(listener, state));
        addr
    }

    async fn start() -> (std::net::SocketAddr, Arc<TcpRelayState>) {
        let state = TcpRelayState::new();
        let addr = start_with(state.clone()).await;
        (addr, state)
    }

    fn signer() -> RegisterSigner {
        let ck = rcgen::generate_simple_self_signed(vec!["spora.peer".to_string()]).unwrap();
        RegisterSigner::new(ck.cert.der(), &ck.key_pair.serialize_der(), rand::random()).unwrap()
    }

    /// Poll `parked_key_count` up to ~400 ms.
    async fn wait_parked(state: &Arc<TcpRelayState>, want: usize) -> usize {
        for _ in 0..40 {
            if state.parked_key_count() == want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        state.parked_key_count()
    }

    async fn park(addr: std::net::SocketAddr, preamble: &[u8]) -> TcpStream {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(preamble).await.unwrap();
        s
    }

    /// The log's one session, once `reason` has closed it: device, client,
    /// sharer, bytes each way, packets.
    async fn logged(
        path: &std::path::Path,
        reason: &str,
    ) -> (String, String, String, i64, i64, i64) {
        for _ in 0..200 {
            if let Ok(db) = rusqlite::Connection::open(path)
                && let Ok(row) = db.query_row(
                    "SELECT cert_hash, client_addr, sharer_addr, bytes_c2s, bytes_s2c,
                            pkts_c2s + pkts_s2c
                     FROM sessions WHERE end_reason = ?1 AND end_ms >= start_ms",
                    [reason],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
            {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no session closed as {reason} within 5s");
    }

    /// Splice a client to a parked sharer on a relay with a session log, 3
    /// bytes one way and 5 the other, end it with `end`, and check its row.
    async fn a_splice_is_logged(reason: &str, end: impl FnOnce(TcpStream, TcpStream)) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.sqlite");
        let mut cfg = crate::sessionlog::SessionLogConfig::at(&path);
        cfg.flush_interval = Duration::from_millis(20);
        let log = SessionLog::open(cfg).unwrap();
        let state = TcpRelayState::with_authorizer_and_log(Arc::new(authz::Open), Some(log));
        let addr = start_with(state.clone()).await;

        let mut sig = signer();
        let rk = sig.routing_hash();
        let preamble = sig.park_preamble(&[]);
        let mut sharer = park(addr, &preamble).await;
        assert_eq!(wait_parked(&state, 1).await, 1);
        let mut client = park(addr, &tcp::build_connect(&rk)).await;
        client.write_all(b"abc").await.unwrap();
        let mut buf = [0u8; 5];
        sharer.read_exact(&mut buf[..3]).await.unwrap();
        sharer.write_all(b"fives").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        let from = (
            client.local_addr().unwrap().to_string(),
            sharer.local_addr().unwrap().to_string(),
        );
        end(client, sharer);

        let (device, client, sharer, c2s, s2c, packets) = logged(&path, reason).await;
        let Preamble::Park { signed, .. } =
            tcp::read_preamble(&mut &preamble[..], PREAMBLE_TIMEOUT)
                .await
                .unwrap()
        else {
            panic!("a park preamble")
        };
        let (reg, _) = protocol::parse_signed(&signed).unwrap();
        assert_eq!(device, hex(&reg.verify(PARK_SIG_DOMAIN).unwrap().cert_hash));
        assert_eq!((client, sharer), from);
        assert_eq!((c2s, s2c, packets), (3, 5, 0));
    }

    #[tokio::test]
    async fn a_finished_splice_is_in_the_session_log() {
        a_splice_is_logged("closed", |client, sharer| drop((client, sharer))).await;
    }

    #[tokio::test]
    async fn a_reset_splice_is_in_the_session_log_with_its_bytes() {
        a_splice_is_logged("error", |client, sharer| {
            // Closed with a zero linger, a socket sends a reset.
            let socket = socket2::SockRef::from(&client);
            socket.set_linger(Some(Duration::ZERO)).unwrap();
            drop(client);
            // The sharer's end stays open meanwhile.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(sharer);
            });
        })
        .await;
    }

    #[tokio::test]
    async fn splices_client_to_a_parked_sharer_both_directions() {
        let (addr, state) = start().await;
        let mut sig = signer();
        let rk = sig.routing_hash();

        // Sharer parks a connection.
        let mut sharer = park(addr, &sig.park_preamble(&[])).await;
        assert_eq!(wait_parked(&state, 1).await, 1);

        // Client connects and is spliced.
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&tcp::build_connect(&rk)).await.unwrap();

        // client -> sharer
        client.write_all(b"hello-sharer").await.unwrap();
        let mut buf = [0u8; 12];
        sharer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-sharer");

        // sharer -> client
        sharer.write_all(b"hello-client").await.unwrap();
        let mut buf2 = [0u8; 12];
        client.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"hello-client");
    }

    fn parked_for(state: &TcpRelayState, rk: &RoutingHash) -> usize {
        state.parked.lock().unwrap().get(rk).map_or(0, |q| q.len())
    }

    /// Poll until `rk` has `want` connections parked, up to ~400 ms.
    async fn wait_parked_for(state: &TcpRelayState, rk: &RoutingHash, want: usize) {
        for _ in 0..40 {
            if parked_for(state, rk) == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} parked, not {want}", parked_for(state, rk));
    }

    #[tokio::test]
    async fn a_parked_connection_its_sharer_closed_is_not_handed_to_a_client() {
        let (addr, state) = start().await;
        let mut sig = signer();
        let rk = sig.routing_hash();

        // What a sharer parked before it restarted, and what it parks
        // after: the relay holds both, the closed one first. It is the
        // client that must pass over the closed one: the accept loop's
        // first sweep is `PARK_SWEEP_EVERY` away.
        let before_restart = park(addr, &sig.park_preamble(&[])).await;
        wait_parked_for(&state, &rk, 1).await;
        drop(before_restart);
        let mut sharer = park(addr, &sig.park_preamble(&[])).await;
        wait_parked_for(&state, &rk, 2).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&tcp::build_connect(&rk)).await.unwrap();
        client.write_all(b"hello-sharer").await.unwrap();
        let mut buf = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), sharer.read_exact(&mut buf))
            .await
            .expect("the client was spliced into the connection nobody holds")
            .unwrap();
        assert_eq!(&buf, b"hello-sharer");
    }

    #[tokio::test]
    async fn the_sweep_drops_what_sharers_closed_and_nothing_else() {
        let (addr, state) = start().await;
        let (mut left, mut stays) = (signer(), signer());

        let gone = park(addr, &left.park_preamble(&[])).await;
        wait_parked_for(&state, &left.routing_hash(), 1).await;
        let given_up = park(addr, &stays.park_preamble(&[])).await;
        wait_parked_for(&state, &stays.routing_hash(), 1).await;
        let _open = park(addr, &stays.park_preamble(&[])).await;
        wait_parked_for(&state, &stays.routing_hash(), 2).await;
        assert_eq!(state.sweep_closed(), 0, "all three are open");

        drop(gone);
        drop(given_up);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(state.sweep_closed(), 2);
        assert_eq!(parked_for(&state, &stays.routing_hash()), 1);
        assert_eq!(
            state.parked.lock().unwrap().len(),
            1,
            "a share with nothing parked is forgotten"
        );

        // An open connection is never closed for its age: its sharer would
        // have nothing parked while it waits to park again. It is a client
        // that discards it.
        let old = Instant::now().checked_sub(PARK_TTL + Duration::from_secs(1));
        state.parked.lock().unwrap().values_mut().next().unwrap()[0].at =
            old.expect("a clock that has run for 91 s");
        assert_eq!(state.sweep_closed(), 0);
        assert_eq!(parked_for(&state, &stays.routing_hash()), 1);
        assert!(state.take_fresh(&stays.routing_hash()).is_none());
    }

    #[tokio::test]
    async fn the_accept_loop_sweeps() {
        let state = TcpRelayState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_tcp_sweeping(
            listener,
            state.clone(),
            Duration::from_millis(50),
        ));
        let mut sig = signer();
        let sharer = park(addr, &sig.park_preamble(&[])).await;
        assert_eq!(wait_parked(&state, 1).await, 1);
        drop(sharer);
        assert_eq!(wait_parked(&state, 0).await, 0, "the closed park stayed");
    }

    #[tokio::test]
    async fn the_accept_loop_does_not_sweep_as_it_starts() {
        // A connection parked and closed before the loop runs: a sweep at
        // the start would drop it within milliseconds. A relay that sweeps
        // nothing in its first period is what lets a test hold a closed
        // connection parked until a client comes.
        let state = TcpRelayState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sharer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (conn, source) = listener.accept().await.unwrap();
        drop(sharer);
        for _ in 0..40 {
            if !sharer_still_there(&conn) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!sharer_still_there(&conn), "the close never arrived");
        let rk = [0x55u8; 20];
        state.park(rk, conn, source, [0; 20]);

        tokio::spawn(serve_tcp_sweeping(
            listener,
            state.clone(),
            Duration::from_secs(3600),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(parked_for(&state, &rk), 1, "swept before a period passed");
    }

    #[tokio::test]
    async fn client_with_no_parked_sharer_is_dropped() {
        let (addr, _state) = start().await;
        let rk = [0x77u8; 20];
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&tcp::build_connect(&rk)).await.unwrap();
        // No sharer parked: the relay waits CONNECT_WAIT then closes → EOF.
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(CONNECT_WAIT + Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("relay must close the client, not hang")
            .unwrap();
        assert_eq!(n, 0, "client read must hit EOF (relay closed it)");
    }

    #[tokio::test]
    async fn bad_preamble_is_dropped() {
        let (addr, _state) = start().await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        // Wrong magic — parses-and-rejects fast.
        c.write_all(b"XXXXX").await.unwrap();
        let mut buf = [0u8; 1];
        let res = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf))
            .await
            .expect("relay must close on a bad preamble, not hang");
        match res {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("expected the connection closed, but read {n} bytes"),
        }
    }

    #[tokio::test]
    async fn a_replayed_park_preamble_is_refused() {
        // A preamble is cleartext: a copy sent again (from anywhere) must not
        // park a second connection for the share.
        let (addr, state) = start().await;
        let mut sig = signer();
        let pre = sig.park_preamble(&[]);
        let _first = park(addr, &pre).await;
        assert_eq!(wait_parked(&state, 1).await, 1);
        let mut replay = park(addr, &pre).await;
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), replay.read(&mut buf))
            .await
            .expect("the relay closes a replayed park")
            .unwrap_or(0);
        assert_eq!(n, 0);
        let q = state
            .parked
            .lock()
            .unwrap()
            .get(&sig.routing_hash())
            .map(|q| q.len());
        assert_eq!(q, Some(1), "only the original is parked");
        // The sharer's own next preamble (a higher timestamp) parks fine.
        let _second = park(addr, &sig.park_preamble(&[])).await;
        for _ in 0..40 {
            if state.parked.lock().unwrap()[&sig.routing_hash()].len() == 2 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the fresh park was not parked");
    }

    #[tokio::test]
    async fn a_forged_or_cross_use_signature_is_refused() {
        let (addr, state) = start().await;
        // A UDP REGISTER's signed part, re-framed as a park: wrong domain.
        let mut sig = signer();
        let reg = sig.register_packet(protocol::RegisterKind::Quic, &[]);
        let signed = &reg[protocol::CTRL_MAGIC.len() + 1..];
        let mut p = tcp::TCP_MAGIC.to_vec();
        p.push(tcp::role::PARK_V2);
        p.extend_from_slice(signed);
        p.extend_from_slice(&0u16.to_be_bytes());
        let _c = park(addr, &p).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(state.parked_key_count(), 0);
    }

    #[tokio::test]
    async fn the_authorizer_decides_parks() {
        let state = TcpRelayState::with_authorizer(Arc::new(
            authz::StaticToken::new(b"bearer".to_vec()).unwrap(),
        ));
        let addr = start_with(state.clone()).await;
        let mut sig = signer();

        let _refused = park(addr, &sig.park_preamble(&[])).await;
        let _wrong = park(addr, &sig.park_preamble(b"guess")).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(state.parked_key_count(), 0, "no or wrong token: refused");
        assert_eq!(state.stamp_count(), 0, "a refusal burns no timestamp");

        let _ok = park(addr, &sig.park_preamble(b"bearer")).await;
        assert_eq!(wait_parked(&state, 1).await, 1, "the right token parks");
    }

    #[test]
    fn park_stamps_are_taken_once_and_pruned_after_the_registration_timeout() {
        let state = TcpRelayState::new();
        let t0 = Instant::now();
        assert_eq!(state.take_stamp([1; 20], 100, t0), Ok(None));
        assert_eq!(state.take_stamp([1; 20], 100, t0), Err(()), "a replay");
        assert_eq!(state.take_stamp([1; 20], 99, t0), Err(()), "older");
        let prev = state.take_stamp([1; 20], 101, t0).unwrap();
        assert_eq!(prev.map(|p| p.0), Some(100));
        // A refused 101 gives the stamp back to 100...
        state.give_back_stamp([1; 20], 101, prev);
        assert_eq!(state.take_stamp([1; 20], 100, t0), Err(()));
        assert!(state.take_stamp([1; 20], 101, t0).is_ok());
        // ...but never over a later one taken meanwhile.
        state.give_back_stamp([1; 20], 50, None);
        assert_eq!(state.take_stamp([1; 20], 101, t0), Err(()));
        // Past the TTL the old stamp no longer counts, and a later park
        // (of any routing hash) prunes it.
        let late = t0 + PARK_TS_TTL + Duration::from_secs(1);
        assert!(state.take_stamp([2; 20], 1, late).is_ok());
        assert_eq!(state.stamp_count(), 1, "only the new one");
    }

    #[test]
    fn concurrent_replays_of_one_preamble_park_once() {
        let state = TcpRelayState::new();
        let t0 = Instant::now();
        let taken: usize = std::thread::scope(|s| {
            (0..8)
                .map(|_| s.spawn(|| state.take_stamp([3; 20], 500, t0).is_ok()))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| usize::from(h.join().unwrap()))
                .sum()
        });
        assert_eq!(taken, 1);
    }
}
