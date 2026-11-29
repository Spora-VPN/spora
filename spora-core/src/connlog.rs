//! Sharer-side connection log.
//!
//! The sharer's IP fronts the client's traffic, so the sharer keeps a local,
//! auto-expiring record able to answer "which client connected to destination
//! IP X during [T1,T2]" — NetFlow-style per-flow records (no payload, no
//! packets), tied to the share identity and to what is known about the
//! client's outer address. See docs/connection-logging.md for the full design
//! and the honest-limitations list.
//!
//! Storage is a single SQLite database per identity (WAL mode). SQLite was
//! chosen over a bespoke binary format deliberately: flow volume is bounded
//! (kilobytes-to-megabytes per day), and the log only has value if whoever
//! reads it later — the user, a lawyer, a forensic lab — can open it without
//! trusting a Spora binary.
//!
//! Architecture: the async side never touches the database. Hooks hold cheap
//! handles ([`SessionLog`], [`FlowGuard`]) that `try_send` events into a
//! bounded channel; a dedicated writer thread batches them into transactions.
//! A full channel drops the event and counts it — the writer folds the count
//! into a `log_gap` mark, so a gap in the log is always *visible* (an absence
//! of records that cannot be distinguished from absence of traffic would
//! quietly destroy the log's exculpatory value). The same thinking drives the
//! `share_start`/`share_stop` and `clock_jump` marks.
//!
//! A host process that keeps its connection log elsewhere supplies a
//! [`ConnLogSink`] instead of a directory, or beside one
//! ([`ConnLogConfig::sink`]). The hooks, the per-session rate limit and the
//! `Drop` behaviour of the handles are the same for every consumer; with a
//! sink alone a share opens no database and starts no thread, each hook hands
//! its [`ConnLogEvent`] straight to the sink, and every share of the process
//! may feed the same one (each event names its share). Queueing, what
//! happens when the queue is full, and retention are then the sink's.
//!
//! Retention: the writer sweeps its own log (records older than
//! [`ConnLogConfig::retention`], unless a hold pins them) and records that
//! retention in the log. A share that is replaced or deleted leaves its log
//! behind on purpose; [`sweep_dir`] and [`sweep_root`] (or a running share,
//! with [`ConnLogConfig::sweep_siblings`]) go on sweeping it by the retention
//! it recorded. Nothing here deletes a log's file or directory.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use log::{error, info, warn};
use rusqlite::Connection;

use crate::identity::{RoutingHash, ShareId, ShareIdentity};

/// Bump when the schema changes; stored in `meta` so any database file is
/// self-identifying.
pub const FORMAT_VERSION: i64 = 1;

/// Events queued toward the writer thread. Capacity is generous relative to
/// the flow-record rate limit; hitting the cap means the writer is stalled
/// (disk trouble), and dropping-with-a-counter is the designed behavior.
const CHANNEL_CAPACITY: usize = 16 * 1024;

/// Wall-vs-monotonic divergence that gets recorded as a `clock_jump` mark
/// (suspend/resume, NTP step, manual clock change). See [`ClockWatch`].
const CLOCK_JUMP_THRESHOLD_MS: i64 = 2_000;

/// [`ConnLogConfig::retention`]'s default: 90 days.
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// How often the retention sweep runs (also runs once at startup).
const RETENTION_SWEEP_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// How long a connection waits for another one's write to the same database
/// (a running share's writer and a sweep, possibly in another process)
/// before it gives up with "database is locked".
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The database file in a log's directory.
const DB_FILE: &str = "connlog.sqlite";

/// The `meta` key under which a log keeps the retention its share last ran
/// with, in milliseconds, so the log is swept by it after the share stops.
const META_RETENTION_MS: &str = "retention_ms";

/// Resolves the egress (post-NAT) source address for a flow the core cannot
/// observe directly — e.g. the CLI's `--os-routing` mode looks the flow up in
/// the kernel's conntrack table. Called on the writer thread (may block
/// briefly), once per flow: `(proto, inner_src, dst) -> egress`.
pub type EgressLookup = Arc<dyn Fn(u8, SocketAddr, SocketAddr) -> Option<SocketAddr> + Send + Sync>;

/// Where a share's connection log goes: a database in [`dir`](Self::dir), a
/// consumer the host supplies ([`sink`](Self::sink)), or both. One of the
/// two must be set, or `share()` fails.
#[derive(Clone)]
pub struct ConnLogConfig {
    /// Directory holding `connlog.sqlite` (created 0700 on unix): the share
    /// keeps its own log there, written by a thread of its own. `None` keeps
    /// no database and starts no thread: the log is then what
    /// [`sink`](Self::sink) makes of the events.
    pub dir: Option<PathBuf>,
    /// A consumer of the host's own, handed every event as it happens (see
    /// [`ConnLogSink`] for what it takes on). For a host process that keeps
    /// its connection log elsewhere, and for one that runs many shares: all
    /// of them may be given the same sink. Beside a `dir`, the database and
    /// the sink each get every event. Default `None`.
    pub sink: Option<Arc<dyn ConnLogSink>>,
    /// Records older than this are deleted by the periodic sweep, unless
    /// pinned by a hold (see [`add_hold`]). Default 90 days. The database's
    /// only: a sink keeps its records as long as its host decides.
    pub retention: Duration,
    /// `false` = sessions-only mode: record who was connected and when, but
    /// no per-flow destination records. For sharers who want the
    /// privacy-leaning posture without keeping nothing.
    pub log_destinations: bool,
    /// Record flows that were refused by policy (`block_local`) — they never
    /// egressed, but the attempt is an abuse signal. Default true.
    pub log_blocked: bool,
    /// Writer batch window: events are committed to the database at least
    /// this often. (A sink is handed each event at once.)
    pub flush_interval: Duration,
    /// Meter-path flow delimitation (the netstack path uses its own NAT
    /// timeout): a UDP flow with no packets for this long is closed.
    pub udp_idle: Duration,
    /// Meter-path fallback close for TCP flows whose FIN/RST was never seen.
    pub tcp_idle: Duration,
    /// Token-bucket rate limit on flow-record creation, per session. A
    /// hostile client can spray unique tuples; suppressed records are counted
    /// and surfaced as `flow_throttle` marks instead of bloating the log.
    pub max_flow_records_per_sec: u32,
    pub flow_record_burst: u32,
    /// See [`EgressLookup`]. Called by the database's writer thread, so
    /// only with a `dir`: no hook may wait for it. A sink that wants the
    /// same enrichment looks unconfirmed flows up itself, off the tunnel's
    /// tasks.
    pub egress_lookup: Option<EgressLookup>,
    /// Also sweep the logs of the other shares under `dir`'s parent, by
    /// retention, whenever this share sweeps its own (see [`sweep_root`]).
    /// For a platform that keeps one directory per share under a root of
    /// their own (`<root>/<share>/`): a share that was replaced or deleted
    /// leaves its log there, and nothing else would ever sweep it. Leave it
    /// off for a `dir` whose parent holds anything else. Default false.
    pub sweep_siblings: bool,
}

impl ConnLogConfig {
    /// A log kept in a database in `dir`, with the default settings.
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: Some(dir.into()),
            ..Self::unplaced()
        }
    }

    /// A log handed to `sink` and kept nowhere else, with the default
    /// settings: no database, no writer thread.
    pub fn to_sink(sink: Arc<dyn ConnLogSink>) -> Self {
        Self {
            sink: Some(sink),
            ..Self::unplaced()
        }
    }

    /// The same log, handed to `sink` as well.
    pub fn with_sink(mut self, sink: Arc<dyn ConnLogSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// The default settings, with nowhere to log to yet.
    fn unplaced() -> Self {
        Self {
            dir: None,
            sink: None,
            retention: DEFAULT_RETENTION,
            log_destinations: true,
            log_blocked: true,
            flush_interval: Duration::from_secs(1),
            udp_idle: Duration::from_secs(30),
            tcp_idle: Duration::from_secs(600),
            max_flow_records_per_sec: 25,
            flow_record_burst: 250,
            egress_lookup: None,
            sweep_siblings: false,
        }
    }
}

/// Provenance of a recorded client/sharer address. The distinction matters
/// evidentially: `Reported` is client-asserted and must never be read as an
/// observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrKind {
    /// The peer's self-reported STUN endpoint from the upgrade negotiation.
    /// Carried over the authenticated channel but chosen by the client.
    Reported,
    /// Learned from the source of the peer's actual punch/verify packets —
    /// address-validated, exists even when the direct QUIC build then fails.
    PunchVerified,
    /// The remote address of the established direct QUIC connection
    /// (punch + cert pinning + secret auth). Strongest.
    Verified,
    /// The sharer's *own* STUN-discovered public address, recorded to
    /// corroborate "your IP X" in a request. IP-level corroboration only:
    /// the punch socket's port mapping differs from the relay path's.
    SharerPublic,
}

impl AddrKind {
    /// The kind as the database stores it.
    pub fn as_str(self) -> &'static str {
        match self {
            AddrKind::Reported => "reported",
            AddrKind::PunchVerified => "punch_verified",
            AddrKind::Verified => "verified",
            AddrKind::SharerPublic => "sharer_public",
        }
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn random_id() -> i64 {
    loop {
        let id = (rand::random::<u64>() >> 1) as i64;
        if id != 0 {
            return id;
        }
    }
}

/// The share a [`ConnLogEvent`] belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShareRef {
    /// The share's routing hash: what its relays know it by.
    pub routing_hash: RoutingHash,
    pub share_id: ShareId,
}

/// One event of a share's connection log, as its hooks produce it. What a
/// [`ConnLogSink`] is handed; the database is written from the same events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnLogEvent {
    pub share: ShareRef,
    pub kind: EventKind,
}

/// What happened. Session and flow ids are random, positive and made where
/// the event is: they need no database to be unique, and a consumer joins a
/// flow to its session, and an event to an earlier one, by them. Timestamps
/// are wall-clock milliseconds since the Unix epoch.
///
/// A new kind of event is a new variant here, deliberately not hidden
/// behind `#[non_exhaustive]`: a consumer that does not know an event must
/// fail to build, not pass it over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// A session was accepted. `relay` is its remote address at accept
    /// time: for a session that came through a relay, the relay's, which
    /// says nothing of where the client is.
    SessionStart {
        session: i64,
        ts_ms: i64,
        relay: SocketAddr,
    },
    /// Something learned about an outer address of the session, at most
    /// once per (kind, address) and 64 times per session.
    SessionAddr {
        session: i64,
        ts_ms: i64,
        kind: AddrKind,
        addr: SocketAddr,
    },
    /// The session ended. Sent exactly once per session: by the share loop
    /// with its reason (`cancelled`, `transport_closed`), else when the
    /// session's handle is dropped (`dropped`).
    SessionEnd {
        session: i64,
        ts_ms: i64,
        reason: &'static str,
    },
    /// A flow began: IP protocol `proto` (6, 17) from the client's inner
    /// address `src` to `dst`.
    FlowOpen {
        flow: i64,
        session: i64,
        ts_ms: i64,
        proto: u8,
        src: SocketAddr,
        dst: SocketAddr,
        /// `true` when the exit mode confirms the traffic actually egressed
        /// (netstack re-origination); `false` for the passive meter, which
        /// sees traffic *offered* to the tunnel.
        confirmed: bool,
        /// `true` when the flow is the share's own DNS forwarder's (see
        /// [`crate::dns`]): a query, or a DNS-over-TCP connection, that the
        /// client sent to the forwarder's address and the exit passed on
        /// to `dst`, a resolver of the exit's choosing. `false` for a flow
        /// to a destination the client chose, and always for the passive
        /// meter, which sees a forwarded query only as traffic to the
        /// forwarder's address. The database does not store it.
        dns_forwarder: bool,
    },
    /// A flow refused by policy: complete in itself, no close follows.
    FlowBlocked {
        flow: i64,
        session: i64,
        ts_ms: i64,
        proto: u8,
        src: SocketAddr,
        dst: SocketAddr,
    },
    /// The flow reached its destination. `egress` is the source address the
    /// destination saw from this host, when the exit knows it. At most once
    /// per flow.
    FlowEstablished {
        flow: i64,
        session: i64,
        egress: Option<SocketAddr>,
    },
    /// The flow ended, with its byte counts (client to world `up`, world to
    /// client `down`). Sent exactly once per opened flow: with the exit's
    /// reason (`closed`, `error`, `connect_failed`, `abandoned`, `idle`,
    /// `evicted`, `fin`, `rst`), else when the flow's guard is dropped
    /// (`session_end`). `last_ms` is the flow's last activity, which for an
    /// idle flow is earlier than the event; a wall-clock step may even put
    /// it before the open's `ts_ms` (the database stores the later of the
    /// two).
    FlowClose {
        flow: i64,
        session: i64,
        last_ms: i64,
        up: u64,
        down: u64,
        established: bool,
        reason: &'static str,
    },
    /// Something about the log itself, not about traffic.
    Mark { ts_ms: i64, mark: Mark },
}

/// What a log says about itself, so that an absence of records can be told
/// from an absence of traffic. The hooks send a sink the first three; the
/// rest are what a consumer records about its own keeping of the log, here
/// so that a sink can say it in the words the database uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// The share began to log.
    ShareStart,
    /// The share's last session and flow are gone: nothing follows from
    /// this run of it.
    ShareStop,
    /// A session's rate limit held back `suppressed` flow records between
    /// `from_ms` and `to_ms` ([`ConnLogConfig::max_flow_records_per_sec`]).
    FlowThrottle {
        session: i64,
        suppressed: u64,
        from_ms: i64,
        to_ms: i64,
    },
    /// The wall clock moved `drift_ms` against the monotonic one (see
    /// [`ClockWatch`]): timestamps before and after are not on one line.
    ClockJump { drift_ms: i64 },
    /// `dropped` events were lost because the consumer's queue was full.
    QueueFull { dropped: u64 },
    /// Events could not be recorded from `from_ms` until this mark.
    WriteError { from_ms: i64 },
}

impl Mark {
    /// The mark's kind as the database stores it (`marks.kind`).
    pub fn kind(&self) -> &'static str {
        match self {
            Mark::ShareStart => "share_start",
            Mark::ShareStop => "share_stop",
            Mark::FlowThrottle { .. } => "flow_throttle",
            Mark::ClockJump { .. } => "clock_jump",
            Mark::QueueFull { .. } | Mark::WriteError { .. } => "log_gap",
        }
    }

    /// The mark's particulars as the database stores them (`marks.detail`,
    /// a JSON object).
    pub fn detail(&self) -> Option<String> {
        match *self {
            Mark::ShareStart => Some(format!(
                "{{\"software\":\"{}\"}}",
                env!("CARGO_PKG_VERSION")
            )),
            Mark::ShareStop => None,
            Mark::FlowThrottle {
                session,
                suppressed,
                from_ms,
                to_ms,
            } => Some(format!(
                "{{\"session\":{},\"suppressed\":{},\"from_ms\":{},\"to_ms\":{}}}",
                session, suppressed, from_ms, to_ms
            )),
            Mark::ClockJump { drift_ms } => Some(format!("{{\"drift_ms\":{}}}", drift_ms)),
            Mark::QueueFull { dropped } => Some(format!(
                "{{\"reason\":\"channel_full\",\"dropped\":{}}}",
                dropped
            )),
            Mark::WriteError { from_ms } => Some(format!(
                "{{\"reason\":\"write_error\",\"from_ms\":{}}}",
                from_ms
            )),
        }
    }
}

/// A consumer of connection-log events that the host process supplies
/// ([`ConnLogConfig::sink`]), for a host that keeps its connection log
/// elsewhere than in a database per share. Any number of shares may feed
/// one sink; each event names its share.
///
/// What stays with the core, whatever the consumer: the hooks, the
/// per-session rate limit on flow records (its [`Mark::FlowThrottle`]
/// included), one end per session and one close per flow even when they are
/// torn down without a word, and the [`Mark::ShareStart`] and
/// [`Mark::ShareStop`] around a share's run.
///
/// What a sink takes on:
///
/// - **Never to block.** [`event`](Self::event) is called from the tunnel's
///   own tasks and from destructors, once per event, from any thread and
///   from several at once. It returns at once: no I/O, no waiting for room,
///   no lock that something slow may hold. A sink that does anything more
///   than keep a count puts the event on a queue of its own and returns.
/// - **To record its gaps.** When that queue is full the event is lost, and
///   so is whatever the sink fails to store later. Every such loss must
///   leave a record of its own, with how much was lost and when, as the
///   database's writer leaves a `log_gap` mark ([`Mark::QueueFull`],
///   [`Mark::WriteError`]): an absence of records must never be mistaken
///   for an absence of traffic. Events lost with a process that died are
///   marked by what is missing: a `ShareStart` whose `ShareStop` never
///   came, sessions and flows left open.
/// - **Clock jumps.** Timestamps are wall-clock. A sink that wants a
///   reader to trust their order keeps a [`ClockWatch`] and records what it
///   reports.
/// - **Retention**, and holds if it has them: nothing here expires a
///   record the sink was handed.
pub trait ConnLogSink: Send + Sync {
    /// One event. Must not block: see the trait.
    ///
    /// Order: a session's start comes before anything else of that session,
    /// a flow's events come as open, established, close, and a share's
    /// `ShareStop` comes after everything else of that run. A flow's close
    /// may come after its session's end (flows close as the session's tasks
    /// are torn down), and events of different flows, sessions and shares
    /// interleave.
    fn event(&self, event: ConnLogEvent);
}

/// Notices the wall clock moving against the monotonic one (a suspend and
/// resume, an NTP step, a clock set by hand), which every consumer of the
/// log records so that a reader can put its timestamps back on one line.
/// The database's writer checks it on every batch; a [`ConnLogSink`] keeps
/// its own and checks it wherever it drains its queue.
#[derive(Debug, Clone)]
pub struct ClockWatch {
    anchor: Instant,
    anchor_wall_ms: i64,
}

/// What a [`ClockWatch`] found: at `ts_ms` the wall clock was `drift_ms`
/// ahead of (negative: behind) where the monotonic clock puts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockJump {
    pub ts_ms: i64,
    pub drift_ms: i64,
}

impl ClockJump {
    /// The event that records it.
    pub fn mark(&self) -> EventKind {
        EventKind::Mark {
            ts_ms: self.ts_ms,
            mark: Mark::ClockJump {
                drift_ms: self.drift_ms,
            },
        }
    }
}

impl ClockWatch {
    pub fn new() -> Self {
        Self {
            anchor: Instant::now(),
            anchor_wall_ms: now_ms(),
        }
    }

    /// `Some` when the wall clock has moved more than two seconds against
    /// the monotonic clock since the watch was made, or since the last jump
    /// it reported: the watch then starts over from now. Slow drift (a
    /// clock being slewed) adds up to a jump too, in time. Cheap enough to
    /// call per batch; calling it rarely only reports a jump later.
    pub fn check(&mut self) -> Option<ClockJump> {
        self.observe(Instant::now(), now_ms())
    }

    fn observe(&mut self, now: Instant, wall_ms: i64) -> Option<ClockJump> {
        let elapsed = now.saturating_duration_since(self.anchor).as_millis() as i64;
        let drift_ms = wall_ms - (self.anchor_wall_ms + elapsed);
        if drift_ms.abs() <= CLOCK_JUMP_THRESHOLD_MS {
            return None;
        }
        self.anchor = now;
        self.anchor_wall_ms = wall_ms;
        Some(ClockJump {
            ts_ms: wall_ms,
            drift_ms,
        })
    }
}

impl Default for ClockWatch {
    fn default() -> Self {
        Self::new()
    }
}

/// The database writer's queue: try_send that counts drops instead of
/// blocking (the EventHook discipline — never stall a tunnel task on the
/// log).
struct WriterQueue {
    tx: SyncSender<EventKind>,
    dropped: Arc<AtomicU64>,
}

impl WriterQueue {
    fn send(&self, ev: EventKind) {
        match self.tx.try_send(ev) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Where one share's events go: its database's writer, the host's sink, or
/// both. Shared by the share's [`ConnLog`] and every session and flow
/// handle; when the last of them is dropped the writer's queue closes (it
/// then flushes, writes its `share_stop` mark and exits) and the sink is
/// told the same.
struct Feed {
    share: ShareRef,
    writer: Option<WriterQueue>,
    sink: Option<Arc<dyn ConnLogSink>>,
}

impl Feed {
    /// Never blocks, as long as the sink keeps its word.
    fn send(&self, kind: EventKind) {
        self.tell_sink(kind);
        if let Some(writer) = &self.writer {
            writer.send(kind);
        }
    }

    /// For the two marks the writer makes for its database by itself.
    fn tell_sink(&self, kind: EventKind) {
        if let Some(sink) = &self.sink {
            sink.event(ConnLogEvent {
                share: self.share,
                kind,
            });
        }
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.tell_sink(EventKind::Mark {
            ts_ms: now_ms(),
            mark: Mark::ShareStop,
        });
    }
}

/// Open handle to the share's connection log. Created once per `share()`;
/// hands out per-session [`SessionLog`]s. Dropping every handle (sessions and
/// flows included) lets the writer thread flush, write a `share_stop` mark,
/// and exit, and hands a sink its [`Mark::ShareStop`].
pub struct ConnLog {
    feed: Arc<Feed>,
    cfg: ConnLogConfig,
}

impl ConnLog {
    /// Start the share's log. With a directory: open (or create) the
    /// database and start the writer thread. Errors are returned
    /// synchronously so a default-on log that cannot be written fails
    /// `share()` loudly instead of degrading silently from the start.
    /// `hook` receives [`TunnelEvent::ConnLogDegraded`](crate::TunnelEvent)
    /// when writing breaks at runtime. With a sink alone nothing is opened
    /// and nothing started: the hooks call the sink.
    pub fn open(
        cfg: ConnLogConfig,
        identity: &ShareIdentity,
        hook: crate::EventHook,
    ) -> Result<ConnLog, String> {
        let writer = match &cfg.dir {
            Some(dir) => Some(start_writer(dir, &cfg, identity, hook)?),
            None if cfg.sink.is_none() => {
                return Err("connlog: neither a directory nor a sink to log to".into());
            }
            None => {
                info!("connlog: logging to the host's sink only");
                None
            }
        };
        let feed = Arc::new(Feed {
            share: ShareRef {
                routing_hash: identity.routing_hash,
                share_id: identity.share_id,
            },
            writer,
            sink: cfg.sink.clone(),
        });
        // The database got its `share_start` when it was opened.
        feed.tell_sink(EventKind::Mark {
            ts_ms: now_ms(),
            mark: Mark::ShareStart,
        });
        Ok(ConnLog { feed, cfg })
    }

    /// Record a new accepted session. `relay` is the QUIC connection's remote
    /// address at accept time — the *relay's* address, since accepted
    /// sessions always bootstrap relay-via; it is recorded as such.
    pub(crate) fn session(&self, relay: SocketAddr) -> Arc<SessionLog> {
        let id = random_id();
        self.feed.send(EventKind::SessionStart {
            session: id,
            ts_ms: now_ms(),
            relay,
        });
        Arc::new(SessionLog {
            id,
            feed: self.feed.clone(),
            log_destinations: self.cfg.log_destinations,
            log_blocked: self.cfg.log_blocked,
            udp_idle: self.cfg.udp_idle,
            tcp_idle: self.cfg.tcp_idle,
            throttle: std::sync::Mutex::new(Throttle::new(
                self.cfg.max_flow_records_per_sec,
                self.cfg.flow_record_burst,
            )),
            seen_addrs: std::sync::Mutex::new(std::collections::HashSet::new()),
            ended: AtomicBool::new(false),
        })
    }
}

/// Open (or create) the database in `dir` and start its writer thread.
fn start_writer(
    dir: &Path,
    cfg: &ConnLogConfig,
    identity: &ShareIdentity,
    hook: crate::EventHook,
) -> Result<WriterQueue, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("connlog: create dir {}: {}", dir.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = dir.join(DB_FILE);
    let db = open_db(&path, identity, cfg.retention)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The -wal/-shm side files inherit the database file's mode.
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }

    let (tx, rx) = std::sync::mpsc::sync_channel::<EventKind>(CHANNEL_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    // The writer is the database's alone: it has no use for the sink.
    let mut writer_cfg = cfg.clone();
    writer_cfg.sink = None;
    let writer_dropped = dropped.clone();
    std::thread::Builder::new()
        .name("spora-connlog".into())
        .spawn(move || writer_loop(db, rx, writer_cfg, writer_dropped, hook))
        .map_err(|e| format!("connlog: spawn writer: {}", e))?;

    info!("connlog: logging to {}", path.display());
    Ok(WriterQueue { tx, dropped })
}

/// Per-session log handle. Flow hooks and the upgrade task hold this via
/// `Arc`; ending is idempotent and `Drop` is the fallback so a session can
/// never silently vanish from the log.
pub struct SessionLog {
    id: i64,
    feed: Arc<Feed>,
    log_destinations: bool,
    log_blocked: bool,
    pub(crate) udp_idle: Duration,
    pub(crate) tcp_idle: Duration,
    throttle: std::sync::Mutex<Throttle>,
    seen_addrs: std::sync::Mutex<std::collections::HashSet<(u8, SocketAddr)>>,
    ended: AtomicBool,
}

/// Cap on distinct (kind, addr) records per session. The `Reported` value is
/// client-chosen, so without a cap a client cycling fake endpoints every
/// upgrade round would grow both this set and the log without bound.
const MAX_SESSION_ADDRS: usize = 64;

impl SessionLog {
    /// Record what is known about an outer address for this session. The
    /// upgrade loop re-learns the same endpoints every retry round (~15s
    /// cadence), so each (kind, addr) pair is recorded once per session — a
    /// *changed* address still gets its own row and timestamp.
    pub(crate) fn addr(&self, kind: AddrKind, addr: SocketAddr) {
        {
            let mut seen = self.seen_addrs.lock().unwrap();
            if seen.len() >= MAX_SESSION_ADDRS || !seen.insert((kind as u8, addr)) {
                return;
            }
        }
        self.feed.send(EventKind::SessionAddr {
            session: self.id,
            ts_ms: now_ms(),
            kind,
            addr,
        });
    }

    /// Open a flow record. Returns `None` when flow logging is off for this
    /// session or the rate limiter suppressed the record (counted and
    /// surfaced as a `flow_throttle` mark) — callers proxy regardless.
    pub(crate) fn flow_open(
        &self,
        proto: u8,
        src: SocketAddr,
        dst: SocketAddr,
        confirmed: bool,
    ) -> Option<FlowGuard> {
        self.open_flow(proto, src, dst, confirmed, false)
    }

    /// Open the record of a flow of the share's own DNS forwarder: what the
    /// client at `src` sent to the forwarder's address, re-originated toward
    /// `upstream`. Like [`flow_open`](Self::flow_open) otherwise, and
    /// confirmed: only an exit that re-originates the flow knows its
    /// upstream.
    pub(crate) fn dns_flow_open(
        &self,
        proto: u8,
        src: SocketAddr,
        upstream: SocketAddr,
    ) -> Option<FlowGuard> {
        self.open_flow(proto, src, upstream, true, true)
    }

    fn open_flow(
        &self,
        proto: u8,
        src: SocketAddr,
        dst: SocketAddr,
        confirmed: bool,
        dns_forwarder: bool,
    ) -> Option<FlowGuard> {
        if !self.log_destinations || !self.allow_flow_record() {
            return None;
        }
        let id = random_id();
        let ts_ms = now_ms();
        self.feed.send(EventKind::FlowOpen {
            flow: id,
            session: self.id,
            ts_ms,
            proto,
            src,
            dst,
            confirmed,
            dns_forwarder,
        });
        Some(FlowGuard {
            id,
            session: self.id,
            feed: self.feed.clone(),
            up: Arc::new(AtomicU64::new(0)),
            down: Arc::new(AtomicU64::new(0)),
            established: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        })
    }

    /// Record a policy-refused flow (one self-contained row).
    pub(crate) fn flow_blocked(&self, proto: u8, src: SocketAddr, dst: SocketAddr) {
        if !self.log_destinations || !self.log_blocked || !self.allow_flow_record() {
            return;
        }
        self.feed.send(EventKind::FlowBlocked {
            flow: random_id(),
            session: self.id,
            ts_ms: now_ms(),
            proto,
            src,
            dst,
        });
    }

    fn allow_flow_record(&self) -> bool {
        let now = now_ms();
        // The lock is released before the event is sent: a sink is the
        // host's code.
        let (allowed, summary) = self.throttle.lock().unwrap().allow(now);
        self.flow_throttle(now, summary);
        allowed
    }

    /// Record a finished stretch of suppressed flow records.
    fn flow_throttle(&self, now: i64, summary: Option<(i64, i64, u64)>) {
        if let Some((from_ms, to_ms, suppressed)) = summary {
            self.feed.send(EventKind::Mark {
                ts_ms: now,
                mark: Mark::FlowThrottle {
                    session: self.id,
                    suppressed,
                    from_ms,
                    to_ms,
                },
            });
        }
    }

    /// Idempotent session end; `Drop` falls back to reason `"dropped"`.
    pub(crate) fn end(&self, reason: &'static str) {
        if !self.ended.swap(true, Ordering::SeqCst) {
            let now = now_ms();
            let summary = self.throttle.lock().unwrap().take_summary();
            self.flow_throttle(now, summary);
            self.feed.send(EventKind::SessionEnd {
                session: self.id,
                ts_ms: now,
                reason,
            });
        }
    }
}

impl Drop for SessionLog {
    fn drop(&mut self) {
        self.end("dropped");
    }
}

/// Drop-guard for one flow. The open record is written when the guard is
/// created; the close record is emitted exactly once — explicitly via
/// [`close`](FlowGuard::close), or from `Drop` with reason `"session_end"`.
/// Drop fires on clean completion, error paths, and abort-driven teardown
/// alike, which is what makes "flush flows at session end" automatic.
pub struct FlowGuard {
    id: i64,
    session: i64,
    feed: Arc<Feed>,
    /// Client→world bytes. Shared with whatever counts (a counting IO
    /// wrapper, the UDP send path, the meter).
    pub(crate) up: Arc<AtomicU64>,
    /// World→client bytes.
    pub(crate) down: Arc<AtomicU64>,
    established: AtomicBool,
    closed: AtomicBool,
}

impl FlowGuard {
    /// Mark the flow established and record the egress (post-NAT-ish) source
    /// address when known — for netstack TCP/UDP this is `getsockname()` of
    /// the re-origination socket, i.e. the source the destination actually
    /// saw from this host.
    pub(crate) fn established(&self, egress: Option<SocketAddr>) {
        if !self.established.swap(true, Ordering::SeqCst) {
            self.feed.send(EventKind::FlowEstablished {
                flow: self.id,
                session: self.session,
                egress,
            });
        }
    }

    pub(crate) fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
    }

    /// Close with an explicit reason. `idle_for` backdates the last-activity
    /// timestamp for idle-evicted flows (the sweep notices up to a sweep
    /// interval late).
    pub(crate) fn close(&self, reason: &'static str, idle_for: Duration) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.feed.send(EventKind::FlowClose {
                flow: self.id,
                session: self.session,
                last_ms: now_ms() - idle_for.as_millis() as i64,
                up: self.up.load(Ordering::Relaxed),
                down: self.down.load(Ordering::Relaxed),
                established: self.established.load(Ordering::SeqCst),
                reason,
            });
        }
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        self.close("session_end", Duration::ZERO);
    }
}

/// Token bucket with suppressed-record accounting.
struct Throttle {
    rate_per_sec: f64,
    burst: f64,
    tokens: f64,
    last_ms: i64,
    suppressed: u64,
    suppressed_from_ms: i64,
    suppressed_to_ms: i64,
}

impl Throttle {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
        Self {
            rate_per_sec: rate_per_sec.max(1) as f64,
            burst: burst.max(1) as f64,
            tokens: burst.max(1) as f64,
            last_ms: 0,
            suppressed: 0,
            suppressed_from_ms: 0,
            suppressed_to_ms: 0,
        }
    }

    /// Returns (allowed, optional summary of a *finished* suppression window).
    fn allow(&mut self, now_ms: i64) -> (bool, Option<(i64, i64, u64)>) {
        if self.last_ms == 0 {
            self.last_ms = now_ms;
        }
        let elapsed = (now_ms - self.last_ms).max(0) as f64 / 1000.0;
        self.last_ms = now_ms;
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            let summary = self.take_summary();
            (true, summary)
        } else {
            if self.suppressed == 0 {
                self.suppressed_from_ms = now_ms;
            }
            self.suppressed += 1;
            self.suppressed_to_ms = now_ms;
            (false, None)
        }
    }

    fn take_summary(&mut self) -> Option<(i64, i64, u64)> {
        if self.suppressed == 0 {
            return None;
        }
        let s = (
            self.suppressed_from_ms,
            self.suppressed_to_ms,
            self.suppressed,
        );
        self.suppressed = 0;
        Some(s)
    }
}

// ---------- Writer thread ----------

fn open_db(
    path: &Path,
    identity: &ShareIdentity,
    retention: Duration,
) -> Result<Connection, String> {
    let db =
        Connection::open(path).map_err(|e| format!("connlog: open {}: {}", path.display(), e))?;
    // A sweep (another share's, another process's) may be writing: wait for
    // it rather than fail a batch and mark the log degraded.
    db.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| format!("connlog: busy timeout: {}", e))?;
    // auto_vacuum must be set before the first table is created to take
    // effect; on an existing database the pragma is a no-op (kept FULL/INCR
    // from creation time).
    db.pragma_update(None, "auto_vacuum", "INCREMENTAL")
        .map_err(|e| format!("connlog: auto_vacuum: {}", e))?;
    db.pragma_update(None, "journal_mode", "WAL")
        .map_err(|e| format!("connlog: WAL: {}", e))?;
    db.pragma_update(None, "synchronous", "NORMAL")
        .map_err(|e| format!("connlog: synchronous: {}", e))?;
    db.execute_batch(SCHEMA)
        .map_err(|e| format!("connlog: schema: {}", e))?;

    let rk_hex: String = identity
        .routing_hash
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    let stored_rk: Option<String> = db
        .query_row("SELECT value FROM meta WHERE key='routing_hash'", [], |r| {
            r.get(0)
        })
        .ok();
    if let Some(stored) = stored_rk
        && stored != rk_hex
    {
        return Err(format!(
            "connlog: {} belongs to identity {}, not {} — use a per-identity directory",
            path.display(),
            &stored[..8.min(stored.len())],
            &rk_hex[..8]
        ));
    }
    let version = env!("CARGO_PKG_VERSION");
    db.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES
            ('format_version', ?1), ('routing_hash', ?2), ('created_ms', ?3)",
        rusqlite::params![FORMAT_VERSION.to_string(), rk_hex, now_ms().to_string()],
    )
    .map_err(|e| format!("connlog: meta: {}", e))?;
    db.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('software_version', ?1), (?2, ?3)",
        rusqlite::params![
            version,
            META_RETENTION_MS,
            retention.as_millis().to_string()
        ],
    )
    .map_err(|e| format!("connlog: meta: {}", e))?;
    insert_mark(&db, now_ms(), Mark::ShareStart)
        .map_err(|e| format!("connlog: share_start mark: {}", e))?;
    Ok(db)
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id         INTEGER PRIMARY KEY,
    start_ms   INTEGER NOT NULL,
    end_ms     INTEGER,
    end_reason TEXT,
    relay_addr TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS session_addrs (
    session_id INTEGER NOT NULL,
    ts_ms      INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    addr       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS session_addrs_session ON session_addrs(session_id);
CREATE TABLE IF NOT EXISTS flows (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL,
    proto       INTEGER NOT NULL,
    src_ip      TEXT NOT NULL,
    src_port    INTEGER NOT NULL,
    dst_ip      TEXT NOT NULL,
    dst_port    INTEGER NOT NULL,
    first_ms    INTEGER NOT NULL,
    last_ms     INTEGER,
    bytes_up    INTEGER NOT NULL DEFAULT 0,
    bytes_down  INTEGER NOT NULL DEFAULT 0,
    egress_addr TEXT,
    established INTEGER NOT NULL DEFAULT 0,
    confirmed   INTEGER NOT NULL DEFAULT 1,
    end_reason  TEXT
);
CREATE INDEX IF NOT EXISTS flows_dst  ON flows(dst_ip, first_ms);
CREATE INDEX IF NOT EXISTS flows_time ON flows(first_ms);
CREATE TABLE IF NOT EXISTS marks (
    seq    INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms  INTEGER NOT NULL,
    kind   TEXT NOT NULL,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS holds (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    from_ms    INTEGER NOT NULL,
    to_ms      INTEGER NOT NULL,
    note       TEXT,
    created_ms INTEGER NOT NULL
);
";

struct WriterState {
    clock: ClockWatch,
    dropped_seen: u64,
    last_sweep: Option<Instant>,
    /// Set after a write failure; cleared (with a log_gap mark) on recovery.
    degraded_since_ms: Option<i64>,
    /// The sweep of the other shares' logs ([`ConnLogConfig::sweep_siblings`]),
    /// on a thread of its own: their databases (another process may be
    /// writing one) must never hold this share's writes up.
    sibling_sweep: Option<std::thread::JoinHandle<()>>,
}

fn insert_mark(db: &Connection, ts_ms: i64, mark: Mark) -> Result<usize, rusqlite::Error> {
    db.execute(
        "INSERT INTO marks(ts_ms, kind, detail) VALUES (?1, ?2, ?3)",
        rusqlite::params![ts_ms, mark.kind(), mark.detail()],
    )
}

fn writer_loop(
    mut db: Connection,
    rx: Receiver<EventKind>,
    cfg: ConnLogConfig,
    dropped: Arc<AtomicU64>,
    hook: crate::EventHook,
) {
    let mut state = WriterState {
        clock: ClockWatch::new(),
        dropped_seen: 0,
        last_sweep: None,
        degraded_since_ms: None,
        sibling_sweep: None,
    };
    let mut batch: Vec<EventKind> = Vec::new();

    loop {
        let disconnected = match rx.recv_timeout(cfg.flush_interval) {
            Ok(ev) => {
                // Drain whatever is immediately available (bounded by the
                // channel capacity) into one transaction.
                batch.push(ev);
                while batch.len() < CHANNEL_CAPACITY {
                    match rx.try_recv() {
                        Ok(ev) => batch.push(ev),
                        Err(_) => break,
                    }
                }
                false
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => false,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => true,
        };

        housekeeping(&mut db, &cfg, &mut state, &dropped, &mut batch);

        if !batch.is_empty() {
            match flush_batch(&mut db, &cfg, &batch) {
                Ok(()) => {
                    if let Some(from_ms) = state.degraded_since_ms.take() {
                        let _ = insert_mark(&db, now_ms(), Mark::WriteError { from_ms });
                        info!("connlog: writer recovered");
                    }
                    batch.clear();
                }
                Err(e) => {
                    // Keep the batch and retry next round; the tunnel is never
                    // affected. The gap becomes visible via the log_gap mark
                    // written on recovery (and the drop counter if the channel
                    // backs up meanwhile).
                    if state.degraded_since_ms.is_none() {
                        state.degraded_since_ms = Some(now_ms());
                        error!(
                            "connlog: write failed (will retry, tunnel unaffected): {}",
                            e
                        );
                        if let Some(h) = &hook {
                            h(crate::TunnelEvent::ConnLogDegraded {
                                detail: e.to_string(),
                            });
                        }
                    }
                    if batch.len() >= CHANNEL_CAPACITY {
                        let dropped_now = batch.len() as u64;
                        dropped.fetch_add(dropped_now, Ordering::Relaxed);
                        warn!(
                            "connlog: dropping {} buffered records while degraded",
                            dropped_now
                        );
                        batch.clear();
                    }
                }
            }
        }

        if disconnected {
            let _ = insert_mark(&db, now_ms(), Mark::ShareStop);
            let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            info!("connlog: writer stopped");
            return;
        }
    }
}

fn housekeeping(
    db: &mut Connection,
    cfg: &ConnLogConfig,
    state: &mut WriterState,
    dropped: &AtomicU64,
    batch: &mut Vec<EventKind>,
) {
    // Clock-jump detection: wall time diverging from the monotonic clock
    // (suspend, NTP step, manual change) is recorded so a reader can
    // reconstruct the true timeline instead of silently mis-ordering.
    let actual = now_ms();
    if let Some(jump) = state.clock.observe(Instant::now(), actual) {
        batch.push(jump.mark());
    }

    // Fold channel-overflow drops into a visible gap record.
    let cur = dropped.load(Ordering::Relaxed);
    if cur > state.dropped_seen {
        batch.push(EventKind::Mark {
            ts_ms: actual,
            mark: Mark::QueueFull {
                dropped: cur - state.dropped_seen,
            },
        });
        state.dropped_seen = cur;
    }

    let due = state
        .last_sweep
        .is_none_or(|t| t.elapsed() >= RETENTION_SWEEP_INTERVAL);
    if due {
        state.last_sweep = Some(Instant::now());
        if let Err(e) = retention_sweep(db, cfg.retention) {
            warn!("connlog: retention sweep failed: {}", e);
        }
        let _ = db.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        // The previous round still running (a sibling stuck behind a busy
        // database) skips this one.
        if cfg.sweep_siblings
            && let Some(dir) = cfg.dir.clone()
            && state.sibling_sweep.as_ref().is_none_or(|t| t.is_finished())
        {
            let fallback = cfg.retention;
            state.sibling_sweep = std::thread::Builder::new()
                .name("spora-connlog-sweep".into())
                .spawn(move || sweep_siblings(&dir, fallback))
                .map_err(|e| {
                    warn!(
                        "connlog: cannot start the sweep of other shares' logs: {}",
                        e
                    )
                })
                .ok();
        }
    }
}

fn flush_batch(
    db: &mut Connection,
    cfg: &ConnLogConfig,
    batch: &[EventKind],
) -> Result<(), rusqlite::Error> {
    let tx = db.transaction()?;
    for ev in batch {
        match ev {
            EventKind::SessionStart {
                session: id,
                ts_ms,
                relay,
            } => {
                tx.execute(
                    "INSERT OR IGNORE INTO sessions(id, start_ms, relay_addr) VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, ts_ms, relay.to_string()],
                )?;
            }
            EventKind::SessionAddr {
                session,
                ts_ms,
                kind,
                addr,
            } => {
                tx.execute(
                    "INSERT INTO session_addrs(session_id, ts_ms, kind, addr) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![session, ts_ms, kind.as_str(), addr.to_string()],
                )?;
            }
            EventKind::SessionEnd {
                session,
                ts_ms,
                reason,
            } => {
                tx.execute(
                    "UPDATE sessions SET end_ms=?2, end_reason=?3 WHERE id=?1 AND end_ms IS NULL",
                    rusqlite::params![session, ts_ms, reason],
                )?;
            }
            EventKind::FlowOpen {
                flow: id,
                session,
                ts_ms,
                proto,
                src,
                dst,
                confirmed,
                // Not stored: the schema is what existing logs and their
                // readers have. Here a forwarded query is a flow to its
                // upstream like any other.
                dns_forwarder: _,
            } => {
                tx.execute(
                    "INSERT OR IGNORE INTO flows(id, session_id, proto, src_ip, src_port, dst_ip, dst_port, first_ms, confirmed)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        id,
                        session,
                        proto,
                        src.ip().to_string(),
                        src.port(),
                        dst.ip().to_string(),
                        dst.port(),
                        ts_ms,
                        confirmed
                    ],
                )?;
                // Unconfirmed flows (meter path) get one shot at conntrack
                // enrichment: the kernel's entry is freshest right after the
                // first packet, and we're already off the hot path here.
                if !confirmed
                    && let Some(lookup) = &cfg.egress_lookup
                    && let Some(egress) = lookup(*proto, *src, *dst)
                {
                    tx.execute(
                        "UPDATE flows SET egress_addr=?2 WHERE id=?1",
                        rusqlite::params![id, egress.to_string()],
                    )?;
                }
            }
            EventKind::FlowBlocked {
                flow: id,
                session,
                ts_ms,
                proto,
                src,
                dst,
            } => {
                tx.execute(
                    "INSERT OR IGNORE INTO flows(id, session_id, proto, src_ip, src_port, dst_ip, dst_port, first_ms, last_ms, end_reason, confirmed)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, 'blocked', 1)",
                    rusqlite::params![
                        id,
                        session,
                        proto,
                        src.ip().to_string(),
                        src.port(),
                        dst.ip().to_string(),
                        dst.port(),
                        ts_ms
                    ],
                )?;
            }
            EventKind::FlowEstablished {
                flow: id, egress, ..
            } => {
                tx.execute(
                    "UPDATE flows SET established=1, egress_addr=COALESCE(?2, egress_addr) WHERE id=?1",
                    rusqlite::params![id, egress.map(|a| a.to_string())],
                )?;
            }
            EventKind::FlowClose {
                flow: id,
                last_ms,
                up,
                down,
                established,
                reason,
                ..
            } => {
                // MAX(.., first_ms): idle backdating computes last_ms from a
                // monotonic elapsed value, so a wall-clock step between open
                // and close could otherwise place last_ms before first_ms.
                tx.execute(
                    "UPDATE flows SET last_ms=MAX(?2, first_ms), bytes_up=?3, bytes_down=?4,
                        established=MAX(established, ?5), end_reason=?6
                     WHERE id=?1 AND end_reason IS NULL",
                    rusqlite::params![id, last_ms, up, down, *established, reason],
                )?;
            }
            EventKind::Mark { ts_ms, mark } => {
                insert_mark(&tx, *ts_ms, *mark)?;
            }
        }
    }
    tx.commit()
}

/// What a retention sweep deleted, in rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    pub flows: usize,
    /// Sessions, with their addresses.
    pub sessions: usize,
    pub marks: usize,
}

impl Swept {
    pub fn records(&self) -> usize {
        self.flows + self.sessions + self.marks
    }
}

/// Delete expired records, skipping anything overlapping a hold range.
fn retention_sweep(db: &mut Connection, retention: Duration) -> Result<Swept, rusqlite::Error> {
    let retention_ms = i64::try_from(retention.as_millis()).unwrap_or(i64::MAX);
    let cutoff = now_ms().saturating_sub(retention_ms);
    // IMMEDIATE: take the write lock up front, so a writer elsewhere makes
    // this wait (busy timeout) instead of failing it halfway.
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // A flow with last_ms NULL is still open (or was lost to a crash): its
    // age is judged by first_ms, but it is never deleted while its session
    // is younger than the cutoff.
    let flows = tx.execute(
        "DELETE FROM flows WHERE COALESCE(last_ms, first_ms) < ?1
           AND NOT EXISTS (SELECT 1 FROM holds h
                           WHERE flows.first_ms <= h.to_ms
                             AND COALESCE(flows.last_ms, flows.first_ms) >= h.from_ms)",
        rusqlite::params![cutoff],
    )?;
    let sessions = tx.execute(
        "DELETE FROM sessions WHERE COALESCE(end_ms, start_ms) < ?1
           AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM holds h
                           WHERE sessions.start_ms <= h.to_ms
                             AND COALESCE(sessions.end_ms, sessions.start_ms) >= h.from_ms)",
        rusqlite::params![cutoff],
    )?;
    tx.execute(
        "DELETE FROM session_addrs
         WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = session_addrs.session_id)",
        [],
    )?;
    let marks = tx.execute(
        "DELETE FROM marks WHERE ts_ms < ?1
           AND NOT EXISTS (SELECT 1 FROM holds h WHERE marks.ts_ms BETWEEN h.from_ms AND h.to_ms)",
        rusqlite::params![cutoff],
    )?;
    tx.commit()?;
    let _ = db.execute_batch("PRAGMA incremental_vacuum;");
    Ok(Swept {
        flows,
        sessions,
        marks,
    })
}

// ---------- Sweeping the logs of shares that are not running ----------
//
// A share's own writer sweeps its log while it runs. A share that is
// replaced (new relays, a new URL) or deleted leaves its log behind on
// purpose — it is the sharer's record of what that share was used for — but
// nothing would ever sweep it again, so it would outlive its retention.

/// Sweep the connection log in `dir` by retention, as its share's writer
/// would: records older than the retention its share last ran with
/// (recorded in the log), or `fallback_retention` for a log that does not
/// say (written before it was recorded), are deleted unless a hold pins
/// them. Returns `Ok(None)` when `dir` holds no log: it never creates one,
/// nor deletes a file or a directory.
///
/// Safe while a share writes the log, here or in another process: the
/// database is in WAL mode and both sides wait for each other's writes. A
/// symlinked database is refused, and so is a database that is not a
/// connection log or that a newer format wrote. Blocking (SQLite I/O, at
/// most a few seconds' wait for a busy database).
pub fn sweep_dir(dir: &Path, fallback_retention: Duration) -> Result<Option<Swept>, String> {
    // SQLITE_OPEN_NOFOLLOW refuses a path with a symlink anywhere in it, and
    // ordinary paths have them (Android's filesDir is under /data/user/0, a
    // symlink to /data/data): the directory is resolved first, so that only
    // the database file itself is held to it.
    let dir = match std::fs::canonicalize(dir) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {}", dir.display(), e)),
    };
    let path = dir.join(DB_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {}", path.display(), e)),
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!("{}: not a regular file", path.display()));
        }
        Ok(_) => {}
    }
    use rusqlite::OpenFlags;
    // No CREATE: a database that vanished meanwhile is not made anew.
    let mut db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|e| format!("open {}: {}", path.display(), e))?;
    db.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| format!("{}: busy timeout: {}", path.display(), e))?;
    let meta = |key: &str| -> Result<Option<String>, rusqlite::Error> {
        match db.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0)) {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    };
    let not_a_log = |why: String| format!("{}: not a connection log ({})", path.display(), why);
    let version = meta("format_version")
        .map_err(|e| not_a_log(e.to_string()))?
        .ok_or_else(|| not_a_log("no format version".into()))?;
    match version.parse::<i64>() {
        Ok(v) if v <= FORMAT_VERSION => {}
        Ok(v) => {
            return Err(format!(
                "{}: format {} is newer than this version reads ({})",
                path.display(),
                v,
                FORMAT_VERSION
            ));
        }
        Err(_) => return Err(not_a_log(format!("format version {:?}", version))),
    }
    let retention = meta(META_RETENTION_MS)
        .map_err(|e| format!("{}: {}", path.display(), e))?
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(fallback_retention);
    retention_sweep(&mut db, retention)
        .map(Some)
        .map_err(|e| format!("{}: sweep: {}", path.display(), e))
}

/// One log [`sweep_root`] found, and how its sweep went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweptLog {
    pub dir: PathBuf,
    pub result: Result<Swept, String>,
}

/// [`sweep_dir`] for every share's log under `root`, the directory a
/// platform keeps one log directory per share in, except the directory
/// named `skip` (a running share's own, which its writer sweeps). Only real
/// directories are looked at (a symlink is passed over), and those without
/// a log are passed over silently. A log that cannot be swept does not stop
/// the others: each comes back with its own result.
pub fn sweep_root(
    root: &Path,
    skip: Option<&std::ffi::OsStr>,
    fallback_retention: Duration,
) -> Result<Vec<SweptLog>, String> {
    let entries = std::fs::read_dir(root).map_err(|e| format!("{}: {}", root.display(), e))?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {}", root.display(), e))?;
        if skip.is_some_and(|s| s == entry.file_name()) {
            continue;
        }
        // DirEntry::file_type does not follow a symlink.
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let dir = entry.path();
        if let Some(result) = sweep_dir(&dir, fallback_retention).transpose() {
            out.push(SweptLog { dir, result });
        }
    }
    Ok(out)
}

/// [`ConnLogConfig::sweep_siblings`]: the other logs under `own`'s parent.
fn sweep_siblings(own: &Path, fallback_retention: Duration) {
    let Some(root) = own.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    match sweep_root(root, own.file_name(), fallback_retention) {
        Err(e) => warn!("connlog: cannot sweep the other shares' logs: {}", e),
        Ok(logs) => {
            for log in logs {
                match log.result {
                    Ok(s) if s.records() > 0 => info!(
                        "connlog: swept {} expired records from {}",
                        s.records(),
                        log.dir.display()
                    ),
                    Ok(_) => {}
                    Err(e) => warn!("connlog: cannot sweep another share's log: {}", e),
                }
            }
        }
    }
}

// ---------- Read side (used by the CLI's `spora log` and by tests) ----------

/// Open a connlog database read-only.
pub fn open_readonly(dir: &Path) -> Result<Connection, String> {
    let path = dir.join(DB_FILE);
    Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open {}: {}", path.display(), e))
}

/// Open a connlog database read-write (hold management). Its writes wait
/// for a running share's writer, or a sweep, to finish theirs.
pub fn open_readwrite(dir: &Path) -> Result<Connection, String> {
    let path = dir.join(DB_FILE);
    let db = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|e| format!("open {}: {}", path.display(), e))?;
    db.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| format!("{}: busy timeout: {}", path.display(), e))?;
    Ok(db)
}

#[derive(Debug, Clone)]
pub struct FlowRow {
    pub id: i64,
    pub session_id: i64,
    pub proto: u8,
    pub src: String,
    pub src_port: u16,
    pub dst: String,
    pub dst_port: u16,
    pub first_ms: i64,
    pub last_ms: Option<i64>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub egress_addr: Option<String>,
    pub established: bool,
    pub confirmed: bool,
    pub end_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct FlowQuery {
    /// Destination IP to match (canonicalized).
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub session: Option<i64>,
    /// Match flows whose [first,last] interval overlaps [from,to].
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
}

pub fn query_flows(db: &Connection, q: &FlowQuery) -> Result<Vec<FlowRow>, String> {
    let mut sql = String::from(
        "SELECT id, session_id, proto, src_ip, src_port, dst_ip, dst_port, first_ms, last_ms,
                bytes_up, bytes_down, egress_addr, established, confirmed, end_reason
         FROM flows WHERE 1=1",
    );
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if let Some(ip) = q.ip {
        params.push(Box::new(ip.to_string()));
        sql.push_str(&format!(" AND dst_ip = ?{}", params.len()));
    }
    if let Some(port) = q.port {
        params.push(Box::new(port));
        sql.push_str(&format!(" AND dst_port = ?{}", params.len()));
    }
    if let Some(session) = q.session {
        params.push(Box::new(session));
        sql.push_str(&format!(" AND session_id = ?{}", params.len()));
    }
    if let Some(to) = q.to_ms {
        params.push(Box::new(to));
        sql.push_str(&format!(" AND first_ms <= ?{}", params.len()));
    }
    if let Some(from) = q.from_ms {
        params.push(Box::new(from));
        sql.push_str(&format!(
            " AND (last_ms IS NULL OR last_ms >= ?{})",
            params.len()
        ));
    }
    sql.push_str(" ORDER BY first_ms");
    let mut stmt = db.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(
            rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
            |r| {
                Ok(FlowRow {
                    id: r.get(0)?,
                    session_id: r.get(1)?,
                    proto: r.get(2)?,
                    src: r.get(3)?,
                    src_port: r.get(4)?,
                    dst: r.get(5)?,
                    dst_port: r.get(6)?,
                    first_ms: r.get(7)?,
                    last_ms: r.get(8)?,
                    bytes_up: r.get::<_, i64>(9)? as u64,
                    bytes_down: r.get::<_, i64>(10)? as u64,
                    egress_addr: r.get(11)?,
                    established: r.get(12)?,
                    confirmed: r.get(13)?,
                    end_reason: r.get(14)?,
                })
            },
        )
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: i64,
    pub start_ms: i64,
    pub end_ms: Option<i64>,
    pub end_reason: Option<String>,
    pub relay_addr: String,
    /// (ts_ms, kind, addr) records, oldest first.
    pub addrs: Vec<(i64, String, String)>,
}

pub fn query_sessions(db: &Connection, ids: Option<&[i64]>) -> Result<Vec<SessionRow>, String> {
    let sql = match ids {
        Some(ids) => format!(
            "SELECT id, start_ms, end_ms, end_reason, relay_addr FROM sessions WHERE id IN ({}) ORDER BY start_ms",
            ids.iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
        None => {
            "SELECT id, start_ms, end_ms, end_reason, relay_addr FROM sessions ORDER BY start_ms"
                .to_string()
        }
    };
    let mut stmt = db.prepare(&sql).map_err(|e| e.to_string())?;
    let mut sessions = stmt
        .query_map([], |r| {
            Ok(SessionRow {
                id: r.get(0)?,
                start_ms: r.get(1)?,
                end_ms: r.get(2)?,
                end_reason: r.get(3)?,
                relay_addr: r.get(4)?,
                addrs: Vec::new(),
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut addr_stmt = db
        .prepare("SELECT ts_ms, kind, addr FROM session_addrs WHERE session_id=?1 ORDER BY ts_ms")
        .map_err(|e| e.to_string())?;
    for s in &mut sessions {
        s.addrs = addr_stmt
            .query_map([s.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
    }
    Ok(sessions)
}

#[derive(Debug, Clone)]
pub struct MarkRow {
    pub ts_ms: i64,
    pub kind: String,
    pub detail: Option<String>,
}

/// Marks overlapping a window — `spora log query` surfaces these so a gap or
/// clock jump inside the queried interval is never silently omitted.
pub fn query_marks(
    db: &Connection,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
) -> Result<Vec<MarkRow>, String> {
    let mut stmt = db
        .prepare(
            "SELECT ts_ms, kind, detail FROM marks WHERE ts_ms >= ?1 AND ts_ms <= ?2 ORDER BY seq",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(
            rusqlite::params![from_ms.unwrap_or(0), to_ms.unwrap_or(i64::MAX)],
            |r| {
                Ok(MarkRow {
                    ts_ms: r.get(0)?,
                    kind: r.get(1)?,
                    detail: r.get(2)?,
                })
            },
        )
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Pin a time range against the retention sweep (legal hold / preservation
/// request). Returns the hold id.
pub fn add_hold(
    db: &Connection,
    from_ms: i64,
    to_ms: i64,
    note: Option<&str>,
) -> Result<i64, String> {
    db.execute(
        "INSERT INTO holds(from_ms, to_ms, note, created_ms) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![from_ms, to_ms, note, now_ms()],
    )
    .map_err(|e| e.to_string())?;
    Ok(db.last_insert_rowid())
}

/// `(id, from_ms, to_ms, note)`.
pub type HoldRow = (i64, i64, i64, Option<String>);

pub fn list_holds(db: &Connection) -> Result<Vec<HoldRow>, String> {
    let mut stmt = db
        .prepare("SELECT id, from_ms, to_ms, note FROM holds ORDER BY id")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn remove_hold(db: &Connection, id: i64) -> Result<bool, String> {
    let n = db
        .execute("DELETE FROM holds WHERE id=?1", rusqlite::params![id])
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn addr(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))
    }

    fn test_cfg(dir: &Path) -> ConnLogConfig {
        let mut cfg = ConnLogConfig::in_dir(dir);
        cfg.flush_interval = Duration::from_millis(20);
        cfg
    }

    /// Poll the database until `pred` passes (the writer thread is async to
    /// the test) or the deadline expires.
    fn wait_for<F: Fn(&Connection) -> bool>(dir: &Path, pred: F) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(db) = open_readonly(dir)
                && pred(&db)
            {
                return;
            }
            assert!(Instant::now() < deadline, "condition not met within 5s");
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn flow_count(db: &Connection) -> i64 {
        db.query_row("SELECT COUNT(*) FROM flows", [], |r| r.get(0))
            .unwrap_or(0)
    }

    #[test]
    fn session_and_flow_lifecycle_lands_in_db() {
        let dir = tempfile::tempdir().unwrap();
        let identity = ShareIdentity::generate();
        let log = ConnLog::open(test_cfg(dir.path()), &identity, None).unwrap();

        let session = log.session(addr([203, 0, 113, 1], 443));
        session.addr(AddrKind::Reported, addr([198, 51, 100, 7], 6000));
        session.addr(AddrKind::PunchVerified, addr([198, 51, 100, 7], 6001));

        let flow = session
            .flow_open(
                6,
                addr([10, 0, 85, 2], 50000),
                addr([93, 184, 216, 34], 443),
                true,
            )
            .unwrap();
        flow.established(Some(addr([192, 0, 2, 10], 41000)));
        flow.add_up(1200);
        flow.add_down(48_000);
        flow.close("closed", Duration::ZERO);
        drop(flow);

        session.flow_blocked(6, addr([10, 0, 85, 2], 50001), addr([192, 168, 1, 1], 80));
        session.end("ended");
        drop(session);
        drop(log);

        wait_for(dir.path(), |db| {
            flow_count(db) == 2
                && db
                    .query_row(
                        "SELECT COUNT(*) FROM marks WHERE kind='share_stop'",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(0)
                    == 1
        });

        let db = open_readonly(dir.path()).unwrap();
        let flows = query_flows(
            &db,
            &FlowQuery {
                ip: Some("93.184.216.34".parse().unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(flows.len(), 1);
        let f = &flows[0];
        assert_eq!(f.dst_port, 443);
        assert_eq!(f.bytes_up, 1200);
        assert_eq!(f.bytes_down, 48_000);
        assert!(f.established);
        assert_eq!(f.egress_addr.as_deref(), Some("192.0.2.10:41000"));
        assert_eq!(f.end_reason.as_deref(), Some("closed"));

        let blocked = query_flows(
            &db,
            &FlowQuery {
                ip: Some("192.168.1.1".parse().unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].end_reason.as_deref(), Some("blocked"));

        let sessions = query_sessions(&db, None).unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].end_reason.as_deref(), Some("ended"));
        assert_eq!(sessions[0].addrs.len(), 2);
        assert_eq!(sessions[0].relay_addr, "203.0.113.1:443");
    }

    #[test]
    fn dropped_flow_guard_closes_with_session_end() {
        let dir = tempfile::tempdir().unwrap();
        let identity = ShareIdentity::generate();
        let log = ConnLog::open(test_cfg(dir.path()), &identity, None).unwrap();
        let session = log.session(addr([203, 0, 113, 1], 443));
        let flow = session
            .flow_open(17, addr([10, 0, 85, 2], 5353), addr([8, 8, 8, 8], 53), true)
            .unwrap();
        flow.add_up(64);
        // Simulate abort-driven teardown: the guard is dropped, never closed.
        drop(flow);
        drop(session);
        drop(log);

        wait_for(dir.path(), |db| {
            db.query_row(
                "SELECT COUNT(*) FROM flows WHERE end_reason='session_end' AND bytes_up=64",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
                == 1
        });
    }

    #[test]
    fn throttle_suppresses_and_summarizes() {
        let dir = tempfile::tempdir().unwrap();
        let identity = ShareIdentity::generate();
        let mut cfg = test_cfg(dir.path());
        cfg.max_flow_records_per_sec = 1;
        cfg.flow_record_burst = 5;
        let log = ConnLog::open(cfg, &identity, None).unwrap();
        let session = log.session(addr([203, 0, 113, 1], 443));

        let mut opened = 0;
        for i in 0..50u16 {
            if let Some(f) = session.flow_open(
                17,
                addr([10, 0, 85, 2], 40000 + i),
                addr([8, 8, 8, 8], 53),
                true,
            ) {
                opened += 1;
                f.close("closed", Duration::ZERO);
            }
        }
        assert!(
            opened <= 6,
            "burst cap should limit records, got {}",
            opened
        );
        session.end("ended");
        drop(session);
        drop(log);

        wait_for(dir.path(), |db| {
            db.query_row(
                "SELECT COUNT(*) FROM marks WHERE kind='flow_throttle'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
                >= 1
        });
        let db = open_readonly(dir.path()).unwrap();
        let marks = query_marks(&db, None, None).unwrap();
        let throttle = marks.iter().find(|m| m.kind == "flow_throttle").unwrap();
        assert!(
            throttle
                .detail
                .as_deref()
                .unwrap()
                .contains("\"suppressed\":")
        );
    }

    #[test]
    fn sessions_only_mode_logs_no_flows() {
        let dir = tempfile::tempdir().unwrap();
        let identity = ShareIdentity::generate();
        let mut cfg = test_cfg(dir.path());
        cfg.log_destinations = false;
        let log = ConnLog::open(cfg, &identity, None).unwrap();
        let session = log.session(addr([203, 0, 113, 1], 443));
        assert!(
            session
                .flow_open(
                    6,
                    addr([10, 0, 85, 2], 50000),
                    addr([93, 184, 216, 34], 443),
                    true
                )
                .is_none()
        );
        session.flow_blocked(6, addr([10, 0, 85, 2], 50001), addr([192, 168, 1, 1], 80));
        session.end("ended");
        drop(session);
        drop(log);

        wait_for(dir.path(), |db| {
            db.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                == 1
        });
        let db = open_readonly(dir.path()).unwrap();
        assert_eq!(flow_count(&db), 0);
    }

    #[test]
    fn retention_sweep_respects_holds() {
        let dir = tempfile::tempdir().unwrap();
        let identity = ShareIdentity::generate();
        let log = ConnLog::open(test_cfg(dir.path()), &identity, None).unwrap();
        drop(log); // schema exists; writer exits
        wait_for(dir.path(), |db| {
            db.query_row(
                "SELECT COUNT(*) FROM marks WHERE kind='share_stop'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
                == 1
        });

        let db = open_readwrite(dir.path()).unwrap();
        let now = now_ms();
        let old = now - 200 * 24 * 3600 * 1000; // 200 days ago
        // Session 2 (and its flow) sit outside the hold window below.
        db.execute(
            "INSERT INTO sessions(id, start_ms, end_ms, relay_addr) VALUES (1, ?1, ?1, 'r'), (2, ?2, ?2, 'r')",
            rusqlite::params![old, old - 1000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO flows(id, session_id, proto, src_ip, src_port, dst_ip, dst_port, first_ms, last_ms)
             VALUES (10, 1, 6, 's', 1, 'held.example', 443, ?1, ?1),
                    (11, 2, 6, 's', 1, 'expired.example', 443, ?2, ?2)",
            rusqlite::params![old, old - 1000],
        )
        .unwrap();
        // Hold covering flow 10's interval only.
        add_hold(&db, old - 10, old + 10, Some("preservation request")).unwrap();
        drop(db);

        let mut db = open_readwrite(dir.path()).unwrap();
        retention_sweep(&mut db, Duration::from_secs(90 * 24 * 3600)).unwrap();

        let remaining: Vec<String> = {
            let mut stmt = db.prepare("SELECT dst_ip FROM flows ORDER BY id").unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(remaining, vec!["held.example".to_string()]);
        // Session 1 still has a flow → survives; session 2 lost its flow → gone.
        let session_ids: Vec<i64> = {
            let mut stmt = db.prepare("SELECT id FROM sessions ORDER BY id").unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(session_ids, vec![1]);
    }

    #[test]
    fn rejects_db_of_a_different_identity() {
        let dir = tempfile::tempdir().unwrap();
        let id_a = ShareIdentity::generate();
        let id_b = ShareIdentity::generate();
        let log = ConnLog::open(test_cfg(dir.path()), &id_a, None).unwrap();
        drop(log);
        wait_for(dir.path(), |db| {
            db.query_row(
                "SELECT COUNT(*) FROM marks WHERE kind='share_stop'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
                >= 1
        });
        let err = match ConnLog::open(test_cfg(dir.path()), &id_b, None) {
            Ok(_) => panic!("opening another identity's log must fail"),
            Err(e) => e,
        };
        assert!(err.contains("belongs to identity"), "{}", err);
    }

    #[test]
    fn flow_query_overlap_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let identity = ShareIdentity::generate();
        let log = ConnLog::open(test_cfg(dir.path()), &identity, None).unwrap();
        drop(log);
        wait_for(dir.path(), |db| {
            db.query_row("SELECT COUNT(*) FROM marks", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                >= 1
        });

        let db = open_readwrite(dir.path()).unwrap();
        db.execute(
            "INSERT INTO flows(id, session_id, proto, src_ip, src_port, dst_ip, dst_port, first_ms, last_ms)
             VALUES (1, 1, 6, 's', 1, '1.2.3.4', 443, 1000, 2000),
                    (2, 1, 6, 's', 1, '1.2.3.4', 443, 5000, NULL),
                    (3, 1, 6, 's', 1, '1.2.3.4', 443, 9000, 9500)",
            [],
        )
        .unwrap();

        // Window [1500, 6000]: flow 1 overlaps, flow 2 (still open) counts,
        // flow 3 starts after the window.
        let rows = query_flows(
            &db,
            &FlowQuery {
                ip: Some("1.2.3.4".parse().unwrap()),
                from_ms: Some(1500),
                to_ms: Some(6000),
                ..Default::default()
            },
        )
        .unwrap();
        let ids: Vec<i64> = rows.iter().map(|f| f.id).collect();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn throttle_token_bucket_refills() {
        let mut t = Throttle::new(10, 10);
        let t0 = 1_000_000i64;
        for i in 0..10 {
            assert!(t.allow(t0 + i).0, "burst allows first 10");
        }
        assert!(!t.allow(t0 + 11).0, "bucket empty");
        assert!(!t.allow(t0 + 12).0);
        // 500ms later: 5 tokens refilled, and the first allow carries the
        // suppression summary.
        let (ok, summary) = t.allow(t0 + 512);
        assert!(ok);
        let (from, to, count) = summary.expect("summary of the finished window");
        assert_eq!(count, 2);
        assert!(from <= to);
    }

    const DAY_MS: i64 = 24 * 3600 * 1000;

    fn days(n: u64) -> Duration {
        Duration::from_secs(n * 24 * 3600)
    }

    fn share_stopped(db: &Connection) -> bool {
        db.query_row(
            "SELECT COUNT(*) FROM marks WHERE kind='share_stop'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
            >= 1
    }

    /// The log of a share that ran (with `retention`) and stopped.
    fn stopped_log(dir: &Path, retention: Duration) {
        let mut cfg = test_cfg(dir);
        cfg.retention = retention;
        drop(ConnLog::open(cfg, &ShareIdentity::generate(), None).unwrap());
        wait_for(dir, share_stopped);
    }

    /// A flow `age_ms` old, to `dst`, in a session of its own. Returns its
    /// timestamp, for a hold that must cover exactly that flow.
    fn insert_flow(dir: &Path, id: i64, dst: &str, age_ms: i64) -> i64 {
        let at = now_ms() - age_ms;
        let db = open_readwrite(dir).unwrap();
        db.execute(
            "INSERT INTO sessions(id, start_ms, end_ms, relay_addr) VALUES (?1, ?2, ?2, 'r')",
            rusqlite::params![id, at],
        )
        .unwrap();
        db.execute(
            "INSERT INTO flows(id, session_id, proto, src_ip, src_port, dst_ip, dst_port, first_ms, last_ms)
             VALUES (?1, ?1, 6, 's', 1, ?2, 443, ?3, ?3)",
            rusqlite::params![id, dst, at],
        )
        .unwrap();
        at
    }

    fn destinations(dir: &Path) -> Vec<String> {
        let db = open_readonly(dir).unwrap();
        let mut stmt = db.prepare("SELECT dst_ip FROM flows ORDER BY id").unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_sweep_never_makes_a_log() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing");
        assert_eq!(sweep_dir(&missing, days(90)), Ok(None));
        assert!(!missing.exists());
        let empty = root.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert_eq!(sweep_dir(&empty, days(90)), Ok(None));
        assert!(files_in(&empty).is_empty());
        assert!(sweep_root(&root.path().join("no-root"), None, days(90)).is_err());
        assert_eq!(sweep_root(root.path(), None, days(90)), Ok(vec![]));
        assert!(files_in(&empty).is_empty());
    }

    /// A stopped share's log is swept by the retention that share ran with,
    /// which the log records; holds pin what they cover.
    #[test]
    fn a_stopped_log_is_swept_by_its_own_retention() {
        let dir = tempfile::tempdir().unwrap();
        stopped_log(dir.path(), days(30));
        let recorded: String = open_readonly(dir.path())
            .unwrap()
            .query_row("SELECT value FROM meta WHERE key='retention_ms'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(recorded, (30 * DAY_MS).to_string());
        let held = insert_flow(dir.path(), 1, "held.example", 200 * DAY_MS);
        insert_flow(dir.path(), 2, "expired.example", 40 * DAY_MS);
        insert_flow(dir.path(), 3, "recent.example", 10 * DAY_MS);
        add_hold(
            &open_readwrite(dir.path()).unwrap(),
            held - 10,
            held + 10,
            None,
        )
        .unwrap();

        // A 90-day fallback would keep the 40-day-old flow: the log's own
        // 30 days decide.
        let swept = sweep_dir(dir.path(), days(90)).unwrap().unwrap();
        assert_eq!((swept.flows, swept.sessions), (1, 1), "{swept:?}");
        assert_eq!(destinations(dir.path()), ["held.example", "recent.example"]);
        assert_eq!(sweep_dir(dir.path(), days(90)), Ok(Some(Swept::default())));

        // A log that does not say (written before logs recorded it) is swept
        // by the fallback.
        open_readwrite(dir.path())
            .unwrap()
            .execute("DELETE FROM meta WHERE key='retention_ms'", [])
            .unwrap();
        insert_flow(dir.path(), 4, "expired.example", 40 * DAY_MS);
        sweep_dir(dir.path(), days(90)).unwrap();
        assert_eq!(
            destinations(dir.path()),
            ["held.example", "recent.example", "expired.example"]
        );
        sweep_dir(dir.path(), days(30)).unwrap();
        assert_eq!(destinations(dir.path()), ["held.example", "recent.example"]);
    }

    /// A log whose path runs through a symlinked directory is swept like any
    /// other: only the database file itself may not be a symlink. Android's
    /// `filesDir` is `/data/user/0/<app>`, and `/data/user/0` is a symlink to
    /// `/data/data`; macOS's temporary and `/var` paths are symlinks too.
    #[cfg(unix)]
    #[test]
    fn a_sweep_reaches_a_log_through_a_symlinked_directory() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        let share = real.join("share");
        stopped_log(&share, days(30));
        insert_flow(&share, 1, "expired.example", 40 * DAY_MS);
        insert_flow(&share, 2, "recent.example", 10 * DAY_MS);
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let swept = sweep_dir(&link.join("share"), days(90)).unwrap().unwrap();
        assert_eq!(swept.flows, 1, "{swept:?}");
        assert_eq!(destinations(&share), ["recent.example"]);

        insert_flow(&share, 3, "expired.example", 40 * DAY_MS);
        let [found] = &sweep_root(&link, None, days(90)).unwrap()[..] else {
            panic!("one log under the root");
        };
        assert_eq!(found.result.as_ref().map(|s| s.flows), Ok(1), "{found:?}");
        assert_eq!(destinations(&share), ["recent.example"]);
    }

    #[test]
    fn a_sweep_touches_only_connection_logs_it_can_read() {
        let root = tempfile::tempdir().unwrap();
        // Another SQLite database.
        let other = root.path().join("other");
        std::fs::create_dir(&other).unwrap();
        {
            let db = Connection::open(other.join(DB_FILE)).unwrap();
            db.execute_batch("CREATE TABLE flows(x); INSERT INTO flows VALUES (1);")
                .unwrap();
        }
        let e = sweep_dir(&other, days(0)).unwrap_err();
        assert!(e.contains("not a connection log"), "{e}");
        let kept: i64 = Connection::open(other.join(DB_FILE))
            .unwrap()
            .query_row("SELECT COUNT(*) FROM flows", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, 1);

        // A log in a format newer than this version reads.
        let newer = root.path().join("newer");
        stopped_log(&newer, days(30));
        insert_flow(&newer, 1, "expired.example", 40 * DAY_MS);
        open_readwrite(&newer)
            .unwrap()
            .execute(
                "UPDATE meta SET value=?1 WHERE key='format_version'",
                [(FORMAT_VERSION + 1).to_string()],
            )
            .unwrap();
        let e = sweep_dir(&newer, days(30)).unwrap_err();
        assert!(e.contains("newer"), "{e}");
        assert_eq!(destinations(&newer), ["expired.example"]);

        // A symlinked database.
        #[cfg(unix)]
        {
            let linked = root.path().join("linked");
            std::fs::create_dir(&linked).unwrap();
            std::os::unix::fs::symlink(newer.join(DB_FILE), linked.join(DB_FILE)).unwrap();
            let e = sweep_dir(&linked, days(30)).unwrap_err();
            assert!(e.contains("not a regular file"), "{e}");
        }
    }

    /// A sweep waits for a write in progress (a running share's writer,
    /// another process) instead of failing.
    #[test]
    fn a_sweep_waits_for_a_busy_log() {
        let dir = tempfile::tempdir().unwrap();
        stopped_log(dir.path(), days(30));
        insert_flow(dir.path(), 1, "expired.example", 40 * DAY_MS);
        let writer = open_readwrite(dir.path()).unwrap();
        writer
            .execute_batch("BEGIN IMMEDIATE; INSERT INTO marks(ts_ms, kind) VALUES (1, 'busy');")
            .unwrap();
        let commit = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            writer.execute_batch("COMMIT;").unwrap();
        });
        let swept = sweep_dir(dir.path(), days(30)).unwrap().unwrap();
        commit.join().unwrap();
        assert_eq!(swept.flows, 1);
        // The busy writer's ancient mark was committed before the sweep ran.
        assert_eq!(swept.marks, 1);
    }

    /// A running share's writer waits for a sweep's write instead of
    /// marking its log degraded.
    #[test]
    fn a_writer_waits_for_a_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let degraded = Arc::new(AtomicBool::new(false));
        let seen = degraded.clone();
        let hook: crate::EventHook = Some(Arc::new(move |ev| {
            if matches!(ev, crate::TunnelEvent::ConnLogDegraded { .. }) {
                seen.store(true, Ordering::SeqCst);
            }
        }));
        let log = ConnLog::open(test_cfg(dir.path()), &ShareIdentity::generate(), hook).unwrap();
        wait_for(dir.path(), |db| {
            db.query_row("SELECT COUNT(*) FROM marks", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                >= 1
        });
        let sweeper = open_readwrite(dir.path()).unwrap();
        sweeper.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let session = log.session(addr([203, 0, 113, 1], 443));
        session.end("ended");
        std::thread::sleep(Duration::from_millis(300));
        sweeper.execute_batch("COMMIT;").unwrap();
        wait_for(dir.path(), |db| {
            query_sessions(db, None).is_ok_and(|s| s.len() == 1)
        });
        drop((session, log));
        wait_for(dir.path(), share_stopped);
        assert!(!degraded.load(Ordering::SeqCst));
    }

    /// `sweep_siblings`: a running share sweeps the logs of the other shares
    /// under its log's parent, and nothing else there.
    #[test]
    fn a_share_sweeps_its_stopped_siblings() {
        let root = tempfile::tempdir().unwrap();
        let stopped = root.path().join("stopped");
        stopped_log(&stopped, days(30));
        let held = insert_flow(&stopped, 1, "held.example", 200 * DAY_MS);
        insert_flow(&stopped, 2, "expired.example", 40 * DAY_MS);
        insert_flow(&stopped, 3, "recent.example", 10 * DAY_MS);
        add_hold(
            &open_readwrite(&stopped).unwrap(),
            held - 10,
            held + 10,
            None,
        )
        .unwrap();
        let empty = root.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        std::fs::write(root.path().join("notes.txt"), "kept").unwrap();
        // A log elsewhere, linked into the root: not one of its shares'.
        let elsewhere = tempfile::tempdir().unwrap();
        stopped_log(elsewhere.path(), days(30));
        insert_flow(elsewhere.path(), 1, "expired.example", 40 * DAY_MS);
        #[cfg(unix)]
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("linked")).unwrap();

        let mut cfg = test_cfg(&root.path().join("running"));
        cfg.sweep_siblings = true;
        let log = ConnLog::open(cfg, &ShareIdentity::generate(), None).unwrap();
        wait_for(&stopped, |db| {
            db.query_row(
                "SELECT COUNT(*) FROM flows WHERE dst_ip='expired.example'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .is_ok_and(|n| n == 0)
        });
        drop(log);
        wait_for(&root.path().join("running"), share_stopped);
        assert_eq!(destinations(&stopped), ["held.example", "recent.example"]);
        assert!(stopped.is_dir());
        assert!(files_in(&empty).is_empty());
        assert_eq!(destinations(elsewhere.path()), ["expired.example"]);
    }

    // ---------- A host-supplied sink ----------

    /// A sink that keeps what it is handed, in order.
    #[derive(Default)]
    struct MemorySink(std::sync::Mutex<Vec<ConnLogEvent>>);

    impl ConnLogSink for MemorySink {
        fn event(&self, event: ConnLogEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    impl MemorySink {
        fn events(&self) -> Vec<ConnLogEvent> {
            self.0.lock().unwrap().clone()
        }

        fn kinds(&self) -> Vec<EventKind> {
            self.events().iter().map(|e| e.kind).collect()
        }
    }

    fn share_ref(identity: &ShareIdentity) -> ShareRef {
        ShareRef {
            routing_hash: identity.routing_hash,
            share_id: identity.share_id,
        }
    }

    fn mark_of(kind: &EventKind) -> Option<Mark> {
        match kind {
            EventKind::Mark { mark, .. } => Some(*mark),
            _ => None,
        }
    }

    /// The session-and-flow story of `session_and_flow_lifecycle_lands_in_db`.
    fn run_one_session(log: &ConnLog) {
        let session = log.session(addr([203, 0, 113, 1], 443));
        session.addr(AddrKind::Reported, addr([198, 51, 100, 7], 6000));
        let flow = session
            .flow_open(
                6,
                addr([10, 0, 85, 2], 50000),
                addr([93, 184, 216, 34], 443),
                true,
            )
            .unwrap();
        flow.established(Some(addr([192, 0, 2, 10], 41000)));
        flow.add_up(1200);
        flow.add_down(48_000);
        flow.close("closed", Duration::ZERO);
        drop(flow);
        session.flow_blocked(6, addr([10, 0, 85, 2], 50001), addr([192, 168, 1, 1], 80));
        session.end("ended");
    }

    /// With a sink and no directory, the hooks hand every event to the sink
    /// as it happens, each naming the share, and nothing else exists: no
    /// writer's queue, hence no thread and no database.
    #[test]
    fn a_sink_alone_is_handed_every_event() {
        let sink = Arc::new(MemorySink::default());
        let identity = ShareIdentity::generate();
        let log = ConnLog::open(ConnLogConfig::to_sink(sink.clone()), &identity, None).unwrap();
        assert!(log.feed.writer.is_none());
        // Synchronously: nothing to wait for.
        assert_eq!(
            sink.kinds().iter().filter_map(mark_of).collect::<Vec<_>>(),
            [Mark::ShareStart]
        );

        run_one_session(&log);
        let events = sink.events();
        assert!(events.iter().all(|e| e.share == share_ref(&identity)));
        let kinds = sink.kinds();
        let [
            EventKind::Mark {
                mark: Mark::ShareStart,
                ..
            },
            EventKind::SessionStart {
                session,
                relay,
                ts_ms,
            },
            EventKind::SessionAddr {
                session: addr_session,
                kind: AddrKind::Reported,
                addr: reported,
                ..
            },
            EventKind::FlowOpen {
                flow,
                session: flow_session,
                proto: 6,
                src,
                dst,
                confirmed: true,
                dns_forwarder: false,
                ..
            },
            EventKind::FlowEstablished {
                flow: established_flow,
                session: established_session,
                egress,
            },
            EventKind::FlowClose {
                flow: closed_flow,
                session: closed_session,
                up: 1200,
                down: 48_000,
                established: true,
                reason: "closed",
                ..
            },
            EventKind::FlowBlocked {
                flow: blocked_flow,
                session: blocked_session,
                dst: blocked_dst,
                ..
            },
            EventKind::SessionEnd {
                session: ended_session,
                reason: "ended",
                ..
            },
        ] = kinds[..]
        else {
            panic!("unexpected events: {kinds:#?}");
        };
        assert!(session > 0 && flow > 0 && blocked_flow > 0 && flow != blocked_flow);
        assert!((now_ms() - ts_ms).abs() < 60_000);
        assert_eq!(relay, addr([203, 0, 113, 1], 443));
        assert_eq!(reported, addr([198, 51, 100, 7], 6000));
        assert_eq!(src, addr([10, 0, 85, 2], 50000));
        assert_eq!(dst, addr([93, 184, 216, 34], 443));
        assert_eq!(egress, Some(addr([192, 0, 2, 10], 41000)));
        assert_eq!(blocked_dst, addr([192, 168, 1, 1], 80));
        assert_eq!((established_flow, closed_flow), (flow, flow));
        for of_session in [
            addr_session,
            flow_session,
            established_session,
            closed_session,
            blocked_session,
            ended_session,
        ] {
            assert_eq!(of_session, session);
        }

        // The stop comes when the last handle goes, once.
        drop(log);
        let kinds = sink.kinds();
        assert_eq!(kinds.len(), 9, "{kinds:#?}");
        assert_eq!(mark_of(&kinds[8]), Some(Mark::ShareStop));
    }

    /// The core's part for every consumer: a flow and a session torn down
    /// without a word still get their close and their end, and the share's
    /// stop waits for the last of them.
    #[test]
    fn a_sink_hears_of_what_was_dropped_unclosed() {
        let sink = Arc::new(MemorySink::default());
        let log = ConnLog::open(
            ConnLogConfig::to_sink(sink.clone()),
            &ShareIdentity::generate(),
            None,
        )
        .unwrap();
        let session = log.session(addr([203, 0, 113, 1], 443));
        let flow = session
            .flow_open(17, addr([10, 0, 85, 2], 5353), addr([8, 8, 8, 8], 53), true)
            .unwrap();
        flow.add_up(64);
        drop(log);
        drop(session);
        assert!(
            sink.kinds()
                .iter()
                .filter_map(mark_of)
                .all(|m| m != Mark::ShareStop)
        );
        drop(flow);

        let kinds = sink.kinds();
        let [
            EventKind::Mark {
                mark: Mark::ShareStart,
                ..
            },
            EventKind::SessionStart { .. },
            EventKind::FlowOpen { .. },
            EventKind::SessionEnd {
                reason: "dropped", ..
            },
            EventKind::FlowClose {
                up: 64,
                down: 0,
                established: false,
                reason: "session_end",
                ..
            },
            EventKind::Mark {
                mark: Mark::ShareStop,
                ..
            },
        ] = kinds[..]
        else {
            panic!("unexpected events: {kinds:#?}");
        };
    }

    /// The per-session rate limit is the core's for a sink too: what it
    /// holds back never reaches the sink, and the count does.
    #[test]
    fn a_sink_is_told_what_the_throttle_held_back() {
        let sink = Arc::new(MemorySink::default());
        let mut cfg = ConnLogConfig::to_sink(sink.clone());
        cfg.max_flow_records_per_sec = 1;
        cfg.flow_record_burst = 5;
        let log = ConnLog::open(cfg, &ShareIdentity::generate(), None).unwrap();
        let session = log.session(addr([203, 0, 113, 1], 443));
        for i in 0..50u16 {
            let dst = addr([8, 8, 8, 8], 53);
            drop(session.flow_open(17, addr([10, 0, 85, 2], 40000 + i), dst, true));
        }
        session.end("ended");

        let kinds = sink.kinds();
        let opened = kinds
            .iter()
            .filter(|k| matches!(k, EventKind::FlowOpen { .. }))
            .count() as u64;
        assert!((5..=6).contains(&opened), "{opened} flow records");
        let suppressed: u64 = kinds
            .iter()
            .filter_map(mark_of)
            .map(|m| match m {
                Mark::FlowThrottle { suppressed, .. } => suppressed,
                _ => 0,
            })
            .sum();
        assert_eq!(opened + suppressed, 50, "{kinds:#?}");
        // Before the session's end, not after it.
        assert!(matches!(kinds.last(), Some(EventKind::SessionEnd { .. })));
    }

    /// A directory and a sink at once: the database is written as it is
    /// without a sink, and the sink is handed the same sessions and flows
    /// under the same ids.
    #[test]
    fn a_directory_and_a_sink_get_the_same_records() {
        let dir = tempfile::tempdir().unwrap();
        let sink = Arc::new(MemorySink::default());
        let identity = ShareIdentity::generate();
        let cfg = test_cfg(dir.path()).with_sink(sink.clone());
        let log = ConnLog::open(cfg, &identity, None).unwrap();
        assert!(log.feed.writer.is_some());
        run_one_session(&log);
        drop(log);
        wait_for(dir.path(), share_stopped);

        let db = open_readonly(dir.path()).unwrap();
        let sessions = query_sessions(&db, None).unwrap();
        let flows = query_flows(&db, &FlowQuery::default()).unwrap();
        let marks = query_marks(&db, None, None).unwrap();
        assert_eq!((sessions.len(), flows.len()), (1, 2));
        let mark_kinds: Vec<&str> = marks.iter().map(|m| m.kind.as_str()).collect();
        assert_eq!(mark_kinds, ["share_start", "share_stop"]);

        let events = sink.events();
        assert!(events.iter().all(|e| e.share == share_ref(&identity)));
        let kinds = sink.kinds();
        assert_eq!(
            kinds.iter().filter_map(mark_of).collect::<Vec<_>>(),
            [Mark::ShareStart, Mark::ShareStop]
        );
        let mut seen_flows = 0;
        for kind in &kinds {
            match *kind {
                EventKind::SessionStart {
                    session,
                    ts_ms,
                    relay,
                } => {
                    assert_eq!(sessions[0].id, session);
                    assert_eq!(sessions[0].start_ms, ts_ms);
                    assert_eq!(sessions[0].relay_addr, relay.to_string());
                }
                EventKind::SessionAddr {
                    kind, addr, ts_ms, ..
                } => {
                    assert_eq!(
                        sessions[0].addrs,
                        [(ts_ms, kind.as_str().to_string(), addr.to_string())]
                    );
                }
                EventKind::SessionEnd { ts_ms, reason, .. } => {
                    assert_eq!(sessions[0].end_ms, Some(ts_ms));
                    assert_eq!(sessions[0].end_reason.as_deref(), Some(reason));
                }
                EventKind::FlowOpen {
                    flow,
                    session,
                    ts_ms,
                    dst,
                    ..
                }
                | EventKind::FlowBlocked {
                    flow,
                    session,
                    ts_ms,
                    dst,
                    ..
                } => {
                    let row = flows.iter().find(|f| f.id == flow).expect("the flow's row");
                    assert_eq!(row.session_id, session);
                    assert_eq!(row.first_ms, ts_ms);
                    assert_eq!(
                        (row.dst.clone(), row.dst_port),
                        (dst.ip().to_string(), dst.port())
                    );
                    seen_flows += 1;
                }
                EventKind::FlowEstablished { flow, egress, .. } => {
                    let row = flows.iter().find(|f| f.id == flow).expect("the flow's row");
                    assert_eq!(row.egress_addr, egress.map(|a| a.to_string()));
                }
                EventKind::FlowClose {
                    flow,
                    up,
                    down,
                    established,
                    reason,
                    ..
                } => {
                    let row = flows.iter().find(|f| f.id == flow).expect("the flow's row");
                    assert_eq!((row.bytes_up, row.bytes_down), (up, down));
                    assert_eq!(row.established, established);
                    assert_eq!(row.end_reason.as_deref(), Some(reason));
                }
                EventKind::Mark { .. } => {}
            }
        }
        assert_eq!(seen_flows, 2);
    }

    /// A flow of the share's own DNS forwarder says so in its open event,
    /// and a flow to a destination the client chose does not, whichever
    /// meter opened it. The database keeps the two alike: its schema has
    /// no column for it, and a forwarded query is a flow to its upstream
    /// there as it always was.
    #[test]
    fn a_forwarders_flow_says_so_at_the_sink() {
        let dir = tempfile::tempdir().unwrap();
        let sink = Arc::new(MemorySink::default());
        let identity = ShareIdentity::generate();
        let cfg = test_cfg(dir.path()).with_sink(sink.clone());
        let log = ConnLog::open(cfg, &identity, None).unwrap();
        let session = log.session(addr([203, 0, 113, 1], 443));
        let client = |port| addr([10, 0, 85, 2], port);
        let resolver = addr([9, 9, 9, 9], 53);
        // A query and a DNS-over-TCP connection the forwarder passed on, a
        // connection of the client's own (to a resolver, even: the port
        // does not make it the forwarder's), and one the passive meter saw.
        let flows = [
            session.dns_flow_open(17, client(5353), resolver),
            session.dns_flow_open(6, client(5354), resolver),
            session.flow_open(6, client(5355), resolver, true),
            session.flow_open(17, client(5356), addr([100, 64, 0, 53], 53), false),
        ];
        for flow in flows {
            flow.expect("a flow record").close("closed", Duration::ZERO);
        }
        session.end("ended");
        drop(session);
        drop(log);
        wait_for(dir.path(), share_stopped);

        let opened: Vec<(u16, u8, bool, bool)> = sink
            .kinds()
            .iter()
            .filter_map(|kind| match *kind {
                EventKind::FlowOpen {
                    proto,
                    src,
                    confirmed,
                    dns_forwarder,
                    ..
                } => Some((src.port(), proto, confirmed, dns_forwarder)),
                _ => None,
            })
            .collect();
        assert_eq!(
            opened,
            [
                (5353, 17, true, true),
                (5354, 6, true, true),
                (5355, 6, true, false),
                (5356, 17, false, false),
            ]
        );

        let db = open_readonly(dir.path()).unwrap();
        let mut rows = query_flows(&db, &FlowQuery::default()).unwrap();
        rows.sort_by_key(|f| f.src_port);
        let stored: Vec<_> = rows
            .iter()
            .map(|f| (f.src_port, f.proto, f.dst.as_str(), f.dst_port, f.confirmed))
            .collect();
        assert_eq!(
            stored,
            [
                (5353, 17, "9.9.9.9", 53, true),
                (5354, 6, "9.9.9.9", 53, true),
                (5355, 6, "9.9.9.9", 53, true),
                (5356, 17, "100.64.0.53", 53, false),
            ]
        );
    }

    /// A host that runs many shares gives them all one sink: each event
    /// says whose it is, and each share has its own start and stop.
    #[test]
    fn two_shares_feed_one_sink() {
        let sink = Arc::new(MemorySink::default());
        let (first, second) = (ShareIdentity::generate(), ShareIdentity::generate());
        let open = |identity: &ShareIdentity| {
            ConnLog::open(ConnLogConfig::to_sink(sink.clone()), identity, None).unwrap()
        };
        let (log_a, log_b) = (open(&first), open(&second));
        // Interleaved, from two threads, as two shares' tunnels would.
        std::thread::scope(|s| {
            s.spawn(|| run_one_session(&log_a));
            s.spawn(|| run_one_session(&log_b));
        });
        drop(log_a);
        run_one_session(&log_b);
        drop(log_b);

        let events = sink.events();
        let of = |identity: &ShareIdentity| -> Vec<EventKind> {
            events
                .iter()
                .filter(|e| e.share == share_ref(identity))
                .map(|e| e.kind)
                .collect()
        };
        let (a, b) = (of(&first), of(&second));
        assert_eq!(a.len() + b.len(), events.len());
        // One run of the session story for the first share, two for the
        // second, each between its own start and stop.
        assert_eq!((a.len(), b.len()), (9, 16));
        for kinds in [&a, &b] {
            assert_eq!(mark_of(&kinds[0]), Some(Mark::ShareStart));
            assert_eq!(mark_of(kinds.last().unwrap()), Some(Mark::ShareStop));
        }
        let sessions = |kinds: &[EventKind]| -> Vec<i64> {
            kinds
                .iter()
                .filter_map(|k| match k {
                    EventKind::SessionStart { session, .. } => Some(*session),
                    _ => None,
                })
                .collect()
        };
        assert_eq!((sessions(&a).len(), sessions(&b).len()), (1, 2));
        assert!(sessions(&b).iter().all(|s| !sessions(&a).contains(s)));
    }

    #[test]
    fn a_log_with_nowhere_to_go_is_refused() {
        let mut cfg = ConnLogConfig::in_dir("unused");
        cfg.dir = None;
        let Err(e) = ConnLog::open(cfg, &ShareIdentity::generate(), None) else {
            panic!("a log with neither a directory nor a sink was opened");
        };
        assert!(e.contains("neither a directory nor a sink"), "{e}");
    }

    /// What the database stores for each mark: readers of existing logs
    /// (and `spora log query`) know these words.
    #[test]
    fn marks_keep_the_words_the_database_stores() {
        let text = |m: Mark| (m.kind(), m.detail());
        assert_eq!(
            text(Mark::ShareStart),
            (
                "share_start",
                Some(format!(
                    "{{\"software\":\"{}\"}}",
                    env!("CARGO_PKG_VERSION")
                ))
            )
        );
        assert_eq!(text(Mark::ShareStop), ("share_stop", None));
        assert_eq!(
            text(Mark::FlowThrottle {
                session: 7,
                suppressed: 3,
                from_ms: 10,
                to_ms: 20
            }),
            (
                "flow_throttle",
                Some(r#"{"session":7,"suppressed":3,"from_ms":10,"to_ms":20}"#.into())
            )
        );
        assert_eq!(
            text(Mark::ClockJump { drift_ms: -4000 }),
            ("clock_jump", Some(r#"{"drift_ms":-4000}"#.into()))
        );
        assert_eq!(
            text(Mark::QueueFull { dropped: 12 }),
            (
                "log_gap",
                Some(r#"{"reason":"channel_full","dropped":12}"#.into())
            )
        );
        assert_eq!(
            text(Mark::WriteError { from_ms: 99 }),
            (
                "log_gap",
                Some(r#"{"reason":"write_error","from_ms":99}"#.into())
            )
        );
    }

    /// The clock watch a sink shares with the database's writer: quiet
    /// while the two clocks agree, one report per jump, then quiet again
    /// from the new time.
    #[test]
    fn a_clock_watch_reports_each_jump_once() {
        let start = Instant::now();
        let wall = 1_700_000_000_000i64;
        let mut watch = ClockWatch {
            anchor: start,
            anchor_wall_ms: wall,
        };
        let at = |secs: u64| start + Duration::from_secs(secs);
        assert_eq!(watch.observe(at(10), wall + 10_000), None);
        // Within the threshold: scheduling noise, not a jump.
        assert_eq!(watch.observe(at(20), wall + 21_500), None);
        // The wall clock an hour ahead (a resume from suspend).
        let jumped = wall + 30_000 + 3_600_000;
        let jump = watch.observe(at(30), jumped).expect("a jump");
        assert_eq!((jump.ts_ms, jump.drift_ms), (jumped, 3_600_000));
        assert_eq!(
            jump.mark(),
            EventKind::Mark {
                ts_ms: jumped,
                mark: Mark::ClockJump {
                    drift_ms: 3_600_000
                }
            }
        );
        assert_eq!(watch.observe(at(40), jumped + 10_000), None);
        // And back (the clock set by hand).
        let back = watch
            .observe(at(50), jumped + 20_000 - 5_000)
            .expect("a jump back");
        assert_eq!(back.drift_ms, -5_000);
        assert_eq!(ClockWatch::new().check(), None);
    }
}
