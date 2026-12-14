//! The QUIC carrier's egress queue, under CoDel (RFC 8289).
//!
//! What the tunnel sends waits here, stamped, and a task hands it to quinn
//! as quinn's datagram buffer (kept small, `quic::DATAGRAM_SEND_BUFFER`) has
//! room, which is as fast as the congestion window lets quinn send. A
//! datagram that waited above `TARGET` for a whole `INTERVAL` is dropped at
//! the head, then more often (`INTERVAL / sqrt(count)`) while the delay
//! stays: single losses, spaced, which the carried TCP flows answer by
//! slowing down. The queue then stays short however much they push, and a
//! ping or a DNS answer waits behind tens of milliseconds of downloads, not
//! a second.
//!
//! Without it the queue was quinn's own datagram buffer: drop-oldest at
//! 512 KiB, 1.4 s at 3 Mbit/s, and when full it drops runs of datagrams at
//! once. The share side's netstack (smoltcp) recovers one loss per window
//! by fast retransmit and every further one by a retransmission timeout of
//! at least a second, so runs of losses stall its downloads for seconds.
//! The target and interval are above RFC 8289's 5 ms and 100 ms for the
//! same reason: fewer drops in one smoltcp window (a single download on a
//! 3 Mbit/s uplink kept 2.3 Mbit/s of 2.6, 2.15 at 5/100).

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use log::warn;
use quinn::Connection;
use tokio::sync::Notify;

/// The sojourn CoDel lets stand.
const TARGET: Duration = Duration::from_millis(20);
/// How long the sojourn may stay above `TARGET` before the first drop.
const INTERVAL: Duration = Duration::from_millis(200);
/// Below this much queued nothing is dropped, whatever it waited.
const MIN_QUEUE: usize = 1500;
/// What may wait at most, whatever CoDel says: the oldest goes first. Well
/// above what CoDel lets stand, so that a burst (the carried flows' slow
/// starts while the congestion window is still small) waits for CoDel's
/// spaced drops instead of losing a run of datagrams.
const HARD_LIMIT: usize = 2 * 1024 * 1024;

/// Why the queue takes no more.
#[derive(Debug, Clone)]
pub enum Ended {
    /// The connection is gone.
    Lost(quinn::ConnectionError),
    /// quinn refused datagrams for good.
    Failed(String),
}

impl Ended {
    pub fn into_io(self) -> io::Error {
        match self {
            Ended::Lost(ce) => io::Error::from(
                crate::record::Fault::from_quinn_session(&ce).context("QUIC send_datagram error"),
            ),
            Ended::Failed(e) => io::Error::other(format!("QUIC send_datagram error: {e}")),
        }
    }
}

/// Counters for the path-stats log line.
#[derive(Debug, Clone, Copy, Default)]
pub struct EgressStats {
    pub queued_bytes: usize,
    pub codel_drops: u64,
    pub overflow_drops: u64,
}

struct State {
    pkts: VecDeque<(Instant, Bytes)>,
    bytes: usize,
    first_above_time: Option<Instant>,
    drop_next: Instant,
    count: u32,
    lastcount: u32,
    dropping: bool,
    stats: EgressStats,
    ended: Option<Ended>,
}

pub struct Egress {
    state: Mutex<State>,
    notify: Notify,
}

impl Egress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                pkts: VecDeque::new(),
                bytes: 0,
                first_above_time: None,
                drop_next: Instant::now(),
                count: 0,
                lastcount: 0,
                dropping: false,
                stats: EgressStats::default(),
                ended: None,
            }),
            notify: Notify::new(),
        })
    }

    /// Queue `pkt` for the connection, or say why it takes no more.
    pub fn push(&self, pkt: Bytes) -> Result<(), Ended> {
        self.push_at(Instant::now(), pkt)
    }

    fn push_at(&self, now: Instant, pkt: Bytes) -> Result<(), Ended> {
        let mut st = self.state.lock().unwrap();
        if let Some(e) = &st.ended {
            return Err(e.clone());
        }
        st.bytes += pkt.len();
        st.pkts.push_back((now, pkt));
        while st.bytes > HARD_LIMIT {
            let Some((_, old)) = st.pkts.pop_front() else {
                break;
            };
            st.bytes -= old.len();
            st.stats.overflow_drops += 1;
        }
        drop(st);
        self.notify.notify_one();
        Ok(())
    }

    pub fn stats(&self) -> EgressStats {
        let st = self.state.lock().unwrap();
        EgressStats {
            queued_bytes: st.bytes,
            ..st.stats
        }
    }

    /// The head and whether CoDel may drop it (RFC 8289's `dodequeue`).
    fn pop_head(st: &mut State, now: Instant) -> (Option<Bytes>, bool) {
        let Some((stamp, pkt)) = st.pkts.pop_front() else {
            st.first_above_time = None;
            return (None, false);
        };
        st.bytes -= pkt.len();
        let mut ok_to_drop = false;
        if now.saturating_duration_since(stamp) < TARGET || st.bytes <= MIN_QUEUE {
            st.first_above_time = None;
        } else {
            match st.first_above_time {
                None => st.first_above_time = Some(now + INTERVAL),
                Some(t) => ok_to_drop = now >= t,
            }
        }
        (Some(pkt), ok_to_drop)
    }

    fn control_law(t: Instant, count: u32) -> Instant {
        t + INTERVAL.div_f64((count.max(1) as f64).sqrt())
    }

    /// The next datagram to send, CoDel's drops taken (RFC 8289's
    /// `dequeue`).
    fn dequeue(&self, now: Instant) -> Option<Bytes> {
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        let (mut pkt, mut ok_to_drop) = Self::pop_head(st, now);
        if pkt.is_none() {
            st.dropping = false;
            return None;
        }
        if st.dropping {
            if !ok_to_drop {
                st.dropping = false;
            } else {
                while st.dropping && now >= st.drop_next {
                    st.stats.codel_drops += 1;
                    st.count += 1;
                    (pkt, ok_to_drop) = Self::pop_head(st, now);
                    if ok_to_drop {
                        st.drop_next = Self::control_law(st.drop_next, st.count);
                    } else {
                        st.dropping = false;
                    }
                }
            }
        } else if ok_to_drop {
            st.stats.codel_drops += 1;
            (pkt, _) = Self::pop_head(st, now);
            st.dropping = true;
            // Dropping again soon after the last time: start from about
            // the rate that last worked.
            let delta = st.count.saturating_sub(st.lastcount);
            st.count = if delta > 1 && now.saturating_duration_since(st.drop_next) < 16 * INTERVAL {
                delta
            } else {
                1
            };
            st.drop_next = Self::control_law(now, st.count);
            st.lastcount = st.count;
        }
        pkt
    }

    fn end(&self, why: Ended) {
        let mut st = self.state.lock().unwrap();
        st.ended = Some(why);
        st.pkts.clear();
        st.bytes = 0;
    }

    /// Hand queued datagrams to quinn as its buffer has room, until the
    /// connection is gone.
    pub async fn drain(self: Arc<Self>, conn: Connection) {
        loop {
            // Made before looking, so a push in between is not missed.
            let notified = self.notify.notified();
            let Some(pkt) = self.dequeue(Instant::now()) else {
                notified.await;
                continue;
            };
            let len = pkt.len();
            match conn.send_datagram_wait(pkt).await {
                Ok(()) => {}
                // Sized for the path when queued; the path has shrunk since
                // (a PMTUD black hole). Dropped, as it always was.
                Err(quinn::SendDatagramError::TooLarge) => {
                    warn!(
                        "P2P QUIC datagram too large: pkt={len} bytes, max_datagram_size={:?}",
                        conn.max_datagram_size(),
                    );
                }
                Err(quinn::SendDatagramError::ConnectionLost(ce)) => {
                    self.end(Ended::Lost(ce));
                    return;
                }
                Err(e) => {
                    log::error!("P2P QUIC send_datagram failed: {e}");
                    self.end(Ended::Failed(e.to_string()));
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKT: usize = 1200;

    fn pkt() -> Bytes {
        Bytes::from(vec![0u8; PKT])
    }

    /// Feed `in_per_ms` datagrams a millisecond and take `out_per_ms` for
    /// `ms`; returns the dequeued count.
    fn run(q: &Egress, start: Instant, ms: u64, in_per_ms: usize, out_per_ms: usize) -> usize {
        let mut out = 0;
        for i in 0..ms {
            let now = start + Duration::from_millis(i);
            for _ in 0..in_per_ms {
                q.push_at(now, pkt()).unwrap();
            }
            for _ in 0..out_per_ms {
                if q.dequeue(now).is_some() {
                    out += 1;
                }
            }
        }
        out
    }

    #[test]
    fn a_queue_that_drains_drops_nothing() {
        let q = Egress::new();
        let start = Instant::now();
        assert_eq!(run(&q, start, 2000, 1, 1), 2000);
        assert_eq!(q.stats().codel_drops, 0);
    }

    /// A standing queue of 100 ms: after an interval above the target CoDel
    /// drops at the head, one at a time, faster while the delay stays
    /// (`INTERVAL / sqrt(count)` apart: about 48 drops in the 2.8 s after
    /// the first).
    #[test]
    fn a_standing_queue_is_dropped_from_spaced_out() {
        let q = Egress::new();
        let start = Instant::now();
        for _ in 0..100 {
            q.push_at(start, pkt()).unwrap();
        }
        let step = |i: u64| {
            let now = start + Duration::from_millis(i);
            q.push_at(now, pkt()).unwrap();
            q.dequeue(now);
        };
        // The head's sojourn passes the target at 20 ms: nothing goes for
        // an interval after that.
        let first = (TARGET + INTERVAL).as_millis() as u64;
        (1..first).for_each(step);
        assert_eq!(q.stats().codel_drops, 0);
        (first..=3000).for_each(step);
        let s = q.stats();
        assert!((30..=70).contains(&s.codel_drops), "{s:?}");
        assert_eq!(s.overflow_drops, 0);
    }

    #[test]
    fn past_the_hard_limit_the_oldest_go() {
        let q = Egress::new();
        let now = Instant::now();
        let n = HARD_LIMIT / PKT + 10;
        for _ in 0..n {
            q.push_at(now, pkt()).unwrap();
        }
        let s = q.stats();
        assert_eq!(s.overflow_drops, 10);
        assert!(s.queued_bytes <= HARD_LIMIT);
    }

    #[test]
    fn an_ended_queue_refuses() {
        let q = Egress::new();
        q.push(pkt()).unwrap();
        q.end(Ended::Failed("gone".into()));
        assert!(q.push(pkt()).is_err());
        assert_eq!(q.stats().queued_bytes, 0);
    }
}
