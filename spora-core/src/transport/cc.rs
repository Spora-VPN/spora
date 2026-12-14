//! The tunnel's congestion controller: a window sized from the path's
//! measured delivery rate and minimum round trip.
//!
//! The window is `GAIN × bandwidth × min_rtt`, plus what acknowledgements
//! deliver in bursts beyond that rate. quinn paces at 1.25 × window / srtt,
//! so the window is a controller's only lever. The bandwidth is the largest
//! delivery rate of the last ten rounds, sampled as in BBR
//! (draft-cheng-iccrg-delivery-rate-estimation); the minimum round trip is
//! measured again (the window held at half the BDP for 200 ms and a round)
//! once no round trip near it has been seen for 10 s.
//!
//! Why not quinn's BBR, which the tunnel used before: its bandwidth estimate
//! is the max of `min(send rate, ack rate)` between two consecutive sends and
//! two consecutive acks, which GSO batches and ack bursts drive far above the
//! link's rate, and its startup grows the window on every ack (the check
//! compares the gain with a byte count). On a 3 Mbit/s uplink with a deep
//! queue its window ran to 10 MB in 30 s, a BDP of about 25 KB, and the
//! standing queue at the bottleneck held the round trip near a second. This
//! one keeps about one BDP in that queue. What then waits for the window
//! waits in the carrier's own queue, under CoDel (`super::egress`).
//!
//! Loss is no signal here (as in BBR v1): the carried TCP flows see every
//! datagram lost and slow down themselves; a persistent congestion collapses
//! the window to its minimum.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory};

/// quinn's base datagram size, the unit of its default initial window.
const BASE_DATAGRAM_SIZE: u64 = 1200;
/// The window over the bandwidth-delay product once the pipe is full: one
/// BDP waits at the bottleneck, which keeps it busy through ack jitter and
/// lets a faster link show itself in the delivery rate.
const GAIN: f64 = 2.0;
/// The window's gain while the pipe is filling: 2/ln 2.
const STARTUP_GAIN: f64 = 2.885;
/// Rounds the bandwidth filter remembers.
const BW_ROUNDS: usize = 10;
/// Rounds each half of the ack-aggregation filter covers.
const EXTRA_ACKED_ROUNDS: u64 = 5;
/// How long a minimum round trip stands unconfirmed before it is measured
/// again.
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
/// A round trip within this factor of the minimum confirms it.
const MIN_RTT_CONFIRM: f64 = 1.1;
/// How long the window stays at half the BDP to measure the minimum.
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
/// Most send batches remembered for rate samples.
const MAX_SENT_RECORDS: usize = 8192;

/// Builds [`RateWindow`] controllers.
#[derive(Debug, Clone)]
pub struct RateWindowConfig {
    initial_window: u64,
}

impl Default for RateWindowConfig {
    fn default() -> Self {
        Self {
            // quinn's own default for its controllers: 10 base datagrams.
            initial_window: 14720u64.clamp(2 * BASE_DATAGRAM_SIZE, 10 * BASE_DATAGRAM_SIZE),
        }
    }
}

impl ControllerFactory for RateWindowConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(RateWindow::new(self, now, current_mtu))
    }
}

/// What the connection had delivered when a batch was sent.
#[derive(Debug, Clone, Copy)]
struct SentRecord {
    time: Instant,
    delivered: u64,
    delivered_time: Instant,
    first_sent_time: Instant,
}

#[derive(Debug, Clone)]
struct ProbeRtt {
    prior_cwnd: u64,
    /// Half the BDP by the minimum round trip that expired.
    cap: u64,
    done_at: Option<Instant>,
    round_done: bool,
}

/// See the module docs.
#[derive(Debug, Clone)]
pub struct RateWindow {
    config: Arc<RateWindowConfig>,
    mtu: u64,
    cwnd: u64,
    // Delivery accounting.
    delivered: u64,
    delivered_time: Instant,
    first_sent_time: Instant,
    in_flight: u64,
    sent: VecDeque<SentRecord>,
    // The ack batch being processed.
    batch_acked: u64,
    batch_newest: Option<SentRecord>,
    // Rounds: one ends when a packet sent after it began is acknowledged.
    round: u64,
    next_round_delivered: u64,
    // The largest delivery rate of each of the last rounds, (round, bytes/s).
    bw_ring: [(u64, u64); BW_ROUNDS],
    bw: u64,
    min_rtt: Option<Duration>,
    min_rtt_stamp: Instant,
    probe_rtt: Option<ProbeRtt>,
    // Startup.
    filled_pipe: bool,
    full_bw: u64,
    full_bw_count: u32,
    // Ack aggregation: bytes acknowledged beyond the bandwidth, two halves.
    extra_acked: [u64; 2],
    extra_acked_idx: usize,
    extra_acked_rounds: u64,
    epoch_start: Option<Instant>,
    epoch_acked: u64,
}

impl RateWindow {
    fn new(config: Arc<RateWindowConfig>, now: Instant, current_mtu: u16) -> Self {
        let cwnd = config.initial_window;
        Self {
            config,
            mtu: current_mtu as u64,
            cwnd,
            delivered: 0,
            delivered_time: now,
            first_sent_time: now,
            in_flight: 0,
            sent: VecDeque::new(),
            batch_acked: 0,
            batch_newest: None,
            round: 0,
            next_round_delivered: 0,
            bw_ring: [(0, 0); BW_ROUNDS],
            bw: 0,
            min_rtt: None,
            min_rtt_stamp: now,
            probe_rtt: None,
            filled_pipe: false,
            full_bw: 0,
            full_bw_count: 0,
            extra_acked: [0; 2],
            extra_acked_idx: 0,
            extra_acked_rounds: 0,
            epoch_start: None,
            epoch_acked: 0,
        }
    }

    fn min_cwnd(&self) -> u64 {
        4 * self.mtu
    }

    /// `gain` × the bandwidth-delay product, or the initial window while
    /// either is unknown.
    fn bdp(&self, gain: f64) -> u64 {
        match self.min_rtt {
            Some(rtt) if self.bw > 0 => (gain * self.bw as f64 * rtt.as_secs_f64()) as u64,
            _ => self.config.initial_window,
        }
    }

    fn update_bw(&mut self, sample: u64) {
        let slot = (self.round as usize) % BW_ROUNDS;
        if self.bw_ring[slot].0 != self.round {
            self.bw_ring[slot] = (self.round, 0);
        }
        self.bw_ring[slot].1 = self.bw_ring[slot].1.max(sample);
        let oldest = self.round.saturating_sub(BW_ROUNDS as u64 - 1);
        self.bw = self
            .bw_ring
            .iter()
            .filter(|(r, _)| *r >= oldest && *r <= self.round)
            .map(|(_, b)| *b)
            .max()
            .unwrap_or(0);
    }

    fn update_extra_acked(&mut self, now: Instant, acked: u64, round_start: bool) {
        if round_start {
            self.extra_acked_rounds += 1;
            if self.extra_acked_rounds >= EXTRA_ACKED_ROUNDS {
                self.extra_acked_rounds = 0;
                self.extra_acked_idx ^= 1;
                self.extra_acked[self.extra_acked_idx] = 0;
            }
        }
        let bw = self.bw as f64;
        let expected =
            |start: Instant| (bw * now.saturating_duration_since(start).as_secs_f64()) as u64;
        let start = *self.epoch_start.get_or_insert(now);
        if self.epoch_acked <= expected(start) {
            // Acks came no faster than the bandwidth: a new epoch.
            self.epoch_acked = 0;
            self.epoch_start = Some(now);
        }
        self.epoch_acked += acked;
        let extra = self
            .epoch_acked
            .saturating_sub(expected(self.epoch_start.unwrap_or(now)))
            .min(self.cwnd);
        let idx = self.extra_acked_idx;
        self.extra_acked[idx] = self.extra_acked[idx].max(extra);
    }

    /// Room for acknowledgements that arrive in bursts: at most 100 ms of
    /// the bandwidth.
    fn aggregation(&self) -> u64 {
        if !self.filled_pipe {
            return 0;
        }
        let cap = (self.bw as f64 * 0.1) as u64;
        self.extra_acked[0].max(self.extra_acked[1]).min(cap)
    }

    fn acked(&mut self, sent: Instant, bytes: u64) {
        self.delivered += bytes;
        self.batch_acked += bytes;
        // The newest record sent at or before this packet; older ones are
        // for packets acknowledged before or lost.
        while self.sent.len() > 1 && self.sent[1].time <= sent {
            self.sent.pop_front();
        }
        let Some(rec) = self.sent.front().copied().filter(|r| r.time <= sent) else {
            return;
        };
        let rec = SentRecord { time: sent, ..rec };
        if self.batch_newest.is_none_or(|n| rec.time >= n.time) {
            self.batch_newest = Some(rec);
        }
    }

    fn end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool) {
        self.in_flight = in_flight;
        let acked = std::mem::take(&mut self.batch_acked);
        let Some(p) = self.batch_newest.take() else {
            return;
        };
        if acked == 0 {
            return;
        }

        let mut round_start = false;
        if p.delivered >= self.next_round_delivered {
            self.next_round_delivered = self.delivered;
            self.round += 1;
            round_start = true;
        }

        // The round trip of the newest packet acknowledged. A minimum that
        // stood too long unconfirmed is replaced, and measured again.
        let rtt = now.saturating_duration_since(p.time);
        let expired = now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_WINDOW;
        if self.probe_rtt.is_none() && expired && self.min_rtt.is_some() {
            self.probe_rtt = Some(ProbeRtt {
                prior_cwnd: self.cwnd,
                cap: self.bdp(0.5).max(self.min_cwnd()),
                done_at: None,
                round_done: false,
            });
        }
        if !rtt.is_zero() {
            if self.min_rtt.is_none_or(|m| rtt <= m) || expired {
                self.min_rtt = Some(rtt);
                self.min_rtt_stamp = now;
            } else if self.probe_rtt.is_none()
                && self
                    .min_rtt
                    .is_some_and(|m| rtt.as_secs_f64() <= m.as_secs_f64() * MIN_RTT_CONFIRM)
            {
                self.min_rtt_stamp = now;
            }
        }

        // Delivery rate: what was delivered between this packet's send and
        // its ack, over the longer of its send and ack phases. A phase
        // shorter than the minimum round trip is ack compression, not rate.
        let send_elapsed = p.time.saturating_duration_since(p.first_sent_time);
        let ack_elapsed = now.saturating_duration_since(p.delivered_time);
        let interval = send_elapsed.max(ack_elapsed);
        self.first_sent_time = p.time;
        self.delivered_time = now;
        if !interval.is_zero() && self.min_rtt.is_none_or(|m| interval >= m) {
            let rate = ((self.delivered - p.delivered) as f64 / interval.as_secs_f64()) as u64;
            // A sample taken while short of data only counts if it is news.
            if !app_limited || rate >= self.bw {
                self.update_bw(rate);
            }
        }

        self.update_extra_acked(now, acked, round_start);

        // Startup ends when the bandwidth has not grown by a quarter in three
        // rounds that were not short of data.
        if !self.filled_pipe && round_start && !app_limited {
            if self.bw as f64 >= self.full_bw as f64 * 1.25 {
                self.full_bw = self.bw;
                self.full_bw_count = 0;
            } else {
                self.full_bw_count += 1;
                if self.full_bw_count >= 3 {
                    self.filled_pipe = true;
                }
            }
        }

        if let Some(probe) = &mut self.probe_rtt {
            match probe.done_at {
                None if in_flight <= probe.cap => {
                    probe.done_at = Some(now + PROBE_RTT_TIME);
                    probe.round_done = false;
                    self.next_round_delivered = self.delivered;
                }
                Some(done_at) => {
                    probe.round_done |= round_start;
                    if probe.round_done && now >= done_at {
                        self.min_rtt_stamp = now;
                        self.cwnd = self.cwnd.max(probe.prior_cwnd);
                        self.probe_rtt = None;
                    }
                }
                None => {}
            }
        }

        // The window grows by what was acknowledged toward the target, and
        // is cut to it at once when it is lower (after startup).
        let gain = if self.filled_pipe { GAIN } else { STARTUP_GAIN };
        let target = (self.bdp(gain) + self.aggregation()).max(self.min_cwnd());
        if self.filled_pipe {
            self.cwnd = (self.cwnd + acked).min(target);
        } else if self.cwnd < target || self.delivered < self.config.initial_window {
            self.cwnd += acked;
        }
        self.cwnd = self.cwnd.max(self.min_cwnd());
    }
}

impl Controller for RateWindow {
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet_number: u64) {
        if self.in_flight == 0 {
            self.first_sent_time = now;
            self.delivered_time = now;
        }
        self.in_flight += bytes;
        // quinn calls this once per transmit (a GSO batch shares one time).
        if self.sent.back().is_some_and(|r| r.time == now) {
            return;
        }
        if self.sent.len() >= MAX_SENT_RECORDS {
            self.sent.pop_front();
        }
        self.sent.push_back(SentRecord {
            time: now,
            delivered: self.delivered,
            delivered_time: self.delivered_time,
            first_sent_time: self.first_sent_time,
        });
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        _rtt: &quinn_proto::RttEstimator,
    ) {
        self.acked(sent, bytes);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.end_acks(now, in_flight, app_limited);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.in_flight = self.in_flight.saturating_sub(lost_bytes);
        if is_persistent_congestion {
            self.cwnd = self.min_cwnd();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.cwnd = self.cwnd.max(self.min_cwnd());
    }

    fn window(&self) -> u64 {
        match &self.probe_rtt {
            Some(probe) => probe.cap.min(self.cwnd),
            None => self.cwnd,
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: u64 = 1200;

    /// A sender that always has data, a bottleneck of `rate` bytes/s with an
    /// unbounded queue, and `base_rtt` of propagation (from `change`'s time
    /// on, its round trip). Returns (bytes delivered, last round trip,
    /// window) for each second.
    fn simulate(
        rate: u64,
        base_rtt: Duration,
        change: Option<(Duration, Duration)>,
        secs: u64,
    ) -> Vec<(u64, Duration, u64)> {
        let start = Instant::now();
        let mut cc = RateWindow::new(Arc::new(RateWindowConfig::default()), start, MSS as u16);
        let tick = Duration::from_micros(500);
        let serve = Duration::from_secs_f64(MSS as f64 / rate as f64);
        // (sent, ack arrival)
        let mut in_air: VecDeque<(Instant, Instant)> = VecDeque::new();
        let mut link_free = start;
        let mut in_flight = 0u64;
        let mut out = Vec::new();
        let (mut sec_bytes, mut last_rtt) = (0u64, Duration::ZERO);
        let mut ticks = 0u64;
        let mut now = start;
        while ticks < secs * 2000 {
            now += tick;
            ticks += 1;
            let prop = match change {
                Some((at, rtt)) if now - start >= at => rtt,
                _ => base_rtt,
            };
            while in_air.front().is_some_and(|(_, ack)| *ack <= now) {
                let (sent, _) = in_air.pop_front().unwrap();
                in_flight -= MSS;
                cc.acked(sent, MSS);
                cc.end_acks(now, in_flight, false);
                sec_bytes += MSS;
                last_rtt = now - sent;
            }
            while in_flight + MSS <= cc.window() {
                cc.on_sent(now, MSS, 0);
                in_flight += MSS;
                link_free = link_free.max(now) + serve;
                in_air.push_back((now, link_free + prop));
            }
            if ticks.is_multiple_of(2000) {
                out.push((sec_bytes, last_rtt, cc.window()));
                sec_bytes = 0;
            }
        }
        out
    }

    fn check_steady(samples: &[(u64, Duration, u64)], rate: u64, base_rtt: Duration) {
        let bdp = rate as f64 * base_rtt.as_secs_f64();
        for (i, (bytes, rtt, window)) in samples.iter().enumerate() {
            // A measurement of the minimum costs part of a second now and
            // then, never more.
            assert!(
                *bytes as f64 >= 0.66 * rate as f64,
                "second {i}: {bytes} B delivered, link {rate} B/s"
            );
            assert!(
                (*window as f64) < 3.5 * bdp,
                "second {i}: window {window}, BDP {bdp:.0}"
            );
            assert!(
                *rtt < base_rtt * 3,
                "second {i}: round trip {rtt:?} over {base_rtt:?}"
            );
        }
        let total: u64 = samples.iter().map(|s| s.0).sum();
        assert!(
            total as f64 >= 0.9 * rate as f64 * samples.len() as f64,
            "{total} B in {} s, link {rate} B/s",
            samples.len()
        );
    }

    /// The field case: 3 Mbit/s up, 70 ms, a deep queue. The window stays
    /// within a few BDPs (quinn's BBR ran to 10 MB here) and the link full.
    #[test]
    fn slow_deep_uplink_keeps_about_a_bdp_queued() {
        let (rate, rtt) = (375_000, Duration::from_millis(70));
        let s = simulate(rate, rtt, None, 40);
        check_steady(&s[5..], rate, rtt);
    }

    #[test]
    fn fast_path_is_filled() {
        let (rate, rtt) = (6_250_000, Duration::from_millis(20));
        let s = simulate(rate, rtt, None, 30);
        check_steady(&s[3..], rate, rtt);
    }

    /// The path's round trip triples: the next measurement of the minimum
    /// finds it, and the link is full again.
    #[test]
    fn a_longer_path_is_found() {
        let (rate, before, after) = (
            1_250_000,
            Duration::from_millis(30),
            Duration::from_millis(90),
        );
        let s = simulate(rate, before, Some((Duration::from_secs(15), after)), 45);
        check_steady(&s[30..], rate, after);
    }
}
