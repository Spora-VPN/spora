//! A run's recent tunnel traffic, second by second, for the apps' activity
//! strip: the row of thin bars under a live share or connection.
//!
//! A host that wants it puts a [`TrafficHistory`] in
//! [`Config::traffic`](crate::Config::traffic); the keepalive layer then adds
//! every tunnel packet's length to it, both ways, on every carrier and
//! across a direct upgrade — the bytes the record's `LinkCounters` count,
//! so its own probes are left out and an idle tunnel reads as idle. One
//! history per run (a share, or a client's connect) is what the apps keep;
//! its sessions all add to it, so a reconnect does not restart the strip.
//!
//! The seconds are the wall clock's, not a monotonic clock's: a device that
//! slept shows the time it slept as idle, as its user lived it, instead of
//! showing the traffic from before as if it were a moment ago.
//!
//! [`activity_levels`] turns a window of seconds into the strip's bars: the
//! one place the mapping lives, so every app draws the same strip from the
//! same traffic.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// How many seconds a history holds: more than the widest strip any app
/// draws (one bar a second).
pub const HISTORY_SECONDS: usize = 600;

/// A run's traffic, one total (both directions) per wall-clock second, for
/// the last [`HISTORY_SECONDS`]. Cheap to clone (the clones share the
/// history) and never blocks: adding is a few atomic operations, safe on the
/// tunnel's packet path.
#[derive(Clone)]
pub struct TrafficHistory {
    slots: Arc<[AtomicU64]>,
}

impl Default for TrafficHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for TrafficHistory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficHistory").finish_non_exhaustive()
    }
}

/// A slot holds the second it counts (the high 32 bits: Unix seconds, good
/// until 2106) and that second's bytes (the low 32: saturating, 4 GiB in a
/// second being more than any tunnel carries), so that a slot last written
/// one lap of the ring ago reads as the empty second it now stands for.
fn pack(second: u32, bytes: u32) -> u64 {
    (u64::from(second) << 32) | u64::from(bytes)
}

fn unpack(slot: u64) -> (u32, u32) {
    ((slot >> 32) as u32, slot as u32)
}

fn now_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

impl TrafficHistory {
    pub fn new() -> Self {
        Self {
            slots: (0..HISTORY_SECONDS).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    /// Count `bytes` of tunnel traffic, either way, in the current second.
    pub fn add(&self, bytes: usize) {
        self.add_at(now_secs(), bytes);
    }

    fn add_at(&self, second: u32, bytes: usize) {
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        let slot = &self.slots[second as usize % HISTORY_SECONDS];
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            let (at, held) = unpack(cur);
            // A slot still holding an earlier lap (or, after the clock went
            // back, a later one) starts over: it now counts this second.
            let next = if at == second {
                pack(second, held.saturating_add(bytes))
            } else {
                pack(second, bytes)
            };
            match slot.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// The bytes of each of the last `seconds` whole seconds (at most
    /// [`HISTORY_SECONDS`]), oldest first. The second under way is left out,
    /// so a bar never grows after it is drawn; seconds before the run began
    /// read as zero.
    pub fn per_second(&self, seconds: usize) -> Vec<u64> {
        self.per_second_at(now_secs(), seconds)
    }

    fn per_second_at(&self, now: u32, seconds: usize) -> Vec<u64> {
        let seconds = seconds.min(HISTORY_SECONDS) as u32;
        (1..=seconds)
            .rev()
            .map(|back| {
                let Some(second) = now.checked_sub(back) else {
                    return 0;
                };
                let slot = self.slots[second as usize % HISTORY_SECONDS].load(Ordering::Relaxed);
                match unpack(slot) {
                    (at, bytes) if at == second => u64::from(bytes),
                    _ => 0,
                }
            })
            .collect()
    }

    /// The activity strip's last `bars` bars (one a second, oldest first):
    /// [`activity_levels`] of [`per_second`](Self::per_second).
    pub fn activity(&self, bars: usize) -> Vec<u8> {
        activity_levels(&self.per_second(bars))
    }
}

/// [`activity_levels`]: a second with less traffic than this is idle (level
/// 0). The probes of both ends' keepalives stay under it.
pub const IDLE_BELOW: u64 = 256;
/// [`activity_levels`]: where the strip's log scale starts (bytes a second).
const SCALE_FROM: f64 = 1_000.0;
/// [`activity_levels`]: the least the scale's top is, whatever the window's
/// busiest second: so background chatter never reaches a full bar.
pub const SCALE_TOP_AT_LEAST: u64 = 256_000;

/// The activity strip's bars for a window of per-second byte counts, one bar
/// a second, in order: 0 = idle (the apps draw a dot), 1, 2 and 3 = a bar of
/// 30%, 60% and the full height.
///
/// A log scale from 1 kB/s to the window's busiest second (but never less
/// than [`SCALE_TOP_AT_LEAST`]), cut into three: up to half of it is 1, up
/// to 80% is 2, above is 3. Relative to the window, so a slow link that is
/// busy fills the strip like a fast one; logarithmic, so one big download
/// does not flatten everything else around it into the bottom bar; floored,
/// so the chatter of an idle device stays low.
pub fn activity_levels(per_second: &[u64]) -> Vec<u8> {
    let busiest = per_second.iter().copied().max().unwrap_or(0);
    let top = (busiest.max(SCALE_TOP_AT_LEAST) as f64 / SCALE_FROM).ln();
    per_second
        .iter()
        .map(|&bytes| {
            if bytes < IDLE_BELOW {
                return 0;
            }
            let at = ((bytes as f64).max(SCALE_FROM) / SCALE_FROM).ln() / top;
            if at >= 0.8 {
                3
            } else if at >= 0.5 {
                2
            } else {
                1
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_reads_once_it_is_over() {
        let h = TrafficHistory::new();
        h.add_at(1_000, 700);
        h.add_at(1_000, 300);
        h.add_at(1_002, 5);
        // At 1_002 the second under way is left out.
        assert_eq!(h.per_second_at(1_002, 4), vec![0, 0, 1_000, 0]);
        assert_eq!(h.per_second_at(1_003, 4), vec![0, 1_000, 0, 5]);
    }

    #[test]
    fn a_lap_of_the_ring_later_a_second_is_empty() {
        let h = TrafficHistory::new();
        h.add_at(1_000, 4_000);
        let lap = 1_000 + HISTORY_SECONDS as u32;
        assert_eq!(h.per_second_at(lap + 1, 1), vec![0]);
        // The slot is taken over by the second it now stands for.
        h.add_at(lap, 9);
        assert_eq!(h.per_second_at(lap + 1, 1), vec![9]);
    }

    #[test]
    fn a_long_sleep_reads_as_idle() {
        let h = TrafficHistory::new();
        h.add_at(5_000, 2_000_000);
        assert_eq!(h.per_second_at(5_001, 3), vec![0, 0, 2_000_000]);
        assert_eq!(h.per_second_at(5_000 + 1_800, 3), vec![0, 0, 0]);
    }

    #[test]
    fn a_window_is_at_most_the_ring_and_starts_at_the_epoch() {
        let h = TrafficHistory::new();
        assert_eq!(h.per_second_at(10_000, 5_000).len(), HISTORY_SECONDS);
        assert_eq!(h.per_second_at(2, 4), vec![0, 0, 0, 0]);
    }

    #[test]
    fn a_huge_second_saturates() {
        let h = TrafficHistory::new();
        h.add_at(7, usize::MAX);
        h.add_at(7, 1);
        assert_eq!(h.per_second_at(8, 1), vec![u64::from(u32::MAX)]);
    }

    #[test]
    fn clones_share_one_history() {
        let h = TrafficHistory::new();
        h.clone().add_at(50, 10);
        assert_eq!(h.per_second_at(51, 1), vec![10]);
    }

    #[test]
    fn idle_and_probes_are_dots() {
        assert_eq!(activity_levels(&[0, 84, 168, 255]), vec![0, 0, 0, 0]);
        assert_eq!(activity_levels(&[]), Vec::<u8>::new());
    }

    #[test]
    fn chatter_alone_stays_at_the_bottom() {
        assert_eq!(
            activity_levels(&[0, 300, 1_800, 0, 2_000]),
            vec![0, 1, 1, 0, 1]
        );
    }

    #[test]
    fn the_scale_has_a_floor() {
        // Against the floor (256 kB/s): 16 kB/s is half way, 85 kB/s 80%.
        assert_eq!(activity_levels(&[15_000, 17_000]), vec![1, 2]);
        assert_eq!(activity_levels(&[80_000, 90_000]), vec![2, 3]);
    }

    #[test]
    fn a_big_download_does_not_flatten_browsing() {
        // Page loads of 1.5-2 MB/s beside a 12 MB/s download keep tall
        // bars, where a linear scale would leave them at the bottom.
        let window = [12_000_000, 11_000_000, 0, 1_500_000, 2_000_000, 20_000, 0];
        assert_eq!(activity_levels(&window), vec![3, 3, 0, 2, 3, 1, 0]);
    }

    #[test]
    fn a_slow_link_that_is_busy_fills_the_strip() {
        let window = [250_000, 240_000, 260_000, 5_000, 0];
        assert_eq!(activity_levels(&window), vec![3, 3, 3, 1, 0]);
    }

    #[test]
    fn activity_reads_the_last_whole_seconds() {
        let h = TrafficHistory::new();
        let now = now_secs();
        h.add_at(now - 2, 1_000_000);
        let bars = h.activity(3);
        assert_eq!(bars.len(), 3);
        // The second 2 s back is the busiest; whether it is bar 1 or bar 0
        // depends on whether a second turned over since `now` was read.
        assert!(bars == vec![0, 3, 0] || bars == vec![3, 0, 0], "{bars:?}");
    }
}
