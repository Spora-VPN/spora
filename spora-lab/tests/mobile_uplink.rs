//! A sharer on a slow, deep-buffered mobile uplink.
//!
//! A phone sharing over a mobile network to a client on a cable line got
//! 0.3–2.3 Mbit/s, the round trip rose from ~65 ms idle to ~800 ms under
//! load, and the sharer's QUIC lost ~20% of its packets; swapping the roles
//! was fine. This suite shapes the sharer's leg like that link (a few
//! Mbit/s up behind a deep queue, faster down) and the client's like a
//! cable line, takes the direct path, and runs a speed test's shape of
//! traffic: parallel downloads through the sharer for a fixed window, with
//! an echo alongside for the round trip under load.
//!
//! What it guards: the share side's netstack on smoltcp 0.12 restarted a
//! socket's retransmission timer only once everything sent was
//! acknowledged, so in a long transfer the timer fired every RTO and the
//! whole window went again, and its fast retransmit resent the whole window
//! too. Here that was 0.4–0.8 Mbit/s for 8 downloads on the 3 Mbit/s
//! uplink, 70–85% of what reached the client sent twice, and a third
//! wasted with the roles swapped. smoltcp 0.14 (the timer restarts on each
//! new acknowledgement, fast retransmit resends one segment) gets 2.0–2.4
//! Mbit/s with 5–11% duplicates. The gates sit well between the two.
//!
//! And what the sharer pulls through its downlink for what it delivers.
//! The sharer runs with Android's TCP buffer defaults, which open every
//! socket with 6 MiB of receive buffer: its sockets toward the servers then
//! took in data far faster than the tunnel carried it, and a speed test,
//! which resets its downloads at the end, had the sharer pull 17 times what
//! reached the client (the field: 12 MB for 3). The exit now paces such
//! sockets to the client (`PacedSocket` in spora-core's server.rs): about
//! twice what it delivers, the goodput unchanged. That holds whatever the
//! host's `net.core.rmem_max` (`rmem_max` in the RESULT lines): a fast
//! flow's socket is held to the netstack's own two buffers. It was opened
//! to 4 MiB at first, cut to what the limit allowed, and the destination
//! filled it: one fast download pulled 1.24 times what it delivered here
//! (208 KiB), but 1.4 and 2.0 on GitHub's runners, as in a VM with the
//! limit at 1 MiB and at 8 MiB.
//!
//! And the round trip under load (the echo's median: its request crosses
//! the uplink to the server, its answer the tunnel). It stood near a second
//! on the deep uplink, with the downloads' shares of the link uneven (Jain
//! 0.58-0.93): quinn's BBR, the tunnel's congestion control then, kept up
//! to 10 MB in flight on a link that holds about 25 KB, so the queue stood
//! at the bottleneck. The tunnel's own controller (spora-core's
//! `transport::cc`) keeps about one bandwidth-delay product there, and what
//! waits beyond that waits in the QUIC carrier's queue under CoDel
//! (`transport::egress`): 0.4 s with 8 downloads, shares within Jain
//! 0.92-0.97. Neither does it alone: with quinn's 512 KiB datagram buffer
//! the queue only moved there (1.2-1.5 s), and CoDel under BBR found
//! nothing to manage (1 s). The cost is a single download on the slow
//! uplink, 2.3 Mbit/s where it had 2.6: smoltcp recovers one loss per
//! window by fast retransmit and any further one by a retransmission
//! timeout of at least a second, and every drop-based queue costs it that.
//! `fairness` in the RESULT lines is Jain's index over the flows' bytes.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use spora_core::TunnelEvent;
use spora_lab::netns::Netns;
use spora_lab::peers::{self, ClientHandle, LabPeerOpts};
use spora_lab::services;
use spora_lab::topology::{Topology, TopologySpec};
use spora_lab::traffic::TcpOpts;
use spora_lab::{ECHO_UDP_PORT, NatKind, TCP_SINK_PORT, TCP_SOURCE_PORT, WAN_SERVICES_IP, netem};

fn main() {
    let ok = spora_lab::harness::lab_main(
        "mobile_uplink",
        spora_lab::scenarios![
            uplink_deep,
            uplink_deep_one_flow,
            speed_test,
            speed_test_upload,
            reverse_cable_sharer
        ],
    );
    std::process::exit(if ok { 0 } else { 1 });
}

const EVENT_TIMEOUT: Duration = Duration::from_secs(30);
const WINDOW: Duration = Duration::from_secs(30);
const FLOWS: usize = 8;

fn svc(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(WAN_SERVICES_IP.parse::<Ipv4Addr>().unwrap(), port)
}

/// A browser's or speed test's stack: windows large enough that the
/// client never limits the flow.
fn opts() -> TcpOpts {
    TcpOpts {
        recv_buf: 512 * 1024,
        send_buf: 64 * 1024,
        cubic: true,
    }
}

/// What a scenario must reach.
struct Gate {
    /// Goodput over the window, Mbit/s.
    min_goodput: f64,
    /// Share of the TCP payload that reached the client twice.
    max_wasted: f64,
    /// What crossed the sharer's downlink over what reached the client.
    /// Each scenario's gate sits between what the paced exit pulls on every
    /// host measured (this machine, GitHub's runners, a VM with `rmem_max`
    /// from 208 KiB to 8 MiB: within 0.05 of each other, a few hundredths
    /// on one host) and what an unpaced one does, and none is above 3, so
    /// each catches an exit that pulls 3.5 times what it delivers.
    max_pulled_per_delivered: f64,
    /// The echo's median round trip under load.
    max_loaded_rtt: Duration,
}

struct Link {
    /// Egress of the sharer's side toward the wan: the sharer's uplink.
    sharer_up: &'static str,
    /// Egress of the wan toward the sharer's side: its downlink.
    sharer_down: &'static str,
    /// Both directions of the client's leg.
    client: &'static str,
}

/// The phone's link: 3 Mbit/s up behind a deep queue (150 packets, about
/// 600 ms at that rate), 30 Mbit/s down, 30 ms each way.
const MOBILE: &str = "rate 3mbit delay 30ms limit 150";
const MOBILE_DOWN: &str = "rate 30mbit delay 30ms limit 1000";
/// A cable line: 100 Mbit/s, 5 ms each way.
const CABLE: &str = "rate 100mbit delay 5ms limit 1000";
/// Android's `tcp_rmem` (a phone on cellular): every socket opens with a
/// 6 MiB receive buffer. The sharer's namespace gets it, so that its exit
/// sockets start as large as a phone's do.
const ANDROID_TCP_RMEM: &str = "4096 6291456 12582912";

/// Bytes `dev` in `ns` has received (`"rx"`) or sent (`"tx"`).
fn link_bytes(ns: &Netns, dev: &str, dir: &str) -> Result<u64, String> {
    let out = ns.run(&format!("ip -s -j link show dev {dev}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&out).map_err(|e| format!("ip -j link: {e}: {out}"))?;
    v[0]["stats64"][dir]["bytes"]
        .as_u64()
        .ok_or_else(|| format!("no {dir} bytes for {dev}: {out}"))
}

fn rx_bytes(ns: &Netns, dev: &str) -> Result<u64, String> {
    link_bytes(ns, dev, "rx")
}

/// The host's `net.core.rmem_max` (global: every namespace reads the
/// host's): the most a socket's receive buffer can be set to, and the exit
/// sets its paced sockets' (module docs).
fn rmem_max(ns: &Netns) -> String {
    ns.run("cat /proc/sys/net/core/rmem_max")
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|_| "?".into())
}

/// What the sharer's own TCP sockets to `port` hold unacknowledged (the
/// `Send-Q` column), summed.
fn send_queued(ns: &Netns, port: u16) -> Result<u64, String> {
    let out = ns.run("ss -tn state established")?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 4 && f[3].ends_with(&format!(":{port}")))
                .then(|| f[1].parse::<u64>().unwrap_or(0))
        })
        .sum())
}

/// Set `ns`'s `net.ipv4.tcp_rmem` (per namespace since Linux 4.15; it
/// covers IPv6 sockets too) and read it back.
fn set_tcp_rmem(ns: &Netns, value: &str) -> Result<(), String> {
    let out = ns
        .command("sh")
        .args([
            "-c",
            &format!("echo '{value}' > /proc/sys/net/ipv4/tcp_rmem"),
        ])
        .output()
        .map_err(|e| format!("spawn sh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "set tcp_rmem: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let now = ns.run("cat /proc/sys/net/ipv4/tcp_rmem")?;
    let now = now.split_whitespace().collect::<Vec<_>>().join(" ");
    if now != value {
        return Err(format!("tcp_rmem reads {now:?}, not {value:?}"));
    }
    Ok(())
}

/// The sharer's side and the client's, shaped and gone direct, with the
/// idle round trip measured.
struct Lab {
    topo: Topology,
    _wan: services::WanHandle,
    sharer: peers::SharerHandle,
    client: ClientHandle,
    idle_rtt: Duration,
}

impl Lab {
    /// The sharer's end of its uplink.
    fn a_far(&self) -> &Netns {
        self.topo.nat_a.as_ref().unwrap_or(&self.topo.sharer)
    }

    fn stop(self) {
        self.client.stop();
        self.sharer.stop();
    }
}

fn setup(link: &Link) -> Result<Lab, String> {
    let topo = Topology::build(&TopologySpec::new(NatKind::Open, NatKind::Open))?;
    let wan = services::start_wan(&topo.wan, relay::State::default)?;

    let a_far = topo.nat_a.as_ref().unwrap_or(&topo.sharer);
    netem::netem(a_far, "wan0", link.sharer_up)?;
    netem::netem(&topo.wan, &topo.wan_if_a, link.sharer_down)?;
    let b_far = topo.nat_b.as_ref().unwrap_or(&topo.client);
    netem::netem(b_far, "wan0", link.client)?;
    netem::netem(&topo.wan, &topo.wan_if_b, link.client)?;

    set_tcp_rmem(&topo.sharer, ANDROID_TCP_RMEM)?;
    let opts = LabPeerOpts::new(wan.relay_addr(), wan.stun_server());
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let upgraded = |e: &TunnelEvent| matches!(e, TunnelEvent::DirectUpgradeSucceeded { .. });
    client
        .wait_event(upgraded, EVENT_TIMEOUT)
        .map_err(|e| format!("client never went direct: {e}"))?;
    sharer
        .wait_event(upgraded, EVENT_TIMEOUT)
        .map_err(|e| format!("sharer never went direct: {e}"))?;
    // Settle the swap, then the idle round trip.
    let _ = client.udp_echo(svc(ECHO_UDP_PORT), 10, 64, Duration::from_secs(10))?;
    let idle = client.udp_echo(svc(ECHO_UDP_PORT), 20, 64, Duration::from_secs(15))?;
    Ok(Lab {
        topo,
        _wan: wan,
        sharer,
        client,
        idle_rtt: idle.rtt_p50,
    })
}

fn run(name: &str, link: Link, flows: usize, window: Duration, gate: Gate) -> Result<(), String> {
    let lab = setup(&link)?;
    let (client, a_far) = (&lab.client, lab.a_far());

    log::info!("{name}: measuring {flows} flows for {window:?}");
    // What crosses the sharer's downlink: the servers' data it took in,
    // whether or not it reached the client, and the tunnel's traffic from
    // the client (its acknowledgements and the echo).
    let down_before = rx_bytes(a_far, "wan0")?;
    let r = measure(client, flows, window)?;
    // The downloads were reset at the window's end: let what was already
    // on its way to the sharer land.
    std::thread::sleep(Duration::from_secs(2));
    let pulled = rx_bytes(a_far, "wan0")?.saturating_sub(down_before);
    let pulled_ratio = pulled as f64 / r.bytes.max(1) as f64;
    let per_sec: Vec<String> = r
        .per_sec
        .iter()
        .map(|b| format!("{:.1}", *b as f64 * 8.0 / 1e6))
        .collect();
    let lost = r.echo_sent - r.echo_rtts.len();
    let goodput = r.throughput_mbps();
    let wasted = 1.0 - r.bytes as f64 / r.arrived.max(1) as f64;
    let flow_mbit = |b: usize| b as f64 * 8.0 / r.elapsed.as_secs_f64() / 1e6;
    let min_flow = r.per_flow.iter().copied().min().unwrap_or(0);
    let max_flow = r.per_flow.iter().copied().max().unwrap_or(0);
    println!(
        "RESULT {name} flows={flows} established={} goodput={:.2}Mbit/s \
         wasted={:.0}% pulled={:.1}MB delivered={:.1}MB pulled_per_delivered={:.2} \
         fairness={:.2} flow_min={:.2} flow_max={:.2} idle_rtt_p50={}ms loaded_rtt_p50={}ms p95={}ms max={}ms echo_lost={lost}/{} \
         rmem_max={} per_sec_mbit=[{}]",
        r.established,
        goodput,
        100.0 * wasted,
        pulled as f64 / 1e6,
        r.bytes as f64 / 1e6,
        pulled_ratio,
        r.fairness(),
        flow_mbit(min_flow),
        flow_mbit(max_flow),
        lab.idle_rtt.as_millis(),
        r.echo_p(50.0).as_millis(),
        r.echo_p(95.0).as_millis(),
        r.echo_rtts.last().copied().unwrap_or_default().as_millis(),
        r.echo_sent,
        rmem_max(a_far),
        per_sec.join(" "),
    );
    lab.stop();
    if r.established != flows {
        return Err(format!("{} of {flows} downloads connected", r.established));
    }
    if goodput < gate.min_goodput {
        return Err(format!(
            "goodput {goodput:.2} Mbit/s, below {:.1}",
            gate.min_goodput
        ));
    }
    if wasted > gate.max_wasted {
        return Err(format!(
            "{:.0}% of the payload arrived twice, above {:.0}%",
            100.0 * wasted,
            100.0 * gate.max_wasted
        ));
    }
    if pulled_ratio > gate.max_pulled_per_delivered {
        return Err(format!(
            "the sharer pulled {pulled_ratio:.2} times what it delivered, above {:.2}",
            gate.max_pulled_per_delivered
        ));
    }
    if r.echo_p(50.0) > gate.max_loaded_rtt {
        return Err(format!(
            "round trip under load {} ms, above {} ms",
            r.echo_p(50.0).as_millis(),
            gate.max_loaded_rtt.as_millis()
        ));
    }
    Ok(())
}

fn measure(
    client: &ClientHandle,
    flows: usize,
    window: Duration,
) -> Result<spora_lab::traffic::ParallelStats, String> {
    let echo: SocketAddr = svc(ECHO_UDP_PORT).into();
    client.tcp_download_parallel(svc(TCP_SOURCE_PORT), flows, window, opts(), Some(echo))
}

/// The field case: deep-buffered 3 Mbit/s uplink, 8 flows. 2.5 Mbit/s with
/// 1% duplicates, the round trip under load 0.38–0.43 s; under quinn's BBR
/// 2.1–2.4 with 2–11% and 0.94–1.51 s; 0.4–0.8 with 70–85% before smoltcp
/// 0.14. The sharer pulls 1.45–1.55 times what it delivers; 6.2–8.3
/// unpaced.
fn uplink_deep() -> Result<(), String> {
    run(
        "uplink_deep",
        Link {
            sharer_up: MOBILE,
            sharer_down: MOBILE_DOWN,
            client: CABLE,
        },
        FLOWS,
        WINDOW,
        Gate {
            min_goodput: 1.4,
            max_wasted: 0.3,
            max_pulled_per_delivered: 3.0,
            max_loaded_rtt: Duration::from_millis(700),
        },
    )
}

/// One flow on the deep uplink: 2.26–2.38 Mbit/s with up to 3% sent twice,
/// the round trip under load 0.32–0.34 s; under quinn's BBR 2.6 with none,
/// and 0.61–0.90 s (the module docs say why); 1.25–2.05 with 20–46% before
/// smoltcp 0.14. Pulled per delivered 1.24–1.29 on every host; 1.74
/// unpaced (1.64 under quinn's BBR), and 1.4 to 2.0 with the exit's fast
/// sockets opened to 4 MiB (module docs). The gate splits the two: 0.16
/// above the worst paced run, 0.29 below unpaced.
fn uplink_deep_one_flow() -> Result<(), String> {
    run(
        "uplink_deep_one_flow",
        Link {
            sharer_up: MOBILE,
            sharer_down: MOBILE_DOWN,
            client: CABLE,
        },
        1,
        WINDOW,
        Gate {
            min_goodput: 2.1,
            max_wasted: 0.1,
            max_pulled_per_delivered: 1.45,
            max_loaded_rtt: Duration::from_millis(500),
        },
    )
}

/// A speed test's download phase as a phone's test app runs it: 16
/// downloads for 15 s, then every one reset. The sharer pulls 2.1–2.3
/// times what it delivers, 17 or more unpaced, and the goodput is a little
/// higher paced (2.3 Mbit/s, 1.9 unpaced). The round trip under load
/// 0.41–0.45 s; under quinn's BBR 0.76–1.1 s.
fn speed_test() -> Result<(), String> {
    run(
        "speed_test",
        Link {
            sharer_up: MOBILE,
            sharer_down: MOBILE_DOWN,
            client: CABLE,
        },
        16,
        Duration::from_secs(15),
        Gate {
            min_goodput: 1.4,
            max_wasted: 0.3,
            max_pulled_per_delivered: 3.0,
            max_loaded_rtt: Duration::from_millis(650),
        },
    )
}

/// A speed test's upload phase from the client: 4 uploads for 15 s, then
/// every one reset. The exit passes the resets on to the servers, so what
/// the sharer took from the client and had not sent yet is dropped: 0.1 MB
/// crossed the uplink after the test, over 1 s (0.7 MB over 2 s under
/// quinn's BBR); 3.4 MB over 10 s when the exit closed its sockets as if
/// the client had ended its uploads. Not gated: the client counts about
/// what the link carried (4.9 MB taken in the window, 5.3 sent), which it
/// did not under quinn's BBR (8 MB taken): the netstack still acknowledges
/// ahead of the uplink, but the tunnel's acknowledgements cross the uplink
/// the uploads fill, and the client's controller then keeps about twice
/// its rate × the minimum round trip in flight until it measures the
/// longer one.
fn speed_test_upload() -> Result<(), String> {
    const FLOWS: usize = 4;
    const UP_WINDOW: Duration = Duration::from_secs(15);
    let lab = setup(&Link {
        sharer_up: MOBILE,
        sharer_down: MOBILE_DOWN,
        client: CABLE,
    })?;
    let a_far = lab.a_far();
    let echo: SocketAddr = svc(ECHO_UDP_PORT).into();
    let up_before = link_bytes(a_far, "wan0", "tx")?;
    let r =
        lab.client
            .tcp_upload_parallel(svc(TCP_SINK_PORT), FLOWS, UP_WINDOW, opts(), Some(echo))?;
    let up_at_end = link_bytes(a_far, "wan0", "tx")?;
    let queued_at_end = send_queued(&lab.topo.sharer, TCP_SINK_PORT)?;
    // The drain: until the uplink carries no more than a trickle for a
    // second (the keepalive is a few hundred bytes).
    let ended = std::time::Instant::now();
    let mut last = up_at_end;
    let mut drained_at = ended;
    while ended.elapsed() < Duration::from_secs(120) {
        std::thread::sleep(Duration::from_secs(1));
        let now = link_bytes(a_far, "wan0", "tx")?;
        if now - last < 10_000 {
            break;
        }
        last = now;
        drained_at = std::time::Instant::now();
    }
    let mb = |b: u64| b as f64 / 1e6;
    println!(
        "RESULT speed_test_upload flows={FLOWS} established={} accepted={:.1}MB \
         goodput={:.2}Mbit/s uplink_in_window={:.1}MB queued_at_end={:.2}MB \
         drained_after={:.1}MB drain={:.0}s idle_rtt_p50={}ms loaded_rtt_p50={}ms \
         p95={}ms per_sec_mbit=[{}]",
        r.established,
        r.bytes as f64 / 1e6,
        r.throughput_mbps(),
        mb(up_at_end - up_before),
        mb(queued_at_end),
        mb(last - up_at_end),
        drained_at.duration_since(ended).as_secs_f64(),
        lab.idle_rtt.as_millis(),
        r.echo_p(50.0).as_millis(),
        r.echo_p(95.0).as_millis(),
        r.per_sec
            .iter()
            .map(|b| format!("{:.1}", *b as f64 * 8.0 / 1e6))
            .collect::<Vec<_>>()
            .join(" "),
    );
    lab.stop();
    if r.established != FLOWS {
        return Err(format!("{} of {FLOWS} uploads connected", r.established));
    }
    const MAX_DRAINED: u64 = 1_500_000;
    if last - up_at_end > MAX_DRAINED {
        return Err(format!(
            "{:.1} MB left through the uplink after the uploads were reset, above {:.1}",
            mb(last - up_at_end),
            mb(MAX_DRAINED)
        ));
    }
    Ok(())
}

/// The roles swapped as in the field (the cable side shares, the mobile
/// side downloads), so the bottleneck is the mobile downlink: 21–26 Mbit/s
/// with up to 4% sent twice; about 17 with a third before smoltcp 0.14.
/// Pacing leaves a fast client alone: the same goodput, pulled per
/// delivered 1.16–1.23 on every host (1.63–1.65 unpaced, 1.59 under quinn's
/// BBR; 1.3 to 1.8 with fast sockets opened to 4 MiB), so the gate is 0.17
/// above the worst paced run and 0.19 below unpaced. The round trip under
/// load 0.2 s; 0.79 under quinn's BBR, with the same goodput (26 Mbit/s).
fn reverse_cable_sharer() -> Result<(), String> {
    run(
        "reverse_cable_sharer",
        Link {
            sharer_up: CABLE,
            sharer_down: CABLE,
            client: "rate 30mbit delay 30ms limit 1000",
        },
        FLOWS,
        WINDOW,
        Gate {
            min_goodput: 15.0,
            max_wasted: 0.15,
            max_pulled_per_delivered: 1.4,
            max_loaded_rtt: Duration::from_millis(400),
        },
    )
}
