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
//! Not gated: the round trip under load stays around a second on the deep
//! uplink, and the downloads' shares of the link are uneven. Both are the
//! tunnel's congestion control keeping far more in flight than the link
//! holds, so the queue stands at the bottleneck. The RESULT lines report
//! them (`fairness` is Jain's index over the flows' bytes).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use spora_core::TunnelEvent;
use spora_lab::peers::{self, ClientHandle, LabPeerOpts};
use spora_lab::services;
use spora_lab::topology::{Topology, TopologySpec};
use spora_lab::traffic::TcpOpts;
use spora_lab::{ECHO_UDP_PORT, NatKind, TCP_SOURCE_PORT, WAN_SERVICES_IP, netem};

fn main() {
    let ok = spora_lab::harness::lab_main(
        "mobile_uplink",
        spora_lab::scenarios![uplink_deep, uplink_deep_one_flow, reverse_cable_sharer],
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

fn run(name: &str, link: Link, flows: usize, gate: Gate) -> Result<(), String> {
    let topo = Topology::build(&TopologySpec::new(NatKind::Open, NatKind::Open))?;
    let wan = services::start_wan(&topo.wan, relay::State::default)?;

    let a_far = topo.nat_a.as_ref().unwrap_or(&topo.sharer);
    netem::netem(a_far, "wan0", link.sharer_up)?;
    netem::netem(&topo.wan, &topo.wan_if_a, link.sharer_down)?;
    let b_far = topo.nat_b.as_ref().unwrap_or(&topo.client);
    netem::netem(b_far, "wan0", link.client)?;
    netem::netem(&topo.wan, &topo.wan_if_b, link.client)?;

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

    log::info!("{name}: measuring {flows} flows for {WINDOW:?}");
    let r = measure(&client, flows)?;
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
         wasted={:.0}% fairness={:.2} flow_min={:.2} flow_max={:.2} \
         idle_rtt_p50={}ms loaded_rtt_p50={}ms p95={}ms max={}ms echo_lost={lost}/{} \
         per_sec_mbit=[{}]",
        r.established,
        goodput,
        100.0 * wasted,
        r.fairness(),
        flow_mbit(min_flow),
        flow_mbit(max_flow),
        idle.rtt_p50.as_millis(),
        r.echo_p(50.0).as_millis(),
        r.echo_p(95.0).as_millis(),
        r.echo_rtts.last().copied().unwrap_or_default().as_millis(),
        r.echo_sent,
        per_sec.join(" "),
    );
    client.stop();
    sharer.stop();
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
    Ok(())
}

fn measure(
    client: &ClientHandle,
    flows: usize,
) -> Result<spora_lab::traffic::ParallelStats, String> {
    let echo: SocketAddr = svc(ECHO_UDP_PORT).into();
    client.tcp_download_parallel(svc(TCP_SOURCE_PORT), flows, WINDOW, opts(), Some(echo))
}

/// The field case: deep-buffered 3 Mbit/s uplink, 8 flows. 2.0–2.4 Mbit/s
/// with 5–11% duplicates; 0.4–0.8 with 70–85% before smoltcp 0.14.
fn uplink_deep() -> Result<(), String> {
    run(
        "uplink_deep",
        Link {
            sharer_up: MOBILE,
            sharer_down: MOBILE_DOWN,
            client: CABLE,
        },
        FLOWS,
        Gate {
            min_goodput: 1.4,
            max_wasted: 0.3,
        },
    )
}

/// One flow on the deep uplink: 2.6 Mbit/s with none sent twice; 1.25–2.05
/// with 20–46% before smoltcp 0.14.
fn uplink_deep_one_flow() -> Result<(), String> {
    run(
        "uplink_deep_one_flow",
        Link {
            sharer_up: MOBILE,
            sharer_down: MOBILE_DOWN,
            client: CABLE,
        },
        1,
        Gate {
            min_goodput: 2.2,
            max_wasted: 0.1,
        },
    )
}

/// The roles swapped as in the field (the cable side shares, the mobile
/// side downloads), so the bottleneck is the mobile downlink: 21–26 Mbit/s
/// with up to 4% sent twice; about 17 with a third before smoltcp 0.14.
fn reverse_cable_sharer() -> Result<(), String> {
    run(
        "reverse_cable_sharer",
        Link {
            sharer_up: CABLE,
            sharer_down: CABLE,
            client: "rate 30mbit delay 30ms limit 1000",
        },
        FLOWS,
        Gate {
            min_goodput: 15.0,
            max_wasted: 0.15,
        },
    )
}
