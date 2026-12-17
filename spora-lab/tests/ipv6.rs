//! IPv6: the outer transport over v6 (relay, STUN, hole punch) and inner v6
//! carried through the tunnel (netstack egress, tunnel-level fragmentation).
//!
//! All scenarios run on a dual-stack topology (`TopologySpec::ipv6`): the
//! same veths carry a v4 plan (unchanged from every other suite) plus
//! documentation-prefix wan legs / ULA LANs, with NAT66 via ip6tables. The
//! wan services dual-bind, and the relay runs on ONE dual-stack wildcard
//! socket — the deployed binary's shape — so the mixed-family scenario
//! exercises a single flow table serving both families.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use spora_core::TunnelEvent;
use spora_core::identity::Token;
use spora_core::record::{Reason, Record, RecordConfig, RouteSource, StepKind, StepOutcome};
use spora_lab::peers::{self, LabPeerOpts};
use spora_lab::services;
use spora_lab::topology::{Topology, TopologySpec};
use spora_lab::{
    ECHO_TCP_PORT, ECHO_UDP_PORT, NatKind, RELAY_PORT, WAN_SERVICES_IP, WAN_SERVICES_IP6,
};

fn main() {
    let ok = spora_lab::harness::lab_main_with_tools(
        "ipv6",
        spora_lab::scenarios![
            outer_v6_relay_session,
            outer_v6_direct_upgrade,
            firewalled_v6_direct_upgrade,
            inner_v6_through_v4_tunnel,
            mixed_family_relay_forwarding,
            v6_relay_without_v6_route,
            relay_listed_by_both_addresses,
            v4_only_sharer_on_a_dual_stack_relay,
            sharer_v4_path_down_v6_client_gets_through,
            sharer_v6_path_down_client_fails_over_to_v4,
            v6_relay_blackholed_costs_only_the_stagger,
            v6_replies_lost_client_connects_over_v4,
            slow_share_on_both_families_authenticates_once,
        ],
        &["ip6tables"],
    );
    std::process::exit(if ok { 0 } else { 1 });
}

// ---------------------------------------------------------------------------
// helpers

fn svc(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(WAN_SERVICES_IP.parse().unwrap(), port)
}

fn svc6(port: u16) -> SocketAddr {
    let ip: Ipv6Addr = WAN_SERVICES_IP6.parse().unwrap();
    SocketAddr::from((ip, port))
}

fn dual_topology(sharer: NatKind, client: NatKind) -> Result<Topology, String> {
    let mut spec = TopologySpec::new(sharer, client);
    spec.ipv6 = true;
    Topology::build(&spec)
}

fn fail(msg: String) -> Result<(), String> {
    Err(msg)
}

/// Wait for `RelaySessionEstablished` on both handles and return the
/// client-side peer address (the relay as the client saw it).
fn wait_relay_session(
    sharer: &mut peers::SharerHandle,
    client: &mut peers::ClientHandle,
) -> Result<SocketAddr, String> {
    let ev = client.wait_event(
        |e| matches!(e, TunnelEvent::RelaySessionEstablished { .. }),
        Duration::from_secs(15),
    )?;
    sharer.wait_event(
        |e| matches!(e, TunnelEvent::RelaySessionEstablished { .. }),
        Duration::from_secs(15),
    )?;
    match ev {
        TunnelEvent::RelaySessionEstablished { peer } => Ok(peer),
        _ => unreachable!("predicate matched RelaySessionEstablished"),
    }
}

/// Like [`wait_relay_session`], but also the sharer's side: the relay as
/// each end saw it, `(client's, sharer's)` — so which family each leg ran
/// over. The sharer's dual-stack socket reports a v4 relay v4-mapped; it is
/// canonicalized here.
fn wait_relay_legs(
    sharer: &mut peers::SharerHandle,
    client: &mut peers::ClientHandle,
) -> Result<(SocketAddr, SocketAddr), String> {
    let established = |e: &TunnelEvent| matches!(e, TunnelEvent::RelaySessionEstablished { .. });
    let peer = |e| match e {
        TunnelEvent::RelaySessionEstablished { peer } => peer,
        _ => unreachable!("predicate matched RelaySessionEstablished"),
    };
    let client_leg = peer(client.wait_event(established, Duration::from_secs(15))?);
    let sharer_leg = peer(sharer.wait_event(established, Duration::from_secs(15))?);
    let sharer_leg = SocketAddr::new(sharer_leg.ip().to_canonical(), sharer_leg.port());
    Ok((client_leg, sharer_leg))
}

/// Drop, on `ns`, everything arriving from the relay in one family: that
/// side's path from the relay is dead while its REGISTERs still go out.
fn drop_from_relay(ns: &spora_lab::netns::Netns, v6: bool) -> Result<(), String> {
    let (tool, relay) = if v6 {
        ("ip6tables", WAN_SERVICES_IP6)
    } else {
        ("iptables", WAN_SERVICES_IP)
    };
    ns.run(&format!(
        "{tool} -A INPUT -s {relay} -p udp --sport {RELAY_PORT} -j DROP"
    ))
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// 1. outer_v6_relay_session
//
// Sharer and client behind PortRestricted NAT66, registration + the whole
// relay-via QUIC session over IPv6 (direct upgrade disabled so the path
// deterministically stays on the relay). Inner traffic is plain v4 — this
// scenario isolates the OUTER transport's family.

fn outer_v6_relay_session() -> Result<(), String> {
    let topo = dual_topology(NatKind::PortRestricted, NatKind::PortRestricted)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;

    let mut opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server6()?);
    opts.enable_direct_upgrade = false;
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    if !sharer
        .url()
        .as_str()
        .contains(&format!("[{WAN_SERVICES_IP6}]"))
    {
        return fail(format!(
            "share URL must carry the bracketed v6 relay literal, got {}",
            sharer.url()
        ));
    }
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;

    let relay_peer = wait_relay_session(&mut sharer, &mut client)?;
    if !relay_peer.is_ipv6() {
        return fail(format!(
            "client session peer should be the v6 relay, got {relay_peer}"
        ));
    }

    // Inner-v4 traffic across the v6 outer path: zero loss + a bulk echo.
    let stats = client.udp_echo(svc(ECHO_UDP_PORT), 20, 200, Duration::from_secs(30))?;
    if stats.received != 20 {
        return fail(format!(
            "udp echo lost packets over v6 relay path: {stats:?}"
        ));
    }
    let bulk = client.tcp_bulk(svc(ECHO_TCP_PORT), 64 * 1024, Duration::from_secs(90))?;
    if bulk.bytes != 64 * 1024 {
        return fail(format!("tcp bulk incomplete over v6 relay path: {bulk:?}"));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. outer_v6_direct_upgrade
//
// Open×Open over v6: STUN (family-0x02 XOR-MAPPED-ADDRESS), endpoint
// exchange with bracketed v6 literals, hole punch, and the direct QUIC
// rebuild all run on IPv6. The relay is then killed to prove traffic rides
// the direct v6 path.

fn outer_v6_direct_upgrade() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;

    let opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server6()?);
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    wait_relay_session(&mut sharer, &mut client)?;

    let upgraded = client.wait_event(
        |e| matches!(e, TunnelEvent::DirectUpgradeSucceeded { .. }),
        Duration::from_secs(30),
    )?;
    let TunnelEvent::DirectUpgradeSucceeded { local, peer } = upgraded else {
        unreachable!("predicate matched DirectUpgradeSucceeded");
    };
    if !local.is_ipv6() || !peer.is_ipv6() {
        return fail(format!(
            "direct path should be v6 on both ends: {local} -> {peer}"
        ));
    }
    let expect_peer = topo.ext_ip6_a.expect("dual topology has v6 externals");
    if peer.ip() != std::net::IpAddr::V6(expect_peer) {
        return fail(format!(
            "direct peer should be the sharer's v6 external {expect_peer}, got {peer}"
        ));
    }
    sharer.wait_event(
        |e| matches!(e, TunnelEvent::DirectUpgradeSucceeded { .. }),
        Duration::from_secs(30),
    )?;

    // No relay, no problem: the session is direct now.
    wan.stop_relay()?;
    let stats = client.udp_echo(svc(ECHO_UDP_PORT), 20, 200, Duration::from_secs(30))?;
    if stats.received != 20 {
        return fail(format!(
            "udp echo lost packets on the direct v6 path: {stats:?}"
        ));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. firewalled_v6_direct_upgrade
//
// The realistic IPv6 home shape (RFC 6092 "simple security"): both peers
// hold ROUTABLE addresses behind stateful default-deny filters — no
// translation anywhere. The scenario first proves the topology is what it
// claims (the peer's observed address:port is its own, and unsolicited
// inbound is dropped), then that the punch upgrades to direct at the lab's
// sub-millisecond RTT. That last part is the point: v4 PortRestricted ×
// PortRestricted needs production-like RTT here (conntrack port-steal, see
// nat_matrix's PunchSafe profile), but with no SNAT there is no port to
// steal — a firewall-only path must punch even at raw lab speed.

fn firewalled_v6_direct_upgrade() -> Result<(), String> {
    use tokio::net::UdpSocket;

    let topo = dual_topology(NatKind::Firewalled, NatKind::Firewalled)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;
    let client_ext = topo.ext_ip6_b.expect("dual topology has v6 externals");
    let sharer_ext = topo.ext_ip6_a.expect("dual topology has v6 externals");

    // --- Topology self-check, plain sockets ---
    // (a) No translation: whoami sees the client's own address and port.
    // (b) Default-deny: an unsolicited wan probe at that exact endpoint —
    //     from a source the client never talked to — must NOT arrive.
    let whoami = svc6(spora_lab::WHOAMI_UDP_PORT);
    let (map_tx, map_rx) = std::sync::mpsc::channel::<Result<SocketAddr, String>>();
    let (go_tx, mut go_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (probe_tx, probe_rx) = std::sync::mpsc::channel::<Result<bool, String>>();
    let cli_host = topo
        .client
        .spawn_host("fw-cli-check", move |_cancel| async move {
            let result = async {
                let sock = UdpSocket::bind(("::", 0))
                    .await
                    .map_err(|e| format!("bind: {e}"))?;
                let local_port = sock.local_addr().map_err(|e| e.to_string())?.port();
                // Retry: the first packet on a fresh veth path is lost to NDP
                // neighbor resolution (the v4 ARP-warmup the netem scenario
                // documents). A real client/STUN exchange retransmits the same
                // way. The conntrack entry the firewall needs is still created
                // by the FIRST outbound packet — so this only warms NDP, it does
                // not change what the filter test below proves.
                let mut buf = [0u8; 256];
                let observed = loop {
                    sock.send_to(b"whoami", whoami)
                        .await
                        .map_err(|e| format!("send: {e}"))?;
                    match tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf))
                        .await
                    {
                        Ok(Ok((n, _))) => {
                            let text = std::str::from_utf8(&buf[..n]).map_err(|e| e.to_string())?;
                            break text
                                .parse::<SocketAddr>()
                                .map_err(|e| format!("parse {text:?}: {e}"))?;
                        }
                        Ok(Err(e)) => return Err(format!("recv: {e}")),
                        // Timeout: keep warming NDP within the host's 15s budget.
                        Err(_) => continue,
                    }
                };
                if observed.port() != local_port {
                    return Err(format!(
                        "port translated: local {local_port}, observed {observed}"
                    ));
                }
                Ok((sock, observed))
            }
            .await;
            let (sock, observed) = match result {
                Ok(x) => {
                    let _ = map_tx.send(Ok(x.1));
                    x
                }
                Err(e) => {
                    let _ = map_tx.send(Err(e));
                    return;
                }
            };
            let _ = observed;
            if go_rx.recv().await.is_none() {
                return;
            }
            // Listen for the probe by its PAYLOAD: the NDP warmup above sent
            // several whoami packets, and a late whoami *reply* can land in this
            // window — only the exact probe bytes count as a leak (mirrors the
            // v4 smoke filtering test).
            let mut buf = [0u8; 256];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            let got = loop {
                match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) if &buf[..n] == b"unsolicited" => break Ok(true),
                    Ok(Ok(_)) => continue, // stale whoami reply — ignore
                    Ok(Err(e)) => break Err(format!("probe recv: {e}")),
                    Err(_) => break Ok(false),
                }
            };
            let _ = probe_tx.send(got);
        })?;

    let observed = map_rx
        .recv_timeout(Duration::from_secs(15))
        .map_err(|e| format!("no whoami mapping reported: {e}"))??;
    if observed.ip() != std::net::IpAddr::V6(client_ext) {
        return fail(format!(
            "firewalled client should keep its own address {client_ext}, observed {observed}"
        ));
    }

    // Unsolicited probe from the services address, fresh source port.
    let probe_dst = observed;
    let svc_ip: Ipv6Addr = WAN_SERVICES_IP6.parse().unwrap();
    let (sent_tx, sent_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let _probe_host = topo.wan.spawn_host("fw-probe", move |_cancel| async move {
        let result = async {
            let sock = UdpSocket::bind((svc_ip, 0))
                .await
                .map_err(|e| format!("bind probe: {e}"))?;
            sock.send_to(b"unsolicited", probe_dst)
                .await
                .map_err(|e| format!("send probe: {e}"))?;
            Ok(())
        }
        .await;
        let _ = sent_tx.send(result);
    })?;
    sent_rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|e| format!("probe never sent: {e}"))??;
    go_tx
        .send(())
        .map_err(|_| "client check host gone".to_string())?;
    let delivered = probe_rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|e| format!("no probe outcome: {e}"))??;
    cli_host.stop();
    if delivered {
        return fail(
            "unsolicited probe LEAKED through the firewall — the filter recipe is broken, \
             so a punch success here would prove nothing"
                .into(),
        );
    }

    // --- The actual claim: punch through both filters at sub-ms RTT. ---
    let opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server6()?);
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    wait_relay_session(&mut sharer, &mut client)?;

    let upgraded = client.wait_event(
        |e| matches!(e, TunnelEvent::DirectUpgradeSucceeded { .. }),
        Duration::from_secs(30),
    )?;
    let TunnelEvent::DirectUpgradeSucceeded { peer, .. } = upgraded else {
        unreachable!("predicate matched DirectUpgradeSucceeded");
    };
    // No NAT: the direct peer is the sharer's REAL address — the signaled,
    // learned, and actual endpoints all coincide.
    if peer.ip() != std::net::IpAddr::V6(sharer_ext) {
        return fail(format!(
            "direct peer should be the sharer's own address {sharer_ext}, got {peer}"
        ));
    }
    sharer.wait_event(
        |e| matches!(e, TunnelEvent::DirectUpgradeSucceeded { .. }),
        Duration::from_secs(30),
    )?;

    wan.stop_relay()?;
    let stats = client.udp_echo(svc6(ECHO_UDP_PORT), 20, 200, Duration::from_secs(30))?;
    if stats.received != 20 {
        return fail(format!(
            "udp echo lost packets on the firewalled direct path: {stats:?}"
        ));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. inner_v6_through_v4_tunnel
//
// The converse of scenario 1: the outer transport is plain v4 (the relay's
// v4 address, direct upgrade disabled), and the TUNNELED packets are IPv6 —
// the share netstack terminates v6 TCP/UDP flows and re-originates them from
// v6 OS sockets. The oversized echo exercises tunnel-level IPv6
// fragmentation (RFC 8200 Fragment header) in BOTH directions: client→share
// reassembled in front of the netstack, share→client by the lab pump.

fn inner_v6_through_v4_tunnel() -> Result<(), String> {
    let topo = dual_topology(NatKind::PortRestricted, NatKind::PortRestricted)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;

    let mut opts = LabPeerOpts::new(wan.relay_addr(), wan.stun_server());
    opts.enable_direct_upgrade = false;
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let relay_peer = wait_relay_session(&mut sharer, &mut client)?;
    if !relay_peer.is_ipv4() {
        return fail(format!("outer path should be v4 here, got {relay_peer}"));
    }

    // 20 x 200 B inner-v6 UDP echo: netstack v6 egress, zero loss.
    let stats = client.udp_echo(svc6(ECHO_UDP_PORT), 20, 200, Duration::from_secs(30))?;
    if stats.received != 20 {
        return fail(format!("inner-v6 udp echo lost packets: {stats:?}"));
    }

    // Oversized echo: a 1600 B payload is a 1648 B IPv6 packet — above any
    // tunnel datagram budget a 1500-MTU path can yield — so the request
    // v6-fragments client→share (share-side reassembler) and the equal-size
    // reply v6-fragments share→client (lab pump reassembler).
    let frag = client.udp_echo(svc6(ECHO_UDP_PORT), 5, 1600, Duration::from_secs(30))?;
    if frag.received != 5 {
        return fail(format!(
            "oversized inner-v6 echo lost packets (v6 fragmentation regression?): {frag:?}"
        ));
    }

    // 128 KiB TCP bulk echo over inner v6 (smoltcp dual-stack driver).
    let bulk = client.tcp_bulk(svc6(ECHO_TCP_PORT), 128 * 1024, Duration::from_secs(90))?;
    if bulk.bytes != 128 * 1024 {
        return fail(format!("inner-v6 tcp bulk incomplete: {bulk:?}"));
    }
    log::info!(
        "inner_v6: echo {stats:?}, frag {frag:?}, bulk {:.2} Mbps",
        bulk.throughput_mbps()
    );

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. mixed_family_relay_forwarding
//
// The dumb relay's DCID routing is family-blind: a sharer registered over
// IPv4 is reachable by a client arriving over IPv6 on the SAME dual-stack
// relay socket (one flow table). The client's URL is rewritten to the v6
// relay literal — simulating a v6 network resolving the relay's AAAA where
// the sharer used the A record.

fn mixed_family_relay_forwarding() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;

    // Sharer registers over v4.
    let mut opts = LabPeerOpts::new(wan.relay_addr(), wan.stun_server());
    opts.enable_direct_upgrade = false;
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;

    // Client dials the same relay over v6: rewrite the token to a single v6
    // relay endpoint (simulating a v6 network that resolved the relay's AAAA
    // where the sharer used the A record).
    let mut token = Token::from_url(sharer.url()).map_err(|e| format!("parse share url: {e}"))?;
    token.relays = vec![spora_core::identity::RelayEndpoint::new(
        WAN_SERVICES_IP6.to_string(),
        wan.relay_addr().port(),
    )];
    let url6 = token.to_url();
    let mut client = peers::start_client(&topo.client, url6, &opts)?;

    let client_peer = wait_relay_session(&mut sharer, &mut client)?;
    if !client_peer.is_ipv6() {
        return fail(format!("client should see the v6 relay, got {client_peer}"));
    }

    let stats = client.udp_echo(svc(ECHO_UDP_PORT), 20, 200, Duration::from_secs(30))?;
    if stats.received != 20 {
        return fail(format!(
            "udp echo lost packets across the mixed-family relay: {stats:?}"
        ));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. v6_relay_without_v6_route
//
// A client on a network with no IPv6 (a phone on v4-only Wi-Fi: link-local
// only, no v6 route) given a share whose relays include a v6 one. The client
// tries v6 first; the kernel knows at once there is no route
// (ENETUNREACH), so the dial must move on to the v4 relay at once instead of
// waiting out a timeout (`relay_dial_timeout`, 8 s): quinn takes send errors
// for loss, so nothing but the dialer's own route check notices.

fn v6_relay_without_v6_route() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;

    let mut opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server())
        .with_relays([wan.relay_addr6()?, wan.relay_addr()]);
    opts.enable_direct_upgrade = false;
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;

    // The client's network loses IPv6: no route, no global address.
    topo.client.run("ip -6 route del default")?;
    topo.client.run("ip -6 addr flush dev wan0 scope global")?;

    let started = Instant::now();
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let took = started.elapsed();
    let relay_peer = wait_relay_session(&mut sharer, &mut client)?;
    if !relay_peer.is_ipv4() {
        return fail(format!(
            "client should have fallen back to the v4 relay, got {relay_peer}"
        ));
    }
    if took > Duration::from_secs(5) {
        return fail(format!(
            "connect took {took:?}: the unroutable v6 relay was not skipped at once"
        ));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. relay_listed_by_both_addresses
//
// The shape Spora's relays have in a share: ONE dual-stack relay process,
// listed by its v6 and its v4 address. A dual-stack sharer registers through
// both and the relay keeps a binding per family, so a v6 client's session
// runs over v6 on the sharer's leg too; the direct upgrade then goes v6 as
// well (the sharer punches in the family the client signals).

fn relay_listed_by_both_addresses() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;

    let opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server6()?)
        .with_relays([wan.relay_addr6()?, wan.relay_addr()]);
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    // Let a full round (v6, then v4 FAMILY_GAP later) land first.
    std::thread::sleep(relay_client::FAMILY_GAP * 2);
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let (client_leg, sharer_leg) = wait_relay_legs(&mut sharer, &mut client)?;
    if !client_leg.is_ipv6() || !sharer_leg.is_ipv6() {
        return fail(format!(
            "a v6 client should run over v6 on both legs: client {client_leg}, sharer {sharer_leg}"
        ));
    }

    let upgraded = client.wait_event(
        |e| matches!(e, TunnelEvent::DirectUpgradeSucceeded { .. }),
        Duration::from_secs(30),
    )?;
    let TunnelEvent::DirectUpgradeSucceeded { local, peer } = upgraded else {
        unreachable!("predicate matched DirectUpgradeSucceeded");
    };
    if !local.is_ipv6() || !peer.is_ipv6() {
        return fail(format!(
            "direct path should be v6 on both ends: {local} -> {peer}"
        ));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. v4_only_sharer_on_a_dual_stack_relay
//
// A sharer without IPv6 on a share that lists the relay by both addresses:
// its v6 REGISTERs fail at the socket, its v4 ones land, and since the relay
// files a registration under the share and not under the family it came in
// on, a client arriving at the v6 address still finds it.

fn v4_only_sharer_on_a_dual_stack_relay() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;
    topo.sharer.run("ip -6 route del default")?;
    topo.sharer.run("ip -6 addr flush dev wan0 scope global")?;

    let mut opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server())
        .with_relays([wan.relay_addr6()?, wan.relay_addr()]);
    opts.enable_direct_upgrade = false;
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    let started = Instant::now();
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let took = started.elapsed();
    let client_leg = wait_relay_session(&mut sharer, &mut client)?;
    if !client_leg.is_ipv6() {
        return fail(format!(
            "client should be in through the v6 address, got {client_leg}"
        ));
    }
    if took > Duration::from_secs(5) {
        return fail(format!(
            "connect took {took:?}: the v6 address made it wait"
        ));
    }
    let stats = client.udp_echo(svc(ECHO_UDP_PORT), 20, 200, Duration::from_secs(30))?;
    if stats.received != 20 {
        return fail(format!("udp echo lost packets: {stats:?}"));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 9. sharer_v4_path_down_v6_client_gets_through
//
// A dual-stack sharer whose path from the relay is dead over v4 (a lapsed
// NAT mapping looks like this) while its REGISTERs still go out. With one
// binding per share the relay would send every client down the v4 path,
// whichever relay address it dialled; with one per family a v6 client goes
// down the sharer's v6 path and gets through.

fn sharer_v4_path_down_v6_client_gets_through() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;
    drop_from_relay(&topo.sharer, false)?;

    let mut opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server())
        .with_relays([wan.relay_addr6()?, wan.relay_addr()]);
    opts.enable_direct_upgrade = false;
    opts.timings.relay_dial_timeout = Duration::from_secs(2);
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    std::thread::sleep(relay_client::FAMILY_GAP * 2);
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let (client_leg, sharer_leg) = wait_relay_legs(&mut sharer, &mut client)?;
    if !client_leg.is_ipv6() || !sharer_leg.is_ipv6() {
        return fail(format!(
            "expected v6 on both legs: client {client_leg}, sharer {sharer_leg}"
        ));
    }
    let stats = client.udp_echo(svc(ECHO_UDP_PORT), 20, 200, Duration::from_secs(30))?;
    if stats.received != 20 {
        return fail(format!("udp echo lost packets: {stats:?}"));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 10. sharer_v6_path_down_client_fails_over_to_v4
//
// The other way round: the sharer's path from the relay is dead over v6. The
// client's v6 dial goes down it and times out; its next dial, to the relay's
// v4 address, goes down the sharer's v4 path and gets through.

fn sharer_v6_path_down_client_fails_over_to_v4() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;
    drop_from_relay(&topo.sharer, true)?;

    let mut opts = LabPeerOpts::new(wan.relay_addr6()?, wan.stun_server())
        .with_relays([wan.relay_addr6()?, wan.relay_addr()]);
    opts.enable_direct_upgrade = false;
    opts.timings.relay_dial_timeout = Duration::from_secs(2);
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    std::thread::sleep(relay_client::FAMILY_GAP * 2);
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let (client_leg, sharer_leg) = wait_relay_legs(&mut sharer, &mut client)?;
    if !client_leg.is_ipv4() || !sharer_leg.is_ipv4() {
        return fail(format!(
            "expected v4 on both legs: client {client_leg}, sharer {sharer_leg}"
        ));
    }

    client.stop();
    sharer.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// record helpers for the dial scenarios

/// A fresh record directory for one scenario's peer.
fn record_dir(scenario: &str, who: &str, topo: &Topology) -> Result<std::path::PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("spora-lab-ipv6-{scenario}-{who}-{}", topo.id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    Ok(dir)
}

/// The first record in `dir` that satisfies `pred`, waited for.
fn wait_record(
    dir: &std::path::Path,
    what: &str,
    pred: impl Fn(&Record) -> bool,
) -> Result<Record, String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let found = Record::read_dir(dir)
            .map_err(|e| format!("read {}: {e}", dir.display()))?
            .into_iter()
            .map(|(_, r)| r)
            .find(&pred);
        match found {
            Some(rec) => return Ok(rec),
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            None => return Err(format!("no record {what} in {}", dir.display())),
        }
    }
}

fn a_dial_worked(r: &Record) -> bool {
    r.steps_of(StepKind::RelayDial)
        .any(|s| s.outcome == StepOutcome::Ok)
}

/// The share authenticated exactly one attempt into one session, and
/// replaced none.
fn one_session_at_the_share(dir: &std::path::Path) -> Result<(), String> {
    let rec = wait_record(dir, "with the exit's session", |r| {
        r.steps_of(StepKind::SessionUp).next().is_some()
    })?;
    let sessions = rec.steps_of(StepKind::SessionUp).count();
    let accepted = rec
        .steps_of(StepKind::Accept)
        .filter(|s| s.outcome == StepOutcome::Ok)
        .count();
    if sessions != 1 || accepted != 1 {
        return Err(format!(
            "the share authenticated {accepted} attempt(s) into {sessions} session(s), expected one"
        ));
    }
    if rec
        .steps_of(StepKind::SessionEnd)
        .any(|s| s.reason == Some(Reason::Replaced))
    {
        return Err("a session at the share was replaced".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 11. v6_relay_blackholed_costs_only_the_stagger
//
// The client has IPv6 and a route for it, but its packets to the relay's v6
// address vanish (a network whose IPv6 is broken past the first hop: the
// kernel has nothing to say, and an unconnected UDP socket never hears an
// ICMP error anyway). The route check passes, so only time tells: once the
// v6 attempt has gone `relay_dial_stagger` unanswered the dial starts the v4
// address beside it, which answers. With the production timings that is
// the stagger plus an ordinary dial, not the 8 s `relay_dial_timeout`.

fn v6_relay_blackholed_costs_only_the_stagger() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;
    let relay6 = wan.relay_addr6()?;

    let mut opts =
        LabPeerOpts::new(relay6, wan.stun_server()).with_relays([relay6, wan.relay_addr()]);
    opts.enable_direct_upgrade = false;
    let stagger = opts.timings.relay_dial_stagger;
    let mut sharer = peers::start_sharer(&topo.sharer, &opts)?;
    std::thread::sleep(relay_client::FAMILY_GAP * 2);

    topo.client.run(&format!(
        "ip6tables -A OUTPUT -d {WAN_SERVICES_IP6} -p udp --dport {RELAY_PORT} -j DROP"
    ))?;
    let dir = record_dir("blackhole", "client", &topo)?;
    opts.record = Some(RecordConfig::in_dir(&dir));

    let started = Instant::now();
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let took = started.elapsed();
    let relay_peer = wait_relay_session(&mut sharer, &mut client)?;
    if !relay_peer.is_ipv4() {
        return fail(format!("expected the v4 relay address, got {relay_peer}"));
    }
    if took < stagger || took > stagger + Duration::from_secs(2) {
        return fail(format!(
            "connect took {took:?}: expected the {stagger:?} stagger on the v6 address and an ordinary dial"
        ));
    }

    // The record says why: the v6 address never answered (from a global
    // address the kernel had a route for) and was given up when the v4 one,
    // tried beside it, won.
    let rec = wait_record(&dir, "with a relay_dial that worked", a_dial_worked)?;
    let dials: Vec<_> = rec
        .steps_of(StepKind::RelayDial)
        .map(|s| {
            (
                s.via.clone().unwrap_or_default(),
                s.outcome,
                s.reason,
                s.answer_ms.is_some(),
                s.route_src,
            )
        })
        .collect();
    let want = vec![
        (
            relay6.to_string(),
            StepOutcome::Skipped,
            Some(Reason::Cancelled),
            false,
            Some(RouteSource::Global),
        ),
        (
            wan.relay_addr().to_string(),
            StepOutcome::Ok,
            None,
            true,
            Some(RouteSource::Global),
        ),
    ];
    if dials != want {
        return fail(format!("relay dials {dials:?}, expected {want:?}"));
    }

    client.stop();
    sharer.stop();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

// ---------------------------------------------------------------------------
// 12. v6_replies_lost_client_connects_over_v4
//
// The v6 path delivers the client's packets to the share, but nothing comes
// back to the client over v6. The share is mid-handshake with the v6
// attempt (on its one listener) when the v4 attempt arrives there; that one
// has a first QUIC ID of its own, so the share takes it as a connection of
// its own and the client connects over v4 a stagger in. The share
// authenticates that attempt only.

fn v6_replies_lost_client_connects_over_v4() -> Result<(), String> {
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;
    let relay6 = wan.relay_addr6()?;

    let opts_for = |record: Option<RecordConfig>| {
        let mut opts =
            LabPeerOpts::new(relay6, wan.stun_server()).with_relays([relay6, wan.relay_addr()]);
        opts.enable_direct_upgrade = false;
        opts.record = record;
        opts
    };
    let exit_dir = record_dir("replies-lost", "exit", &topo)?;
    let share_opts = opts_for(Some(RecordConfig::in_dir(&exit_dir)));
    let opts = opts_for(None);
    let stagger = opts.timings.relay_dial_stagger;
    let mut sharer = peers::start_sharer(&topo.sharer, &share_opts)?;
    std::thread::sleep(relay_client::FAMILY_GAP * 2);

    topo.client.run(&format!(
        "ip6tables -A INPUT -s {WAN_SERVICES_IP6} -p udp --sport {RELAY_PORT} -j DROP"
    ))?;
    let started = Instant::now();
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let took = started.elapsed();
    let relay_peer = wait_relay_session(&mut sharer, &mut client)?;
    if !relay_peer.is_ipv4() {
        return fail(format!("expected the v4 relay address, got {relay_peer}"));
    }
    if took < stagger || took > stagger + Duration::from_secs(2) {
        return fail(format!(
            "connect took {took:?}: expected the {stagger:?} stagger and an ordinary v4 dial"
        ));
    }
    let stats = client.udp_echo(svc(ECHO_UDP_PORT), 5, 200, Duration::from_secs(30))?;
    if stats.received != 5 {
        return fail(format!(
            "udp echo over the v4 session lost packets: {stats:?}"
        ));
    }
    one_session_at_the_share(&exit_dir)?;

    client.stop();
    sharer.stop();
    let _ = std::fs::remove_dir_all(&exit_dir);
    Ok(())
}

// ---------------------------------------------------------------------------
// 13. slow_share_on_both_families_authenticates_once
//
// Both families work, but the share is slow (a second each way from the
// relay), slower than the stagger: so the dial starts the v4 address beside
// the v6 one, and both handshakes reach the share and may both finish. Only
// the first to finish is given the secret: the client connects in the
// share's own time over v6, the share holds exactly one session and replaces
// none, and the client never reconnects.

fn slow_share_on_both_families_authenticates_once() -> Result<(), String> {
    const ONE_WAY: Duration = Duration::from_millis(1000);
    let topo = dual_topology(NatKind::Open, NatKind::Open)?;
    let wan = services::start_wan_dual(&topo.wan, relay::State::default)?;
    let delay = format!("delay {}ms", ONE_WAY.as_millis());
    spora_lab::netem::netem(&topo.wan, &topo.wan_if_a, &delay)?;
    spora_lab::netem::netem(&topo.sharer, "wan0", &delay)?;
    let relay6 = wan.relay_addr6()?;

    let opts_for = |record: Option<RecordConfig>| {
        let mut opts =
            LabPeerOpts::new(relay6, wan.stun_server()).with_relays([relay6, wan.relay_addr()]);
        opts.enable_direct_upgrade = false;
        opts.record = record;
        opts
    };
    let exit_dir = record_dir("slow-dual", "exit", &topo)?;
    let client_dir = record_dir("slow-dual", "client", &topo)?;
    let share_opts = opts_for(Some(RecordConfig::in_dir(&exit_dir)));
    let opts = opts_for(Some(RecordConfig::in_dir(&client_dir)));
    let stagger = opts.timings.relay_dial_stagger;
    let client_opts_timeout = opts.timings.relay_dial_timeout;
    if 2 * ONE_WAY <= stagger {
        return fail(format!(
            "the share's round trip must be longer than the {stagger:?} stagger"
        ));
    }
    let mut sharer = peers::start_sharer(&topo.sharer, &share_opts)?;
    // Its REGISTERs take ONE_WAY to land, the v4 one FAMILY_GAP later.
    std::thread::sleep(ONE_WAY * 3);

    let started = Instant::now();
    let mut client = peers::start_client(&topo.client, sharer.url().clone(), &opts)?;
    let took = started.elapsed();
    let relay_peer = wait_relay_session(&mut sharer, &mut client)?;
    if !relay_peer.is_ipv6() {
        return fail(format!("expected the v6 relay address, got {relay_peer}"));
    }
    // Two round trips, plus the relay's first packet to the sharer waiting
    // for address resolution over the slow link: well within one attempt's
    // timeout, which is what matters (a cut would have started over).
    let bound = client_opts_timeout;
    if took > bound {
        return fail(format!(
            "connect took {took:?}, more than one attempt's timeout ({bound:?})"
        ));
    }
    // (No echo through it: the path's echo round trip, four seconds, is
    // longer than the echo helper waits for a reply.)

    let rec = wait_record(&client_dir, "with a relay_dial that worked", a_dial_worked)?;
    let dials: Vec<_> = rec
        .steps_of(StepKind::RelayDial)
        .map(|s| (s.via.clone().unwrap_or_default(), s.outcome, s.reason))
        .collect();
    let want = vec![
        (relay6.to_string(), StepOutcome::Ok, None),
        (
            wan.relay_addr().to_string(),
            StepOutcome::Skipped,
            Some(Reason::Cancelled),
        ),
    ];
    if dials != want {
        return fail(format!("relay dials {dials:?}, expected {want:?}"));
    }

    // Long enough for a second session to have shown up at the share, or
    // the client to have reconnected, had the v4 attempt been authenticated.
    std::thread::sleep(ONE_WAY * 4);
    one_session_at_the_share(&exit_dir)?;
    let rec = wait_record(&client_dir, "with a relay_dial that worked", a_dial_worked)?;
    if rec.steps_of(StepKind::Reconnect).next().is_some() {
        return fail("the client reconnected".into());
    }

    client.stop();
    sharer.stop();
    let _ = std::fs::remove_dir_all(&exit_dir);
    let _ = std::fs::remove_dir_all(&client_dir);
    Ok(())
}
