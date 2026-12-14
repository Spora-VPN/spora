//! `Config::traffic`: each end of a real run over a loopback relay counts
//! its tunnel traffic, both ways, second by second, and only that: the
//! keepalives' probes stay out of it.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::UdpSocket as TokioUdp;

use spora_core::identity::{DeviceIdentity, RelayEndpoint, Share};
use spora_core::traffic::{HISTORY_SECONDS, TrafficHistory};
use spora_core::{Config, ExitMode, SessionHandler, connect, share};

/// An exit handler that sends every packet it is handed back to the client.
fn echoing_exit() -> SessionHandler {
    Arc::new(|transport, cancel| {
        Box::pin(async move {
            let (mut sink, mut stream) = transport.split();
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = stream.next() => match res {
                        Some(Ok(pkt)) => if sink.send(pkt).await.is_err() { break },
                        _ => break,
                    },
                }
            }
        })
    })
}

/// A 1000-byte IPv4 packet; the exit here never looks inside.
fn packet() -> Vec<u8> {
    let mut p = vec![0u8; 1000];
    p[0] = 0x45;
    p[9] = 17;
    p
}

fn total(h: &TrafficHistory) -> u64 {
    h.per_second(HISTORY_SECONDS).iter().sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_ends_count_the_tunnels_traffic() {
    let sock = TokioUdp::bind("127.0.0.1:0").await.unwrap();
    let relay = sock.local_addr().unwrap();
    tokio::spawn(relay::serve(sock, relay::State::default()));

    let share_traffic = TrafficHistory::new();
    let client_traffic = TrafficHistory::new();
    let device = DeviceIdentity::generate();
    let sh = Share::open(&device, vec![RelayEndpoint::new("127.0.0.1", relay.port())]).unwrap();
    let session = share(
        device,
        sh,
        Config {
            exit_mode: ExitMode::Custom(echoing_exit()),
            enable_direct_upgrade: false,
            dns_forwarder: None,
            traffic: Some(share_traffic.clone()),
            ..Config::default()
        },
    )
    .await
    .unwrap();
    let client = connect(
        session.url.clone(),
        &Config {
            enable_direct_upgrade: false,
            traffic: Some(client_traffic.clone()),
            ..Config::default()
        },
    )
    .await
    .unwrap();

    const PACKETS: u64 = 40;
    let (mut sink, mut stream) = client.transport.split();
    for _ in 0..PACKETS {
        sink.send(packet()).await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        for _ in 0..PACKETS {
            let pkt = stream.next().await.unwrap().unwrap();
            assert_eq!(pkt.len(), 1000);
        }
    })
    .await
    .expect("the echoes did not come back");

    // A second reads once it is over.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let both_ways = 2 * PACKETS * 1000;
    for (whose, h) in [("client", &client_traffic), ("share", &share_traffic)] {
        let counted = total(h);
        // A probe the other end sends through the tunnel is a packet here
        // like any other, but a few of them could not reach a kilobyte.
        assert!(
            (both_ways..both_ways + 1_000).contains(&counted),
            "{whose} counted {counted} bytes, {both_ways} went through"
        );
        // 80 kB in a second or two, against the scale's floor of 256 kB/s:
        // a bar of 60% at least.
        let bars = h.activity(10);
        assert!(bars.iter().any(|&b| b >= 2), "{whose}: {bars:?}");
    }

    client.cancel.cancel();
    session.stop().await;
}
