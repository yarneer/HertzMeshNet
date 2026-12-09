//! 打洞突发：一轮打洞朝候选连发多个握手包（单包丢失或双方出包时序差一点
//! 就整轮落空），且握手占着槽位（Relay 侧在途）的后续轮次也要继续出包。

use std::net::SocketAddr;
use std::time::Duration;

use hz_core::wire::{PeerSpec, SocketEngine};
use rand_core::OsRng;
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey as NodePublicKey, StaticSecret as NodeStaticSecret};

const MSG_HANDSHAKE_INIT: u8 = 1;

async fn engine_with_peer(target: SocketAddr) -> SocketEngine {
    let engine = SocketEngine::bind_with(NodeStaticSecret::random_from_rng(OsRng), 0, false)
        .await
        .expect("bind loopback engine");
    let peer_secret = NodeStaticSecret::random_from_rng(OsRng);
    engine.reconcile(vec![PeerSpec {
        node_id: "peer".into(),
        node_key_pub: NodePublicKey::from(&peer_secret).to_bytes(),
        endpoints: vec![target],
        dst_addrs: vec!["100.64.0.2".parse().unwrap()],
        use_relay: false,
    }]);
    engine
}

/// 在 window 内尽量多收：返回收到的全部数据报。
async fn drain(sink: &UdpSocket, window: Duration) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + window;
    while let Ok(Ok(len)) = tokio::time::timeout_at(deadline, sink.recv(&mut buf)).await {
        out.push(buf[..len].to_vec());
    }
    out
}

#[tokio::test]
async fn one_punch_round_sends_a_burst_of_handshake_initiations() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let engine = engine_with_peer(sink.local_addr().unwrap()).await;

    engine.send_punch("peer").await;

    let got = drain(&sink, Duration::from_millis(1500)).await;
    assert!(got.len() >= 3, "一轮打洞应连发多包，实际 {}", got.len());
    assert!(got.iter().all(|d| d[0] == MSG_HANDSHAKE_INIT));
}

#[tokio::test]
async fn later_rounds_keep_punching_while_the_handshake_is_in_flight() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let engine = engine_with_peer(sink.local_addr().unwrap()).await;

    engine.send_punch("peer").await;
    let _ = drain(&sink, Duration::from_millis(1200)).await;

    // 第一轮的发起包还占着握手槽位：第二轮不能哑掉，否则 NAT 映射得不到刷新。
    engine.send_punch("peer").await;
    let second = drain(&sink, Duration::from_millis(1200)).await;
    assert!(!second.is_empty(), "握手在途时后续打洞轮次不应静默");
}

#[tokio::test]
async fn symmetric_nat_peer_gets_probes_on_predicted_ports() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hit = sink.local_addr().unwrap();
    // 对端对两个 STUN 目标映射出相邻端口（顺序分配的对称 NAT）：下一个映射
    // 端口落在已知最大端口之后，探测必须覆盖到真实收包端口。
    let engine = SocketEngine::bind_with(NodeStaticSecret::random_from_rng(OsRng), 0, false)
        .await
        .expect("bind loopback engine");
    let peer_secret = NodeStaticSecret::random_from_rng(OsRng);
    engine.reconcile(vec![PeerSpec {
        node_id: "peer".into(),
        node_key_pub: NodePublicKey::from(&peer_secret).to_bytes(),
        endpoints: vec![
            format!("127.0.0.1:{}", hit.port() - 6).parse().unwrap(),
            format!("127.0.0.1:{}", hit.port() - 5).parse().unwrap(),
        ],
        dst_addrs: vec!["100.64.0.2".parse().unwrap()],
        use_relay: false,
    }]);

    engine.send_punch("peer").await;

    let got = drain(&sink, Duration::from_millis(1500)).await;
    assert!(!got.is_empty(), "预测端口 {hit} 应收到打洞包");
    assert!(got.iter().all(|d| d[0] == MSG_HANDSHAKE_INIT));
}
