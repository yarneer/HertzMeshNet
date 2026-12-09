//! 对称 NAT（端点相关映射）的端口预测。
//!
//! 本机对两个 STUN 目标得到同一公网 IP 下不同的映射端口，说明 NAT 为每个
//! 目的地单独分配端口，STUN 学到的端口只对 STUN 服务器有效、对 peer 无效。
//! 顺序分配的对称 NAT 下，对 peer 新分配的端口落在已知最大端口之后的
//! 一小段内，朝这段端口一并发打洞包就有机会命中。随机分配的 NAT 做不到
//! 这一点（需要生日攻击式的多 socket 探测，不在本模块范围）。

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

/// 已知最大映射端口之后预测多少个端口。
pub const PREDICT_WINDOW: u16 = 32;
/// 两个已知映射端口相差超过它，视为随机分配：预测没有意义，不发探测。
pub const MAX_PORT_STRIDE: u16 = 64;

/// 候选里同一公网 IPv4 下出现多个不同端口时，返回应额外探测的预测地址
/// （不含候选里已有的地址）。
pub fn predicted_ports(candidates: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut by_ip: BTreeMap<IpAddr, Vec<u16>> = BTreeMap::new();
    for addr in candidates {
        if let IpAddr::V4(v4) = addr.ip().to_canonical() {
            by_ip.entry(IpAddr::V4(v4)).or_default().push(addr.port());
        }
    }
    let mut out = Vec::new();
    for (ip, mut ports) in by_ip {
        ports.sort_unstable();
        ports.dedup();
        let (Some(&lo), Some(&hi)) = (ports.first(), ports.last()) else {
            continue;
        };
        let stride = hi - lo;
        if ports.len() < 2 || stride > MAX_PORT_STRIDE {
            continue;
        }
        for port in (hi.saturating_add(1))..=hi.saturating_add(PREDICT_WINDOW) {
            if !ports.contains(&port) {
                out.push(SocketAddr::new(ip, port));
            }
        }
    }
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn adjacent_ports_on_one_ip_predict_the_window_after_the_max() {
        let predicted = predicted_ports(&addrs(&["203.0.113.9:40001", "203.0.113.9:40002"]));
        assert_eq!(predicted.len(), usize::from(PREDICT_WINDOW));
        assert_eq!(predicted[0], "203.0.113.9:40003".parse().unwrap());
        assert_eq!(
            *predicted.last().unwrap(),
            "203.0.113.9:40034".parse().unwrap()
        );
    }

    #[test]
    fn single_mapping_or_identical_ports_predict_nothing() {
        assert!(predicted_ports(&addrs(&["203.0.113.9:40001"])).is_empty());
        assert!(predicted_ports(&addrs(&["203.0.113.9:40001", "203.0.113.9:40001"])).is_empty());
    }

    #[test]
    fn random_looking_ports_are_not_guessed() {
        assert!(predicted_ports(&addrs(&["203.0.113.9:40001", "203.0.113.9:52000"])).is_empty());
    }

    #[test]
    fn different_ips_are_not_mixed_and_v6_is_ignored() {
        assert!(
            predicted_ports(&addrs(&[
                "203.0.113.9:40001",
                "198.51.100.7:40002",
                "[2001:db8::1]:40001",
                "[2001:db8::1]:40002",
            ]))
            .is_empty()
        );
    }

    #[test]
    fn prediction_stops_at_the_port_ceiling() {
        let predicted = predicted_ports(&addrs(&["203.0.113.9:65530", "203.0.113.9:65533"]));
        assert_eq!(predicted.len(), 2);
        assert_eq!(
            *predicted.last().unwrap(),
            "203.0.113.9:65535".parse().unwrap()
        );
    }

    #[test]
    fn existing_candidates_are_not_repeated() {
        let predicted = predicted_ports(&addrs(&[
            "203.0.113.9:40001",
            "203.0.113.9:40003",
            "203.0.113.9:40004",
        ]));
        assert!(!predicted.contains(&"203.0.113.9:40004".parse().unwrap()));
        assert_eq!(predicted[0], "203.0.113.9:40005".parse().unwrap());
    }
}
