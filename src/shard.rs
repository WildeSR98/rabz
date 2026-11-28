//! Шардирование: каждый воркер открывает свой хендл WinDivert со своим фильтром,
//! и ядро само раскладывает пакеты по очередям воркеров — без общих очередей
//! и пересылок между потоками.
//!
//! # Почему адрес назначения
//!
//! Язык фильтров WinDivert умеет только сравнения (`==`, `!=`, `<`, `<=`, `>`, `>=`)
//! — в нём нет ни остатка от деления, ни поразрядных операций, так что «чётность
//! `tcp.SrcPort`» в фильтр не записать. Зато диапазоны адресов записываются
//! напрямую. Шард выбирается по адресу назначения, и это даёт два свойства:
//!
//! * все исходящие пакеты потока попадают в один шард;
//! * повторные соединения к тому же ресурсу обрабатывает тот же воркер, поэтому
//!   его локальный кэш вердиктов попадает в записи, а не начинает с нуля.
//!
//! Диапазоны IPv4 делят адресное пространство на равные части. Диапазоны IPv6
//! делят `2000::/3` — туда попадает практически весь глобальный unicast; прочие
//! адреса уходят в шард 0.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::config::{Config, MAX_SHARDS};

/// План шардирования: число шардов и их фильтры.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardPlan {
    count: usize,
    base: String,
}

impl ShardPlan {
    /// Строит план по настройкам. Без указания — по числу логических процессоров,
    /// не больше [`MAX_SHARDS`].
    pub fn for_config(cfg: &Config) -> Self {
        let wanted = cfg
            .shards
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
        Self {
            count: wanted.clamp(1, MAX_SHARDS),
            base: base_filter(cfg),
        }
    }

    /// Число шардов — оно же число воркеров.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Фильтр WinDivert для шарда: общая часть и его диапазон адресов.
    ///
    /// Фильтры шардов не пересекаются, поэтому хендлы могут разделять один
    /// приоритет: ядро отдаёт пакет ровно одному из них.
    pub fn filter(&self, shard: usize) -> String {
        assert!(shard < self.count, "шард {shard} вне плана");
        if self.count == 1 {
            return self.base.clone();
        }
        let (lo4, hi4) = self.ipv4_range(shard);
        let (lo6, hi6) = self.ipv6_range(shard);
        let mut ranges = [
            format!("(ip.DstAddr >= {lo4} and ip.DstAddr <= {hi4})"),
            format!("(ipv6.DstAddr >= {lo6} and ipv6.DstAddr <= {hi6})"),
            String::new(),
        ];
        if shard == 0 {
            ranges[2] = "(ipv6.DstAddr < 2000:: or ipv6.DstAddr >= 4000::)".to_owned();
        }
        let clause = ranges
            .iter()
            .filter(|range| !range.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" or ");
        format!("({}) and ({})", self.base, clause)
    }

    /// Диапазон адресов IPv4 шарда, включительные границы. Деление обычное,
    /// поэтому шардов может быть любое число, а не только степень двойки.
    pub fn ipv4_range(&self, shard: usize) -> (Ipv4Addr, Ipv4Addr) {
        let parts = self.count as u64;
        let lo = ((shard as u64) << 32) / parts;
        let hi = (((shard as u64 + 1) << 32) / parts) - 1;
        (Ipv4Addr::from(lo as u32), Ipv4Addr::from(hi as u32))
    }

    /// Диапазон адресов IPv6 шарда, включительные границы: старшие 16 бит задают
    /// диапазон, младшие разняты до предела.
    pub fn ipv6_range(&self, shard: usize) -> (Ipv6Addr, Ipv6Addr) {
        // В `2000::/3` старших 16 бит пробегают 8192 значений — их и делим.
        let parts = self.count as u32;
        let lo = 0x2000 + (shard as u32 * 8192) / parts;
        let hi = 0x2000 + ((shard as u32 + 1) * 8192) / parts - 1;
        (
            Ipv6Addr::new(lo as u16, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(
                hi as u16,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX,
            ),
        )
    }
}

/// Общая часть фильтра: направление и порты, общие для всех шардов.
fn base_filter(cfg: &Config) -> String {
    let mut kinds = Vec::with_capacity(2);
    if !cfg.tcp_ports.is_empty() {
        let mut tcp = String::from("tcp.PayloadLength > 0");
        if cfg.tls_record_only {
            tcp.push_str(" and tcp.Payload[0] == 0x16");
        }
        tcp.push_str(" and ");
        tcp.push_str(&ports_clause("tcp.DstPort", &cfg.tcp_ports));
        kinds.push(format!("({tcp})"));
    }
    if !cfg.udp_ports.is_empty() {
        kinds.push(format!(
            "(udp.PayloadLength > 0 and {})",
            ports_clause("udp.DstPort", &cfg.udp_ports)
        ));
    }
    // Петлевые пакеты WinDivert считает исходящими — их отсеиваем здесь же.
    format!("outbound and !loopback and ({})", kinds.join(" or "))
}

fn ports_clause(field: &str, ports: &[u16]) -> String {
    let tests: Vec<String> = ports
        .iter()
        .map(|port| format!("{field} == {port}"))
        .collect();
    match tests.as_slice() {
        [single] => single.clone(),
        _ => format!("({})", tests.join(" or ")),
    }
}

impl fmt::Display for ShardPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for shard in 0..self.count {
            writeln!(f, "[{shard}] {}", self.filter(shard))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_for(shards: usize) -> ShardPlan {
        ShardPlan::for_config(&Config {
            shards: Some(shards),
            ..Config::default()
        })
    }

    #[test]
    fn shard_count_matches_request_within_bounds() {
        for (wanted, got) in [
            (0, 1),
            (1, 1),
            (3, 3),
            (6, 6),
            (12, 12),
            (24, 24),
            (64, 64),
            (500, 64),
        ] {
            assert_eq!(plan_for(wanted).count(), got, "запрошено {wanted}");
        }
    }

    #[test]
    fn default_plan_follows_logical_processors() {
        let expected = std::thread::available_parallelism().map_or(1, |n| n.get());
        let expected = expected.clamp(1, 64);
        assert_eq!(ShardPlan::for_config(&Config::default()).count(), expected);
    }

    #[test]
    fn ipv4_ranges_partition_the_space() {
        for count in [1usize, 2, 3, 4, 5, 7, 8, 12, 16, 24, 32, 64] {
            let plan = plan_for(count);
            assert_eq!(plan.ipv4_range(0).0, Ipv4Addr::UNSPECIFIED);
            assert_eq!(plan.ipv4_range(count - 1).1, Ipv4Addr::BROADCAST);
            for shard in 0..count - 1 {
                let (lo, hi) = plan.ipv4_range(shard);
                let (next_lo, next_hi) = plan.ipv4_range(shard + 1);
                // Следующий диапазон начинается сразу после предыдущего.
                assert_eq!(u32::from(next_lo), u32::from(hi) + 1, "шардов {count}");
                assert!(lo <= hi && next_lo <= next_hi);
            }
        }
    }

    #[test]
    fn ipv6_ranges_partition_global_unicast() {
        fn as_u128(addr: Ipv6Addr) -> u128 {
            u128::from_be_bytes(addr.octets())
        }
        for count in [1usize, 2, 3, 4, 5, 7, 8, 12, 16, 24, 32, 64] {
            let plan = plan_for(count);
            assert_eq!(
                as_u128(plan.ipv6_range(0).0),
                0x2000u128 << 112,
                "шардов {count}"
            );
            assert_eq!(
                as_u128(plan.ipv6_range(count - 1).1),
                (0x4000u128 << 112) - 1
            );
            for shard in 0..count - 1 {
                let (lo, hi) = plan.ipv6_range(shard);
                let (next_lo, _) = plan.ipv6_range(shard + 1);
                assert_eq!(as_u128(next_lo), as_u128(hi) + 1, "шардов {count}");
                assert!(as_u128(lo) <= as_u128(hi));
            }
        }
    }

    #[test]
    fn single_shard_filter_is_just_the_base() {
        assert_eq!(
            plan_for(1).filter(0),
            "outbound and !loopback and ((tcp.PayloadLength > 0 and tcp.DstPort == 443) \
             or (udp.PayloadLength > 0 and udp.DstPort == 443))"
        );
    }

    #[test]
    fn shard_filters_carry_their_address_ranges() {
        const BASE: &str = "outbound and !loopback and ((tcp.PayloadLength > 0 and tcp.DstPort == 443) \
                            or (udp.PayloadLength > 0 and udp.DstPort == 443))";
        const V6_TOP: &str = ":ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        let plan = plan_for(4);
        assert_eq!(
            plan.filter(0),
            format!(
                "({BASE}) and ((ip.DstAddr >= 0.0.0.0 and ip.DstAddr <= 63.255.255.255) \
                 or (ipv6.DstAddr >= 2000:: and ipv6.DstAddr <= 27ff{V6_TOP}) \
                 or (ipv6.DstAddr < 2000:: or ipv6.DstAddr >= 4000::))"
            )
        );
        assert_eq!(
            plan.filter(3),
            format!(
                "({BASE}) and ((ip.DstAddr >= 192.0.0.0 and ip.DstAddr <= 255.255.255.255) \
                 or (ipv6.DstAddr >= 3800:: and ipv6.DstAddr <= 3fff{V6_TOP}))"
            )
        );
    }

    #[test]
    fn options_reach_the_filter() {
        let cfg = Config {
            tcp_ports: vec![80, 443],
            udp_ports: vec![443, 8443],
            tls_record_only: true,
            ..Config::default()
        };
        let filter = ShardPlan::for_config(&cfg).filter(0);
        assert!(filter.contains("tcp.Payload[0] == 0x16"));
        assert!(filter.contains("(tcp.DstPort == 80 or tcp.DstPort == 443)"));
        assert!(filter.contains("(udp.DstPort == 443 or udp.DstPort == 8443)"));

        let only_tcp = Config {
            udp_ports: vec![],
            ..Config::default()
        };
        let filter = ShardPlan::for_config(&only_tcp).filter(0);
        assert!(filter.contains("tcp.DstPort == 443"));
        assert!(!filter.contains("udp"));
    }
}
