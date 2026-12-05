//! Шардирование: каждый воркер открывает свой хендл WinDivert со своим фильтром,
//! и ядро само раскладывает пакеты по очередям воркеров — без общих очередей
//! и пересылок между потоками.
//!
//! # Почему адрес назначения
//!
//! Язык фильтров WinDivert умеет только сравнения (`==`, `!=`, `<`, `<=`, `>`, `>=`)
//! — в нём нет ни остатка от деления, ни поразрядных операций, так что «чётность
//! `tcp.SrcPort`» в фильтр не записать. Зато диапазоны адресов записываются
//! напрямую. Шард выбирается по адресу удалённой стороны — назначения для
//! исходящих пакетов и отправителя для входящих, — и это даёт два свойства:
//!
//! * все пакеты потока в обе стороны попадают в один шард;
//! * повторные соединения к тому же ресурсу обрабатывает тот же воркер, поэтому
//!   его таблица потоков попадает в свои записи, а не начинает с нуля.
//!
//! Диапазоны IPv4 делят адресное пространство на равные части. Диапазоны IPv6
//! делят `2000::/3` — туда попадает практически весь глобальный unicast; прочие
//! адреса уходят в шард 0.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::config::{Capture, Config, PortRange};

/// План шардирования: число шардов и общие части их фильтров.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardPlan {
    count: usize,
    /// Условия для исходящих пакетов: локальные адреса, протоколы и порты.
    outbound: String,
    /// Условия для входящих пакетов — детектора и правок окна; `None` —
    /// входящие не нужны.
    inbound: Option<String>,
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
            outbound: outbound_clause(&cfg.capture, cfg.lan),
            inbound: (cfg.capture.inbound || cfg.capture.synack)
                .then(|| inbound_clause(&cfg.capture, cfg.lan)),
        }
    }

    /// Число шардов — оно же число воркеров.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Фильтр WinDivert для шарда: общие условия и его диапазон адресов.
    ///
    /// Фильтры шардов не пересекаются, поэтому хендлы могут разделять один
    /// приоритет: ядро отдаёт пакет ровно одному из них.
    pub fn filter(&self, shard: usize) -> String {
        assert!(shard < self.count, "шард {shard} вне плана");
        let (dst, src) = if self.count == 1 {
            (None, None)
        } else {
            let (lo4, hi4) = self.ipv4_range(shard);
            let (lo6, hi6) = self.ipv6_range(shard);
            let mut dst = format!(
                "(ip.DstAddr >= {lo4} and ip.DstAddr <= {hi4}) or (ipv6.DstAddr >= {lo6} and ipv6.DstAddr <= {hi6})"
            );
            let mut src = format!(
                "(ip.SrcAddr >= {lo4} and ip.SrcAddr <= {hi4}) or (ipv6.SrcAddr >= {lo6} and ipv6.SrcAddr <= {hi6})"
            );
            // Адреса вне глобального unicast уходят в шард 0.
            if shard == 0 {
                let outside = " or (ipv6.DstAddr < 2000:: or ipv6.DstAddr >= 4000::)";
                dst.push_str(outside);
                src.push_str(" or (ipv6.SrcAddr < 2000:: or ipv6.SrcAddr >= 4000::)");
            }
            (Some(dst), Some(src))
        };
        let mut directions = vec![format!(
            "(outbound{} and {})",
            dst.map_or(String::new(), |range| format!(" and ({range})")),
            self.outbound
        )];
        if let Some(inbound) = &self.inbound {
            directions.push(format!(
                "(inbound{} and {inbound})",
                src.map_or(String::new(), |range| format!(" and ({range})"))
            ));
        }
        // Петлевые и чужие пакеты отсеиваются здесь же.
        format!("!impostor and !loopback and {}", directions.join(" or "))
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

use crate::config::MAX_SHARDS;

/// Условия исходящих пакетов.
fn outbound_clause(capture: &Capture, lan: bool) -> String {
    let mut kinds = Vec::with_capacity(2);
    if !capture.tcp.is_empty() {
        let mut tcp = String::from("tcp and ");
        // Правкам окна нужны пустые ACK и FIN — тогда перехватывается всё. Иначе
        // SYN нужен, чтобы счётчик пакетов потока начинался с единицы, а пустые
        // ACK не нужны.
        if !capture.empty {
            tcp.push('(');
            if capture.syn {
                tcp.push_str("tcp.Syn or ");
            }
            tcp.push_str("tcp.PayloadLength > 0) and ");
        }
        tcp.push_str(&ports_clause("tcp.DstPort", &capture.tcp));
        kinds.push(format!("({tcp})"));
    }
    if !capture.udp.is_empty() {
        kinds.push(format!(
            "(udp and {})",
            ports_clause("udp.DstPort", &capture.udp)
        ));
    }
    if lan {
        format!("({})", kinds.join(" or "))
    } else {
        format!(
            "({}) and {}",
            kinds.join(" or "),
            not_lan("ip.DstAddr", "ipv6.DstAddr")
        )
    }
}

/// Условия входящих пакетов: SYN-ACK для правок окна, RST и ответы HTTP с
/// редиректом для детектора.
fn inbound_clause(capture: &Capture, lan: bool) -> String {
    // Признак ответа «HTTP/1.x 30x» в начале нагрузки — как в zapret: отбирает
    // 302 и 307 ещё в ядре, чтобы не тащить в программу все ответы.
    const REDIRECT: &str = "tcp.PayloadLength>=12 and tcp.Payload32[0]==0x48545450 and tcp.Payload16[2]==0x2F31 and tcp.Payload[6]==0x2E and tcp.Payload16[4]==0x2033 and tcp.Payload[10]==0x30 and (tcp.Payload[11]==0x32 or tcp.Payload[11]==0x37)";
    let ports = if capture.tcp.is_empty() {
        // Входящего TCP-трафика без TCP-профилей не ждёт никто.
        return "false".to_owned();
    } else {
        format!(" and {}", ports_clause("tcp.SrcPort", &capture.tcp))
    };
    let mut tests: Vec<String> = Vec::new();
    if capture.synack {
        // Рукопожатие сервера и его сбросы соединения.
        tests.push("tcp.Syn".to_owned());
    }
    if capture.synack || capture.inbound {
        tests.push("tcp.Rst".to_owned());
    }
    if capture.inbound {
        tests.push(format!("({REDIRECT})"));
    }
    let lan = if lan {
        String::new()
    } else {
        format!(" and {}", not_lan("ip.SrcAddr", "ipv6.SrcAddr"))
    };
    format!("tcp{lan} and ({}){ports}", tests.join(" or "))
}

/// Адрес не локальный: не петлевой, не приватный, не link-local.
fn not_lan(v4: &str, v6: &str) -> String {
    let ranges_v4: [(&str, &str); 5] = [
        ("10.0.0.0", "10.255.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.168.0.0", "192.168.255.255"),
    ];
    let local: Vec<String> = ranges_v4
        .iter()
        .map(|(lo, hi)| format!("({v4} < {lo} or {v4} > {hi})"))
        .collect();
    // Верхняя граница link-local: febf и ещё семь групп по ffff.
    let last = "ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    let local6 =
        format!("(({v6} > ::1 and {v6} < fc00::) or ({v6} > febf:{last} and {v6} < ff00::))");
    format!("(({}) or {local6})", local.join(" and "))
}

/// Условие по портам назначения или источника.
fn ports_clause(field: &str, ports: &[PortRange]) -> String {
    let tests: Vec<String> = ports
        .iter()
        .map(|range| {
            if range.first == range.last {
                format!("{field} == {}", range.first)
            } else {
                format!("({field} >= {} and {field} <= {})", range.first, range.last)
            }
        })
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
            capture: Capture {
                tcp: vec![PortRange::single(443)],
                udp: vec![PortRange::single(443)],
                ..Capture::default()
            },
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
    fn single_shard_has_no_address_clause() {
        let filter = plan_for(1).filter(0);
        assert!(!filter.contains("DstAddr >="));
        assert!(
            filter.starts_with("!impostor and !loopback and (outbound and "),
            "{filter}"
        );
        assert!(filter.contains("tcp.PayloadLength > 0"));
        assert!(filter.contains("tcp.DstPort == 443"));
        assert!(filter.contains("udp.DstPort == 443"));
        // Без SYN и без входящих пакетов.
        assert!(!filter.contains("tcp.Syn"));
        assert!(!filter.contains("inbound"));
        // Локальные адреса не перехватываются.
        assert!(filter.contains("ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255"));
    }

    #[test]
    fn ranges_tile_the_address_space() {
        let plan = plan_for(3);
        assert_eq!(
            plan.ipv4_range(0),
            ("0.0.0.0".parse().unwrap(), "85.85.85.84".parse().unwrap())
        );
        assert_eq!(
            plan.ipv4_range(1),
            (
                "85.85.85.85".parse().unwrap(),
                "170.170.170.169".parse().unwrap()
            )
        );
        assert_eq!(
            plan.ipv4_range(2),
            (
                "170.170.170.170".parse().unwrap(),
                "255.255.255.255".parse().unwrap()
            )
        );
        assert_eq!(
            plan.ipv6_range(0).0,
            Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            plan.ipv6_range(2).1,
            Ipv6Addr::new(
                0x3fff,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX,
                u16::MAX
            )
        );
        // Каждый шард выбирается и по назначению, и по отправителю входящего пакета.
        let filter = plan.filter(1);
        assert!(filter.contains("ip.DstAddr >= 85.85.85.85 and ip.DstAddr <= 170.170.170.169"));
        // Вне глобального unicast — шард 0.
        assert!(plan.filter(0).contains("ipv6.DstAddr < 2000::"));
        assert!(!plan.filter(2).contains("ipv6.DstAddr < 2000::"));
    }

    #[test]
    fn detector_needs_inbound_rst_and_redirects() {
        let plan = ShardPlan::for_config(&Config {
            capture: Capture {
                tcp: vec![
                    PortRange::single(80),
                    PortRange::single(443),
                    PortRange {
                        first: 1024,
                        last: 65535,
                    },
                ],
                udp: Vec::new(),
                syn: true,
                inbound: true,
                ..Capture::default()
            },
            ..Config::default()
        });
        let filter = plan.filter(0);
        assert!(filter.contains("(inbound"));
        assert!(filter.contains("tcp.Rst"));
        assert!(filter.contains("tcp.Payload32[0]==0x48545450"));
        assert!(filter.contains("tcp.SrcPort == 80"));
        assert!(filter.contains("tcp.SrcPort >= 1024 and tcp.SrcPort <= 65535"));
        assert!(filter.contains("tcp.Syn or tcp.PayloadLength > 0"));
        assert!(!filter.contains("udp"));
        assert!(filter.contains("ip.SrcAddr < 10.0.0.0"));
    }

    #[test]
    fn window_edits_capture_empty_packets_and_the_handshake() {
        // Правки окна: все исходящие пакеты TCP, включая пустые, — и SYN-ACK сервера.
        let capture = Capture {
            tcp: vec![PortRange::single(443)],
            udp: vec![PortRange::single(443)],
            empty: true,
            synack: true,
            ..Capture::default()
        };
        let plan = ShardPlan::for_config(&Config {
            capture: capture.clone(),
            ..Config::default()
        });
        // Все исходящие пакеты TCP на 443 — без условия на нагрузку и SYN.
        assert!(
            plan.outbound
                .starts_with("((tcp and tcp.DstPort == 443) or (udp and udp.DstPort == 443))")
        );
        assert!(!plan.outbound.contains("PayloadLength"));
        let inbound = inbound_clause(&capture, false);
        assert!(inbound.starts_with("tcp and "), "{inbound}");
        assert!(
            inbound.contains(" and (tcp.Syn or tcp.Rst) and "),
            "{inbound}"
        );
        assert!(inbound.ends_with(" and tcp.SrcPort == 443"), "{inbound}");
        assert!(inbound.contains("ip.SrcAddr < 10.0.0.0"));
        assert!(
            !inbound.contains("0x48545450"),
            "без автолиста ответы HTTP не нужны"
        );
        // Фильтр шарда собирает оба направления.
        let filter = plan.filter(0);
        assert!(filter.contains("(outbound and ") && filter.contains(" or (inbound and "));
        assert!(!filter.contains("PayloadLength"));
    }

    #[test]
    fn lan_can_be_captured() {
        let filter = ShardPlan::for_config(&Config {
            lan: true,
            capture: Capture {
                tcp: vec![PortRange {
                    first: 0,
                    last: u16::MAX,
                }],
                ..Capture::default()
            },
            ..Config::default()
        })
        .filter(0);
        assert!(!filter.contains("192.168"));
        assert!(filter.contains("tcp.DstPort >= 0 and tcp.DstPort <= 65535"));
    }
}
