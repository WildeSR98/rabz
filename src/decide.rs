//! Решение по пакету: имя хоста и адрес назначения против листов.
//!
//! Решение зависит только от содержимого пакета, поэтому вынесено из цикла
//! воркера: его можно проверить и замерить без драйвера.

use std::net::IpAddr;

use crate::cache::VerdictCache;
use crate::lists::Lists;
use crate::packet::{L4, Packet, quic, tls};

/// Что сделать с пакетом.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Вернуть в ядро без изменений.
    Pass,
    /// Применить воздействие. `quic` — это датаграмма QUIC Initial, а не TCP-сегмент.
    Desync { quic: bool },
}

impl Action {
    /// Ничего не менять.
    pub const PASS: Self = Self::Pass;
}

/// Решает по пакету, сверяясь с листами; вердикты запоминает в локальном кэше.
pub struct Decider<'a> {
    lists: &'a Lists,
    tcp_ipset: bool,
    udp_ipset: bool,
    pub cache: VerdictCache,
}

impl<'a> Decider<'a> {
    /// `tcp_ipset` и `udp_ipset` включают сверку TCP- и UDP-пакетов с ипсетом.
    pub fn new(lists: &'a Lists, tcp_ipset: bool, udp_ipset: bool, cache_bits: u8) -> Self {
        Self {
            lists,
            tcp_ipset,
            udp_ipset,
            cache: VerdictCache::new(cache_bits),
        }
    }

    /// Решает по содержимому пакета; `impostor` — пакет внедрён другой программой.
    pub fn decide(&mut self, pkt: &Packet<'_>, impostor: bool) -> Action {
        // Чужой фейк не трогаем: иначе цепочка подделок может замкнуться.
        if impostor {
            return Action::PASS;
        }
        match pkt.l4 {
            L4::Tcp(_) => {
                // Имя хоста ищем только в начале нагрузки: там лежит ClientHello.
                let Some(sni) = tls::client_hello_sni(pkt.payload()) else {
                    return Action::PASS;
                };
                let by_host = self.host_verdict(sni);
                let by_ip = !by_host && self.tcp_ipset && self.ip_verdict(pkt.dst);
                if by_host || by_ip {
                    Action::Desync { quic: false }
                } else {
                    Action::PASS
                }
            }
            L4::Udp => {
                // Имя хоста в QUIC зашифровано; датаграмма подходит только по адресу.
                let hit =
                    self.udp_ipset && quic::is_initial(pkt.payload()) && self.ip_verdict(pkt.dst);
                if hit {
                    Action::Desync { quic: true }
                } else {
                    Action::PASS
                }
            }
            L4::Other => Action::PASS,
        }
    }

    fn ip_verdict(&mut self, ip: IpAddr) -> bool {
        self.cache.ip(ip, || self.lists.ipset.contains(ip))
    }

    fn host_verdict(&mut self, sni: &[u8]) -> bool {
        // Имя приводим к нижнему регистру прямо на стеке.
        let mut lower = [0u8; crate::lists::hostlist::HOST_MAX];
        if sni.len() > lower.len() {
            return false;
        }
        lower[..sni.len()].copy_from_slice(sni);
        lower[..sni.len()].make_ascii_lowercase();
        let name = &lower[..sni.len()];
        self.cache.name(name, || self.lists.hostlist.contains(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::{HostList, IpSet};
    use crate::testutil;

    fn lists(hosts: &str, ips: &str) -> Lists {
        Lists::new(HostList::from_text(hosts), IpSet::from_text(ips))
    }

    #[test]
    fn client_hello_for_listed_host_is_desynced() {
        let lists = lists("example.com\n", "");
        let mut decider = Decider::new(&lists, false, false, 8);
        let hello = testutil::client_hello("www.Example.com", 0);
        let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 7, true, &hello);
        let pkt = Packet::parse(&bytes).unwrap();
        assert_eq!(decider.decide(&pkt, false), Action::Desync { quic: false });
        // Второй раз то же имя берётся из кэша.
        assert_eq!(decider.decide(&pkt, false), Action::Desync { quic: false });
        assert_eq!(decider.cache.hits_misses(), (1, 1));
    }

    #[test]
    fn unlisted_host_and_plain_data_pass() {
        let lists = lists("example.com\n", "");
        let mut decider = Decider::new(&lists, false, false, 8);
        let other = testutil::client_hello("other.net", 0);
        let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 7, true, &other);
        assert_eq!(
            decider.decide(&Packet::parse(&bytes).unwrap(), false),
            Action::PASS
        );

        // Сегмент с данными приложения записи рукопожатия не несёт.
        let data = vec![0x17, 0x03, 0x03, 0x00, 0x10, 0xAA, 0xBB];
        let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 99, true, &data);
        assert_eq!(
            decider.decide(&Packet::parse(&bytes).unwrap(), false),
            Action::PASS
        );
    }

    #[test]
    fn impostor_is_never_touched() {
        let lists = lists("example.com\n", "");
        let mut decider = Decider::new(&lists, false, true, 8);
        let hello = testutil::client_hello("example.com", 0);
        let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 7, true, &hello);
        assert_eq!(
            decider.decide(&Packet::parse(&bytes).unwrap(), true),
            Action::PASS
        );
    }

    #[test]
    fn tcp_ipset_applies_only_when_enabled() {
        let lists = lists("", "1.2.3.0/24\n");
        let hello = testutil::client_hello("unlisted.net", 0);
        let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 7, true, &hello);
        let pkt = Packet::parse(&bytes).unwrap();
        assert_eq!(
            Decider::new(&lists, false, false, 8).decide(&pkt, false),
            Action::PASS
        );
        assert_eq!(
            Decider::new(&lists, true, false, 8).decide(&pkt, false),
            Action::Desync { quic: false }
        );
    }

    #[test]
    fn quic_initial_to_listed_address_is_desynced() {
        let lists = lists("", "1.2.3.0/24\n");
        let mut decider = Decider::new(&lists, false, true, 8);
        let mut datagram = vec![0xC0, 0, 0, 0, 1];
        datagram.extend_from_slice(&[0x11; 40]);
        let bytes = testutil::udp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &datagram);
        let pkt = Packet::parse(&bytes).unwrap();
        assert_eq!(pkt.l4, L4::Udp);
        assert_eq!(decider.decide(&pkt, false), Action::Desync { quic: true });

        // Не Initial — пропускаем, даже если адрес в списке.
        let mut short = vec![0x40];
        short.extend_from_slice(&[0x22; 30]);
        let bytes = testutil::udp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &short);
        assert_eq!(
            decider.decide(&Packet::parse(&bytes).unwrap(), false),
            Action::PASS
        );

        // Initial, но адрес вне списка.
        let bytes = testutil::udp_ipv4([10, 0, 0, 2], [9, 9, 9, 9], 5000, 443, &datagram);
        assert_eq!(
            decider.decide(&Packet::parse(&bytes).unwrap(), false),
            Action::PASS
        );
    }

    #[test]
    fn udp_ipset_can_be_disabled() {
        let lists = lists("", "1.2.3.0/24\n");
        let mut decider = Decider::new(&lists, false, false, 8);
        let mut datagram = vec![0xC0, 0, 0, 0, 1];
        datagram.extend_from_slice(&[0x11; 40]);
        let bytes = testutil::udp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &datagram);
        assert_eq!(
            decider.decide(&Packet::parse(&bytes).unwrap(), false),
            Action::PASS
        );
    }
}
