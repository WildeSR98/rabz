//! Разбор пакетов без копирования: только смещения и срезы исходного буфера.
//!
//! Границы проверяются при каждом чтении: усечённый или повреждённый пакет
//! даёт `None`, а не панику.

pub mod checksum;
pub mod http;
pub mod l7;
pub mod quic;
pub mod tls;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// Флаг PSH в байте флагов TCP.
pub const TCP_PSH: u8 = 0x08;

/// Общая длина дейтаграммы по заголовку IPv4 или IPv6.
///
/// Драйвер WinDivert отдаёт только пакеты, у которых эта длина совпадает с
/// длиной данных, и по ней же режет пачку при отправке.
pub fn ip_total_len(buf: &[u8]) -> Option<usize> {
    match buf.first()? >> 4 {
        4 => Some(u16_at(buf, 2)? as usize),
        6 => Some(40 + u16_at(buf, 4)? as usize),
        _ => None,
    }
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

/// Разобранный пакет: срез буфера и смещения заголовков.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Весь пакет: от начала IP-заголовка до последнего байта нагрузки.
    pub buf: &'a [u8],
    /// Смещение заголовка TCP или UDP — за опциями IPv4 и расширениями IPv6.
    pub transport: usize,
    /// Смещение полезной нагрузки; для пакетов без неё равно длине пакета.
    pub payload: usize,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub l4: L4,
}

/// Транспортный заголовок пакета.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L4 {
    Tcp(Tcp),
    Udp,
    /// Не TCP и не UDP, либо фрагмент дейтаграммы.
    Other,
}

/// Поля TCP-заголовка, нужные для воздействий.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp {
    pub seq: u32,
    pub ack: u32,
    /// Байт флагов целиком.
    pub flags: u8,
    /// Окно отправителя — как в пакете, без учёта множителя.
    pub window: u16,
    /// Длина TCP-заголовка с опциями.
    pub header_len: u8,
}

/// Разбирает пакет, лежащий в начале `buf`; лишние байты за его пределами игнорируются.
pub fn parse(buf: &[u8]) -> Option<Packet<'_>> {
    let buf = buf.get(..ip_total_len(buf)?)?;
    match buf.first()? >> 4 {
        4 => parse_ipv4(buf),
        6 => parse_ipv6(buf),
        _ => None,
    }
}

fn parse_ipv4(buf: &[u8]) -> Option<Packet<'_>> {
    let header_len = (buf[0] & 0x0F) as usize * 4;
    if header_len < 20 || header_len > buf.len() {
        return None;
    }
    let src = Ipv4Addr::from(u32_at(buf, 12)?).into();
    let dst = Ipv4Addr::from(u32_at(buf, 16)?).into();
    // Бит MF или ненулевое смещение: перед нами фрагмент, нагрузка в нём неполная.
    let fragment = u16_at(buf, 6)? & 0x3FFF != 0;
    let (l4, transport, payload) = if fragment {
        (L4::Other, buf.len(), buf.len())
    } else {
        parse_transport(buf, header_len, buf[9])
    };
    Some(Packet {
        buf,
        transport,
        payload,
        src,
        dst,
        l4,
    })
}

fn parse_ipv6(buf: &[u8]) -> Option<Packet<'_>> {
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(buf.get(8..24)?).ok()?).into();
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(buf.get(24..40)?).ok()?).into();
    let mut next = buf[6];
    let mut at = 40;
    // Расширения до транспортного заголовка.
    while matches!(next, 0 | 43 | 44 | 51 | 60) {
        let fragment = next == 44 && u16_at(buf, at + 2)? & 0xFFF9 != 0;
        if fragment {
            return Some(Packet {
                buf,
                transport: buf.len(),
                payload: buf.len(),
                src,
                dst,
                l4: L4::Other,
            });
        }
        let len = match next {
            // Hop-by-Hop, Routing, Destination Options: длина в октетах по 8 байт.
            0 | 43 | 60 => (buf[at + 1] as usize + 1) * 8,
            // Authentication Header: длина в словах по 4 байта, сам заголовок длиннее на 8 байт.
            51 => (buf[at + 1] as usize + 2) * 4,
            _ => 8,
        };
        // Следующий протокол указан в начале самого расширения.
        next = buf[at];
        at = at.checked_add(len)?;
    }
    let (l4, transport, payload) = parse_transport(buf, at, next);
    Some(Packet {
        buf,
        transport,
        payload,
        src,
        dst,
        l4,
    })
}

fn parse_transport(buf: &[u8], at: usize, protocol: u8) -> (L4, usize, usize) {
    let none = (L4::Other, at, buf.len());
    match protocol {
        PROTO_TCP => match tcp_header(buf, at) {
            Some((tcp, end)) => (L4::Tcp(tcp), at, end),
            None => none,
        },
        PROTO_UDP if at + 8 <= buf.len() => (L4::Udp, at, at + 8),
        _ => none,
    }
}

fn tcp_header(buf: &[u8], at: usize) -> Option<(Tcp, usize)> {
    let header_len = (buf.get(at + 12)? >> 4) as usize * 4;
    if !(20..=60).contains(&header_len) {
        return None;
    }
    let end = at.checked_add(header_len)?;
    if end > buf.len() {
        return None;
    }
    Some((
        Tcp {
            seq: u32_at(buf, at + 4)?,
            ack: u32_at(buf, at + 8)?,
            flags: buf[at + 13],
            window: u16_at(buf, at + 14)?,
            header_len: header_len as u8,
        },
        end,
    ))
}

impl<'a> Packet<'a> {
    /// Разбирает пакет в начале `buf`; лишние байты за его пределами игнорируются.
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        parse(buf)
    }

    /// Полезная нагрузка сегмента — после всех заголовков.
    pub fn payload(&self) -> &'a [u8] {
        &self.buf[self.payload..]
    }

    /// Поля TCP-заголовка, если пакет несёт TCP.
    pub fn tcp(&self) -> Option<Tcp> {
        match self.l4 {
            L4::Tcp(tcp) => Some(tcp),
            _ => None,
        }
    }

    /// Пакет несёт IPv6.
    pub fn is_ipv6(&self) -> bool {
        self.src.is_ipv6()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;

    #[test]
    fn parses_tcp_over_ipv4() {
        let hello = testutil::client_hello("example.com", 0);
        let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 7, true, &hello);
        let pkt = parse(&bytes).expect("пакет разбирается");
        assert_eq!(pkt.src, IpAddr::from([10, 0, 0, 2]));
        assert_eq!(pkt.dst, IpAddr::from([1, 2, 3, 4]));
        assert_eq!(pkt.transport, 20);
        assert_eq!(pkt.payload, 40);
        assert_eq!(pkt.payload(), &hello[..]);
        assert_eq!(pkt.tcp().map(|tcp| tcp.seq), Some(7));
    }

    #[test]
    fn parses_tcp_over_ipv6_with_extension_headers() {
        let hello = testutil::client_hello("example.org", 0);
        let bytes = testutil::tcp_ipv6(&hello);
        let pkt = parse(&bytes).expect("пакет разбирается");
        assert!(pkt.is_ipv6());
        assert_eq!(pkt.payload, 40 + 8 + 20);
        assert_eq!(pkt.payload(), &hello[..]);
    }

    #[test]
    fn total_len_drives_packet_length() {
        let bytes = testutil::udp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &[1, 2, 3]);
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0xFF; 16]);
        assert_eq!(ip_total_len(&padded), Some(bytes.len()));
        assert_eq!(parse(&padded).unwrap().buf.len(), bytes.len());
    }

    #[test]
    fn every_truncation_is_rejected_without_panic() {
        let hello = testutil::client_hello("example.com", 0);
        let samples = [
            testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 7, true, &hello),
            testutil::tcp_ipv6(&hello),
            testutil::udp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &[1, 2, 3]),
        ];
        for bytes in &samples {
            for cut in 0..bytes.len() {
                assert!(parse(&bytes[..cut]).is_none(), "усечение до {cut} принято");
            }
        }
    }

    #[test]
    fn fragment_is_not_tcp_even_with_transport_header() {
        let mut bytes =
            testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51000, 443, 7, true, &[1; 4]);
        // Бит MF в поле флагов/смещения.
        bytes[6] |= 0x20;
        let pkt = parse(&bytes).unwrap();
        assert_eq!(pkt.l4, L4::Other);
    }

    #[test]
    fn ipv6_fragment_header_hides_payload() {
        let hello = testutil::client_hello("example.org", 0);
        let mut bytes = testutil::tcp_ipv6(&hello);
        // Был Hop-by-Hop — становится заголовок фрагмента с битом M; внутри всё ещё TCP.
        bytes[6] = 44;
        bytes[41] = 6;
        bytes[43] |= 0x01;
        let pkt = parse(&bytes).unwrap();
        assert_eq!(pkt.l4, L4::Other);
        assert_eq!(pkt.payload, bytes.len());
    }
}
