//! Построители пакетов и генераторы данных для тестов и бенчмарков.
//!
//! Доступен только с feature `testutil`.

use std::net::Ipv6Addr;

use crate::packet::{self, L4, checksum};

/// Детерминированный генератор чисел: линейный конгруэнтный метод.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(
            seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(0x1234_5678),
        )
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Случайное число ниже `n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = (self.next_u64() >> 24) as u8;
        }
    }
}

/// TLS-запись с ClientHello для имени `sni`.
///
/// `pad_to` — итоговый размер записи: при необходимости добавляется
/// расширение-заполнитель, как это делают браузеры.
pub fn client_hello(sni: &str, pad_to: usize) -> Vec<u8> {
    let name = sni.as_bytes();
    // server_name: список имён с одной записью host_name.
    let mut server_names = Vec::with_capacity(name.len() + 5);
    server_names.extend_from_slice(&(name.len() as u16 + 3).to_be_bytes());
    server_names.push(0);
    server_names.extend_from_slice(&(name.len() as u16).to_be_bytes());
    server_names.extend_from_slice(name);

    let mut extensions = Vec::new();
    put_extension(&mut extensions, 0, &server_names);
    put_extension(&mut extensions, 10, &[0x00, 0x1d, 0x00, 0x17]); // supported_groups
    put_extension(&mut extensions, 11, &[0x01, 0x00]); // ec_point_formats

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(32);
    body.extend_from_slice(&[0x07; 32]); // legacy_session_id
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // cipher_suites
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods
    // Запись = заголовок записи (5) + заголовок сообщения (4) + тело (2 + расширения).
    // Само расширение-заполнитель занимает ещё 4 байта заголовка.
    let body_fixed = body.len() + 2 + extensions.len();
    const OVERHEAD: usize = 5 + 4 + 4;
    if pad_to >= body_fixed + OVERHEAD {
        let padding = pad_to - body_fixed - OVERHEAD;
        put_extension(&mut extensions, 21, &vec![0u8; padding]);
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn put_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn push_ipv4(pkt: &mut Vec<u8>, src: [u8; 4], dst: [u8; 4], protocol: u8, payload_len: usize) {
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&((20 + payload_len) as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 0x40, protocol]);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
}

fn push_ipv6(pkt: &mut Vec<u8>, src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload_len: usize) {
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&(payload_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[next_header, 0x40]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
}

/// `options` — TCP-опции; их длина должна быть кратна четырём.
fn push_tcp(
    pkt: &mut Vec<u8>,
    sport: u16,
    dport: u16,
    seq: u32,
    psh: bool,
    options: &[u8],
    payload: &[u8],
) {
    assert_eq!(options.len() % 4, 0, "TCP-опции дополняются до слова");
    let offset = ((20 + options.len()) / 4) as u8;
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.extend_from_slice(&[offset << 4, if psh { 0x18 } else { 0x10 }]);
    pkt.extend_from_slice(&[0xF0, 0xF0, 0, 0, 0, 0]);
    pkt.extend_from_slice(options);
    pkt.extend_from_slice(payload);
}

fn push_udp(pkt: &mut Vec<u8>, sport: u16, dport: u16, payload: &[u8]) {
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
}

/// Пересчитывает контрольные суммы готового пакета на месте.
pub fn fix_checksums(pkt: &mut [u8]) {
    // Нужные поля забираем до правки буфера: разбор заимствует его только для чтения.
    let parsed = packet::parse(pkt).expect("корректный пакет");
    let (src, dst, transport, l4) = (parsed.src, parsed.dst, parsed.transport, parsed.l4);
    if !parsed.is_ipv6() {
        let header_len = (pkt[0] & 0x0F) as usize * 4;
        pkt[10..12].fill(0);
        let sum = checksum::ipv4_header(&pkt[..header_len]).expect("заголовок IPv4");
        pkt[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    let at = transport;
    match l4 {
        L4::Tcp(_) => {
            pkt[at + 16..at + 18].fill(0);
            let sum = checksum::tcp(src, dst, &pkt[at..]).expect("одно семейство");
            pkt[at + 16..at + 18].copy_from_slice(&sum.to_be_bytes());
        }
        L4::Udp => {
            pkt[at + 6..at + 8].fill(0);
            let sum = checksum::udp(src, dst, &pkt[at..]).expect("одно семейство");
            pkt[at + 6..at + 8].copy_from_slice(&sum.to_be_bytes());
        }
        L4::Other => {}
    }
}

/// Верны ли в пакете длины и контрольные суммы: пересчёт ничего не меняет.
pub fn checksums_valid(pkt: &[u8]) -> bool {
    let mut recomputed = pkt.to_vec();
    fix_checksums(&mut recomputed);
    recomputed == pkt
}

/// Пакет IPv4 + TCP с верными длинами и суммами.
pub fn tcp_ipv4(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    psh: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(40 + payload.len());
    push_ipv4(&mut pkt, src, dst, packet::PROTO_TCP, 20 + payload.len());
    push_tcp(&mut pkt, sport, dport, seq, psh, &[], payload);
    fix_checksums(&mut pkt);
    pkt
}

/// Пакет IPv4 + TCP с опцией Timestamps (`NOP, NOP, Timestamps`).
///
/// Так выглядит сегмент, когда на клиенте включены TCP-таймштампы.
#[allow(clippy::too_many_arguments)]
pub fn tcp_ipv4_with_timestamp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    tsval: u32,
    tsecr: u32,
    psh: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(52 + payload.len());
    push_ipv4(&mut pkt, src, dst, packet::PROTO_TCP, 32 + payload.len());
    let mut options = vec![1, 1, 8, 10];
    options.extend_from_slice(&tsval.to_be_bytes());
    options.extend_from_slice(&tsecr.to_be_bytes());
    push_tcp(&mut pkt, sport, dport, seq, psh, &options, payload);
    fix_checksums(&mut pkt);
    pkt
}

/// Пакет IPv6 + Hop-by-Hop + TCP с верными длинами и суммами.
pub fn tcp_ipv6(payload: &[u8]) -> Vec<u8> {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 3);
    let mut pkt = Vec::with_capacity(68 + payload.len());
    push_ipv6(&mut pkt, src, dst, 0, 8 + 20 + payload.len());
    // Hop-by-Hop из 8 байт: следующий заголовок TCP, опция PadN на 4 байта.
    pkt.extend_from_slice(&[packet::PROTO_TCP, 0, 1, 4, 0, 0, 0, 0]);
    push_tcp(&mut pkt, 51_000, 443, 7, true, &[], payload);
    fix_checksums(&mut pkt);
    pkt
}

/// Пакет IPv4 + UDP с верными длинами и суммами.
pub fn udp_ipv4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(28 + payload.len());
    push_ipv4(&mut pkt, src, dst, packet::PROTO_UDP, 8 + payload.len());
    push_udp(&mut pkt, sport, dport, payload);
    fix_checksums(&mut pkt);
    pkt
}

/// Пакет IPv6 + UDP с верными длинами и суммами.
pub fn udp_ipv6(payload: &[u8]) -> Vec<u8> {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 3);
    let mut pkt = Vec::with_capacity(48 + payload.len());
    push_ipv6(&mut pkt, src, dst, packet::PROTO_UDP, 8 + payload.len());
    push_udp(&mut pkt, 50_000, 443, payload);
    fix_checksums(&mut pkt);
    pkt
}

/// Генерирует `n` разных доменных имён правдоподобной длины.
pub fn domains(n: usize, seed: u64) -> Vec<String> {
    const TLD: [&str; 6] = ["com", "net", "org", "ru", "io", "dev"];
    (0..n)
        .map(|i| {
            let mut rng = Rng::new(seed ^ (i as u64).wrapping_mul(0x9E37_79B9));
            format!(
                "srv{i}.node{}.example{}.{}",
                rng.below(1000),
                i % 50_000,
                TLD[rng.below(TLD.len() as u64) as usize]
            )
        })
        .collect()
}

/// Генерирует `n` случайных подсетей `/24` в виде текста ипсета.
pub fn cidrs_v4(n: usize, seed: u64) -> String {
    let mut rng = Rng::new(seed);
    let mut text = String::with_capacity(n * 20);
    for i in 0..n {
        // Младший байт сети обнуляется: адрес — начало подсети /24.
        let net = rng.next_u32() & !0xFF;
        if i != 0 {
            text.push('\n');
        }
        text.push_str(&format!(
            "{}.{}.{}.0/24",
            net >> 24,
            (net >> 16) & 0xFF,
            (net >> 8) & 0xFF
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_packets_have_valid_checksums() {
        let hello = client_hello("www.example.com", 0);
        assert!(checksums_valid(&tcp_ipv4(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            51_000,
            443,
            7,
            true,
            &hello
        )));
        assert!(checksums_valid(&tcp_ipv6(&hello)));
        assert!(checksums_valid(&udp_ipv4(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            5_000,
            443,
            &[1, 2, 3]
        )));
        assert!(checksums_valid(&udp_ipv6(&[0xC0, 0, 0, 0, 1, 9])));
    }

    #[test]
    fn damaged_checksum_is_detected() {
        let mut pkt = tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &[1; 10]);
        pkt[30] ^= 0xFF;
        assert!(!checksums_valid(&pkt));
    }

    #[test]
    fn padding_reaches_requested_size() {
        let hello = client_hello("www.example.com", 1200);
        assert!(
            hello.len() >= 1200 - 4 && hello.len() <= 1200,
            "{}",
            hello.len()
        );
        assert_eq!(
            packet::tls::client_hello_sni(&hello),
            Some(b"www.example.com".as_slice())
        );
        // Заполнитель, который уже влезает, не добавляется.
        let small = client_hello("a.b", 20);
        assert!(small.len() > 60);
    }

    #[test]
    fn generated_domains_are_unique() {
        let names = domains(10_000, 7);
        let unique: std::collections::HashSet<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), names.len());
    }
}
