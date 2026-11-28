//! Контрольные суммы IPv4, TCP и UDP: дополнение до единицы суммы 16-битных
//! слов сетевого порядка.
//!
//! Перед вызовом поле суммы в самом заголовке обнуляется.

use std::net::IpAddr;

/// Маска двух 16-битных коридоров в 64-битном слове.
const LANES: u64 = 0x0000_FFFF_0000_FFFF;

/// Складывает 16-битные слова; нечётный хвост дополняется нулевым байтом.
///
/// Сумма копится 32-битными половинами — по два слова в каждой. Перенос из
/// младшего слова в старшее результат не портит: по модулю (2^16 − 1) он
/// равноценен единице. До переполнения половин дело не доходит: пакет короче
/// 65 536 байт, а каждая половина за восемь байт пакета прибавляет меньше 2^17.
fn sum_words(data: &[u8]) -> u64 {
    let mut sum = 0u64;
    for chunk in data.chunks_exact(8) {
        let words = u64::from_be_bytes(chunk.try_into().expect("кусок длиной 8"));
        sum += words & LANES;
        sum += (words >> 16) & LANES;
    }
    let tail = data.chunks_exact(8).remainder();
    for pair in tail.chunks_exact(2) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u64;
    }
    if data.len() % 2 != 0 {
        sum += u64::from(data[data.len() - 1]) << 8;
    }
    sum
}

/// Свёртка переносов до 16 бит.
fn fold(mut sum: u64) -> u16 {
    sum = (sum >> 32) + (sum & 0xFFFF_FFFF);
    for _ in 0..3 {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }
    sum as u16
}

/// Сумма псевдозаголовка TCP или UDP: адреса, номер протокола и длина сегмента.
fn pseudo_header(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> Option<u64> {
    let mut buf = [0u8; 40];
    let used = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            buf[0..4].copy_from_slice(&a.octets());
            buf[4..8].copy_from_slice(&b.octets());
            buf[9] = protocol;
            buf[10..12].copy_from_slice(&(len as u16).to_be_bytes());
            12
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            buf[0..16].copy_from_slice(&a.octets());
            buf[16..32].copy_from_slice(&b.octets());
            buf[32..36].copy_from_slice(&(len as u32).to_be_bytes());
            buf[39] = protocol;
            40
        }
        // Адреса из разных семейств в одном пакете не встречаются.
        _ => return None,
    };
    Some(sum_words(&buf[..used]))
}

/// Контрольная сумма заголовка IPv4; его поле checksum не учитывается.
pub fn ipv4_header(header: &[u8]) -> Option<u16> {
    if header.len() < 20 || header.len() % 2 != 0 {
        return None;
    }
    let mut sum = 0u64;
    // Слово с индексом 5 — само поле checksum.
    for (i, word) in header.chunks_exact(2).enumerate() {
        if i != 5 {
            sum += u16::from_be_bytes([word[0], word[1]]) as u64;
        }
    }
    Some(!fold(sum))
}

/// Контрольная сумма TCP-сегмента; поле checksum в `segment` должно быть нулевым.
pub fn tcp(src: IpAddr, dst: IpAddr, segment: &[u8]) -> Option<u16> {
    let sum = pseudo_header(src, dst, super::PROTO_TCP, segment.len())? + sum_words(segment);
    Some(!fold(sum))
}

/// Контрольная сумма UDP-датаграммы; поле checksum в `datagram` должно быть нулевым.
///
/// Ноль заменяется на `0xFFFF`: в UDP нулевая сумма означает «сумма не задана».
pub fn udp(src: IpAddr, dst: IpAddr, datagram: &[u8]) -> Option<u16> {
    let sum = pseudo_header(src, dst, super::PROTO_UDP, datagram.len())? + sum_words(datagram);
    let checksum = !fold(sum);
    Some(if checksum == 0 { 0xFFFF } else { checksum })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// Эталон — школьный алгоритм без оптимизаций.
    fn naive(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut words = data.chunks_exact(2);
        for pair in &mut words {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        }
        if let [last] = words.remainder() {
            sum += u32::from(*last) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Детерминированный генератор: тест не должен зависеть от внешних крейтов.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u8 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) as u8
        }

        fn fill(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| self.next()).collect()
        }
    }

    fn v4(octets: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(octets))
    }

    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

    #[test]
    fn matches_textbook_ipv4_header() {
        // Классический пример из RFC 1071 и Википедии: сумма заголовка — 0xB861.
        let header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(ipv4_header(&header), Some(0xB861));
        // Поле checksum при расчёте не учитывается: результат тот же.
        let mut stored = header;
        stored[10..12].copy_from_slice(&0xB861u16.to_be_bytes());
        assert_eq!(ipv4_header(&stored), Some(0xB861));
    }

    #[test]
    fn ipv4_header_rejects_wrong_shape() {
        assert_eq!(ipv4_header(&[0; 19]), None);
        assert_eq!(ipv4_header(&[0; 21]), None);
    }

    #[test]
    fn optimized_sum_matches_reference_for_all_lengths() {
        let mut rng = Rng(0x1234_5678_9abc_def0);
        for len in 0..=2048 {
            let data = rng.fill(len);
            assert_eq!(!fold(sum_words(&data)), naive(&data), "длина {len}");
        }
    }

    #[test]
    fn optimized_sum_matches_reference_on_largest_packet() {
        let mut rng = Rng(0xfeed_beef_cafe_f00d);
        for len in [65_535, 65_574, 65_575] {
            let data = rng.fill(len);
            assert_eq!(!fold(sum_words(&data)), naive(&data), "длина {len}");
        }
        // Все единицы — худший случай для переносов между коридорами.
        let data = vec![0xFF; 65_575];
        assert_eq!(!fold(sum_words(&data)), naive(&data));
    }

    #[test]
    fn tcp_checksum_closes_to_ones_over_ipv4() {
        let mut rng = Rng(42);
        let (src, dst) = (v4([10, 1, 2, 3]), v4([203, 0, 113, 9]));
        for len in [20usize, 21, 100, 1500, 9_001] {
            // Поле checksum в сегменте обязано быть нулевым — таков договор функции.
            let mut segment = rng.fill(len);
            segment[16..18].fill(0);
            let checksum = tcp(src, dst, &segment).expect("одно семейство");
            // С вставленной суммой сегмент в сумме даёт одни единицы.
            let mut closed = segment;
            closed[16..18].copy_from_slice(&checksum.to_be_bytes());
            let total = pseudo_header(src, dst, super::super::PROTO_TCP, closed.len()).unwrap()
                + sum_words(&closed);
            assert_eq!(fold(total), 0xFFFF, "длина {len}");
        }
    }

    #[test]
    fn tcp_checksum_closes_to_ones_over_ipv6() {
        let dst = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let mut segment = vec![0x5a; 77];
        segment[16..18].fill(0);
        let checksum = tcp(V6, dst, &segment).expect("одно семейство");
        let mut closed = segment;
        closed[16..18].copy_from_slice(&checksum.to_be_bytes());
        let total = pseudo_header(V6, dst, super::super::PROTO_TCP, closed.len()).unwrap()
            + sum_words(&closed);
        assert_eq!(fold(total), 0xFFFF);
    }

    #[test]
    fn mixed_address_families_are_rejected() {
        let segment = [0u8; 20];
        assert!(tcp(v4([1, 0, 0, 1]), V6, &segment).is_none());
        assert!(tcp(V6, v4([1, 0, 0, 1]), &segment).is_none());
        assert!(udp(v4([1, 0, 0, 1]), V6, &[0u8; 8]).is_none());
    }

    #[test]
    fn udp_zero_checksum_is_stored_as_ones() {
        // Адреса и порты нулевые. Сумма: протокол 17 + длина 10 + поле длины 10 + нагрузка 0xFFDA = 0xFFFF,
        // то есть вычисленная сумма равна нулю — и в датаграмме она хранится как 0xFFFF.
        let zero = v4([0, 0, 0, 0]);
        let datagram = [0, 0, 0, 0, 0x00, 0x0A, 0, 0, 0xFF, 0xDA];
        assert_eq!(udp(zero, zero, &datagram), Some(0xFFFF));
        // Обычный случай — сумма без специальной обработки.
        let (src, dst) = (v4([10, 0, 0, 1]), v4([10, 0, 0, 2]));
        let datagram = [0x12, 0x34, 0x01, 0xBB, 0x00, 0x0A, 0, 0, 0xDE, 0xAD];
        let checksum = udp(src, dst, &datagram).unwrap();
        assert_ne!(checksum, 0);
        let mut closed = datagram;
        closed[6..8].copy_from_slice(&checksum.to_be_bytes());
        let total = pseudo_header(src, dst, super::super::PROTO_UDP, closed.len()).unwrap()
            + sum_words(&closed);
        assert_eq!(fold(total), 0xFFFF);
    }
}
