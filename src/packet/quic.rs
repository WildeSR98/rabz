//! Распознавание пакета QUIC Initial по заголовку датаграммы.
//!
//! ClientHello внутри пакета Initial зашифрован ключами из идентификатора
//! соединения, поэтому здесь определяется только тип пакета — этого хватает,
//! чтобы не тратить воздействие на пакеты с обычными данными.

/// Признак пакета Initial в заголовке длинного формата.
const PACKET_TYPE_INITIAL: u8 = 0x00;

/// Датаграмма — первый пакет QUIC: длинный заголовок, тип Initial, версия задана.
///
/// Версия 0 — служебный пакет Version Negotiation, а не Initial.
pub fn is_initial(datagram: &[u8]) -> bool {
    let Some(header) = datagram.get(..6) else {
        return false;
    };
    let first = header[0];
    first & 0xC0 == 0xC0 && first & 0x30 == PACKET_TYPE_INITIAL && header[1..5] != [0; 4]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Длинный заголовок: бит формы 0x80, фиксированный бит 0x40, тип в битах 4–5.
    fn initial(version: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0xC0];
        pkt.extend_from_slice(&version);
        pkt.extend_from_slice(&[1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 20]);
        pkt.extend_from_slice(&[0xAA; 24]);
        pkt
    }

    #[test]
    fn accepts_quic_v1_and_v2_initial() {
        assert!(is_initial(&initial([0, 0, 0, 1])));
        assert!(is_initial(&initial([0x6b, 0x33, 0x43, 0xcf])));
    }

    #[test]
    fn rejects_version_negotiation() {
        assert!(!is_initial(&initial([0, 0, 0, 0])));
    }

    #[test]
    fn rejects_other_packet_types() {
        let mut pkt = initial([0, 0, 0, 1]);
        pkt[0] = 0xE0; // Handshake
        assert!(!is_initial(&pkt));
        pkt[0] = 0xF0; // Retry
        assert!(!is_initial(&pkt));
        pkt[0] = 0xD0; // 0-RTT
        assert!(!is_initial(&pkt));
    }

    #[test]
    fn rejects_short_header_and_truncated() {
        let mut pkt = initial([0, 0, 0, 1]);
        pkt[0] = 0x40; // короткий заголовок: пакеты 1-RTT
        assert!(!is_initial(&pkt));
        assert!(!is_initial(&pkt[..5]));
        assert!(!is_initial(&[]));
    }
}
