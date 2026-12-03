//! Распознавание протоколов прикладного уровня: HTTP и TLS в первом сегменте
//! TCP, голос Discord и STUN в датаграммах UDP. Условия — как в zapret2:
//! соединение HTTP узнаётся по полной строке запроса (начало `GET / HTTP/`
//! без её конца оригинал считает неизвестным протоколом — так в его журнале
//! отладки), TLS — по началу записи рукопожатия.

use crate::flow::L7;
use crate::packet::{http, quic};

/// Протокол соединения TCP — по первому сегменту с данными.
pub fn classify_tcp(payload: &[u8]) -> L7 {
    if http::is_request(payload) {
        return L7::Http;
    }
    if is_client_hello_start(payload) {
        return L7::Tls;
    }
    L7::Unknown
}

/// Начало записи рукопожатия TLS с сообщением ClientHello.
pub fn is_client_hello_start(data: &[u8]) -> bool {
    data.len() >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x03 && data[5] == 0x01
}

/// Протокол датаграммы UDP. Порядок проверок — как в zapret: сначала QUIC Initial.
pub fn classify_udp(datagram: &[u8]) -> L7 {
    if quic::is_initial(datagram) {
        return L7::Quic;
    }
    if datagram.len() == 148 && datagram[0] == 1 {
        return L7::Wireguard;
    }
    if datagram.len() >= 7
        && datagram[0] == b'd'
        && datagram[1] == b'1'
        && datagram[datagram.len() - 1] == b'e'
    {
        return L7::Dht;
    }
    if is_discord(datagram) {
        return L7::Discord;
    }
    if is_stun(datagram) {
        return L7::Stun;
    }
    L7::Unknown
}

/// Датаграмма — запрос Discord на определение своего адреса.
///
/// 74 байта: тип 0, длина 70 и 64 нулевых байта адреса.
pub fn is_discord(datagram: &[u8]) -> bool {
    datagram.len() == 74
        && datagram[0] == 0
        && datagram[1] == 1
        && datagram[2] == 0
        && datagram[3] == 70
        && datagram[8..].iter().all(|&byte| byte == 0)
}

/// Датаграмма — сообщение STUN: заголовок 20 байт, два старших бита нулевые,
/// длина кратна четырём и равна остатку датаграммы, есть волшебное слово.
pub fn is_stun(datagram: &[u8]) -> bool {
    if datagram.len() < 20 || datagram[0] & 0xC0 != 0 {
        return false;
    }
    let length = u16::from_be_bytes([datagram[2], datagram[3]]) as usize;
    datagram[3] & 0b11 == 0
        && length == datagram.len() - 20
        && datagram[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Датаграмма Initial, достаточная для распознавания.
    fn initial() -> Vec<u8> {
        let mut datagram = vec![0xC3, 0, 0, 0, 1, 8];
        datagram.extend_from_slice(&[7; 8]);
        datagram.extend_from_slice(&[0, 0, 0x40, 0xF0]);
        datagram.extend_from_slice(&[9; 240]);
        datagram
    }

    fn discord() -> Vec<u8> {
        let mut datagram = vec![0u8; 74];
        datagram[1] = 1;
        datagram[3] = 70;
        datagram
    }

    fn stun() -> Vec<u8> {
        let mut datagram = vec![0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42];
        datagram.extend_from_slice(&[3; 12]);
        datagram
    }

    #[test]
    fn tcp_connections_are_classified_like_in_zapret2() {
        assert_eq!(classify_tcp(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), L7::Http);
        assert_eq!(classify_tcp(b"POST /a HTTP/1.1\r\n"), L7::Http);
        assert_eq!(classify_tcp(b"OPTIONS * HTTP/1.0\r\n"), L7::Http);
        // Метод в нижнем регистре zapret не считает HTTP.
        assert_eq!(classify_tcp(b"get / HTTP/1.1\r\n"), L7::Unknown);
        // Начало строки запроса без её конца — ещё не HTTP: проба tcp-many стенда
        // шлёт «GET / HTTP/» первым сегментом, и оригинал считает соединение неизвестным.
        assert_eq!(classify_tcp(b"GET / HTTP/"), L7::Unknown);
        assert_eq!(classify_tcp(b"GET / HTTP/1.1\r"), L7::Unknown);
        // TLS: запись рукопожатия, первая версия 3, сообщение ClientHello.
        let mut tls = vec![0x16, 0x03, 0x01, 0x00, 0xf0];
        tls.extend_from_slice(&[0; 40]);
        tls[5] = 0x01;
        assert_eq!(classify_tcp(&tls), L7::Tls);
        tls[5] = 0x02;
        assert_eq!(classify_tcp(&tls), L7::Unknown);
        assert_eq!(classify_tcp(&tls[..5]), L7::Unknown);
        // Зашифрованные данные приложения и просто мусор.
        assert_eq!(classify_tcp(b"\x17\x03\x03\x02\x00\x01\x01"), L7::Unknown);
        assert_eq!(classify_tcp(b""), L7::Unknown);
        assert_eq!(classify_tcp(&[0; 100]), L7::Unknown);
    }

    #[test]
    fn udp_datagrams_are_classified() {
        assert_eq!(classify_udp(&initial()), L7::Quic);
        assert_eq!(classify_udp(&discord()), L7::Discord);
        assert_eq!(classify_udp(&stun()), L7::Stun);
        let mut wireguard = vec![0u8; 148];
        wireguard[0] = 1;
        assert_eq!(classify_udp(&wireguard), L7::Wireguard);
        assert_eq!(classify_udp(b"d1xxxxxe"), L7::Dht);
        assert_eq!(classify_udp(b"anything"), L7::Unknown);
        assert_eq!(classify_udp(b""), L7::Unknown);
    }

    #[test]
    fn discord_address_request_is_recognised() {
        // Другая длина, другой тип, ненулевой адрес — не подходит.
        assert!(!is_discord(&discord()[..73]));
        let mut datagram = discord();
        datagram[1] = 2;
        assert!(!is_discord(&datagram));
        datagram[1] = 1;
        datagram[40] = 1;
        assert!(!is_discord(&datagram));
    }

    #[test]
    fn stun_is_recognised() {
        // Атрибуты: длина 8, кратно четырём.
        let mut datagram = stun();
        datagram[3] = 8;
        datagram.extend_from_slice(&[0; 8]);
        assert!(is_stun(&datagram));
        // Длина не сходится, не кратна четырём или старшие биты заняты.
        let mut bad = datagram.clone();
        bad[3] = 6;
        assert!(!is_stun(&bad));
        let mut bad = datagram.clone();
        bad[3] = 12;
        assert!(!is_stun(&bad));
        let mut bad = datagram.clone();
        bad[0] = 0x80;
        assert!(!is_stun(&bad));
        let mut bad = datagram.clone();
        bad[6] = 0;
        assert!(!is_stun(&bad));
        assert!(!is_stun(&datagram[..19]));
    }
}
