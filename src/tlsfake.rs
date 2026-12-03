//! Встроенный фейк zapret для TLS — ClientHello на 680 байт — и его правки.
//!
//! Байты взяты из исходника zapret 72.9 (`nfq/desync.c`,
//! `fake_tls_clienthello_default`); встроенный `fake_default_tls` zapret2 — те
//! же 680 байт (сверено 03.12.2026). Так движок отправляет тот же фейк, что и
//! оригинал, и его фейк HTTP. Правки повторяют `tls_mod`: `sni=` и `rndsni`
//! применяются один раз при загрузке стратегии, `rnd` и `dupsid` — к каждому запросу.

use crate::config::TlsFakeMod;
use crate::packet::tls;
use crate::rng::Rng;

/// Встроенный ClientHello: SNI `www.microsoft.com`, TLS 1.2, сеанс 32 байта.
pub const BUILTIN: [u8; 680] = [
    0x16, 0x03, 0x01, 0x02, 0xa3, 0x01, 0x00, 0x02, 0x9f, 0x03, 0x03, 0x41, 0x88, 0x82, 0x2d, 0x4f,
    0xfd, 0x81, 0x48, 0x9e, 0xe7, 0x90, 0x65, 0x1f, 0xba, 0x05, 0x7b, 0xff, 0xa7, 0x5a, 0xf9, 0x5b,
    0x8a, 0x8f, 0x45, 0x8b, 0x41, 0xf0, 0x3d, 0x1b, 0xdd, 0xe3, 0xf8, 0x20, 0x9b, 0x23, 0xa5, 0xd2,
    0x21, 0x1e, 0x9f, 0xe7, 0x85, 0x6c, 0xfc, 0x61, 0x80, 0x3a, 0x3f, 0xba, 0xb9, 0x60, 0xba, 0xb3,
    0x0e, 0x98, 0x27, 0x6c, 0xf7, 0x38, 0x28, 0x65, 0x80, 0x5d, 0x40, 0x38, 0x00, 0x22, 0x13, 0x01,
    0x13, 0x03, 0x13, 0x02, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x2c, 0xc0, 0x30,
    0xc0, 0x0a, 0xc0, 0x09, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35,
    0x01, 0x00, 0x02, 0x34, 0x00, 0x00, 0x00, 0x16, 0x00, 0x14, 0x00, 0x00, 0x11, 0x77, 0x77, 0x77,
    0x2e, 0x6d, 0x69, 0x63, 0x72, 0x6f, 0x73, 0x6f, 0x66, 0x74, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x17,
    0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x1d, 0x00,
    0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00,
    0x23, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74,
    0x70, 0x2f, 0x31, 0x2e, 0x31, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22,
    0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03, 0x00, 0x12, 0x00, 0x00,
    0x00, 0x33, 0x00, 0x6b, 0x00, 0x69, 0x00, 0x1d, 0x00, 0x20, 0x69, 0x15, 0x16, 0x29, 0x6d, 0xad,
    0xd5, 0x68, 0x88, 0x27, 0x2f, 0xde, 0xaf, 0xac, 0x3c, 0x4c, 0xa4, 0xe4, 0xd8, 0xc8, 0xfb, 0x41,
    0x87, 0xf4, 0x76, 0x4e, 0x0e, 0xfa, 0x64, 0xc4, 0xe9, 0x29, 0x00, 0x17, 0x00, 0x41, 0x04, 0xfe,
    0x62, 0xb9, 0x08, 0xc8, 0xc3, 0x2a, 0xb9, 0x87, 0x37, 0x84, 0x42, 0x6b, 0x5c, 0xcd, 0xc9, 0xca,
    0x62, 0x38, 0xd3, 0xd9, 0x99, 0x8a, 0xc4, 0x2d, 0xc6, 0xd0, 0xa3, 0x60, 0xb2, 0x12, 0x54, 0x41,
    0x8e, 0x52, 0x5e, 0xe3, 0xab, 0xf9, 0xc2, 0x07, 0x81, 0xdc, 0xf8, 0xf2, 0x6a, 0x91, 0x40, 0x2f,
    0xcb, 0xa4, 0xff, 0x6f, 0x24, 0xc7, 0x4d, 0x77, 0x77, 0x2d, 0x6f, 0xe0, 0x77, 0xaa, 0x92, 0x00,
    0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03, 0x00, 0x0d, 0x00, 0x18, 0x00, 0x16, 0x04, 0x03,
    0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01,
    0x02, 0x03, 0x02, 0x01, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01,
    0x00, 0x1b, 0x00, 0x07, 0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0xfe, 0x0d, 0x01, 0x19, 0x00,
    0x00, 0x01, 0x00, 0x03, 0x21, 0x00, 0x20, 0x62, 0xe8, 0x83, 0xd8, 0x97, 0x05, 0x8a, 0xbe, 0xa1,
    0xf2, 0x63, 0x4e, 0xce, 0x93, 0x84, 0x8e, 0xcf, 0xe7, 0xdd, 0xb2, 0xe4, 0x87, 0x06, 0xac, 0x11,
    0x19, 0xbe, 0x0e, 0x71, 0x87, 0xf1, 0xa6, 0x00, 0xef, 0xd8, 0x6b, 0x27, 0x5e, 0xc0, 0xa7, 0x5d,
    0x42, 0x4e, 0x8c, 0xdc, 0xf3, 0x9f, 0x1c, 0x51, 0x62, 0xef, 0xff, 0x5b, 0xed, 0xc8, 0xfd, 0xee,
    0x6f, 0xbb, 0x88, 0x9b, 0xb1, 0x30, 0x9c, 0x66, 0x42, 0xab, 0x0f, 0x66, 0x89, 0x18, 0x8b, 0x11,
    0xc1, 0x6d, 0xe7, 0x2a, 0xeb, 0x96, 0x3b, 0x7f, 0x52, 0x78, 0xdb, 0xf8, 0x6d, 0x04, 0xf7, 0x95,
    0x1a, 0xa8, 0xf0, 0x64, 0x52, 0x07, 0x39, 0xf0, 0xa8, 0x1d, 0x0d, 0x16, 0x36, 0xb7, 0x18, 0x0e,
    0xc8, 0x44, 0x27, 0xfe, 0xf3, 0x31, 0xf0, 0xde, 0x8c, 0x74, 0xf5, 0xa1, 0xd8, 0x8f, 0x6f, 0x45,
    0x97, 0x69, 0x79, 0x5e, 0x2e, 0xd4, 0xb0, 0x2c, 0x0c, 0x1a, 0x6f, 0xcc, 0xce, 0x90, 0xc7, 0xdd,
    0xc6, 0x60, 0x95, 0xf3, 0xc2, 0x19, 0xde, 0x50, 0x80, 0xbf, 0xde, 0xf2, 0x25, 0x63, 0x15, 0x26,
    0x63, 0x09, 0x1f, 0xc5, 0xdf, 0x32, 0xf5, 0xea, 0x9c, 0xd2, 0xff, 0x99, 0x4e, 0x67, 0xa2, 0xe5,
    0x1a, 0x94, 0x85, 0xe3, 0xdf, 0x36, 0xa5, 0x83, 0x4b, 0x0a, 0x1c, 0xaf, 0xd7, 0x48, 0xc9, 0x4b,
    0x8a, 0x27, 0xdd, 0x58, 0x7f, 0x95, 0xf2, 0x6b, 0xde, 0x2b, 0x12, 0xd3, 0xec, 0x4d, 0x69, 0x37,
    0x9c, 0x13, 0x9b, 0x16, 0xb0, 0x45, 0x52, 0x38, 0x77, 0x69, 0xef, 0xaa, 0x65, 0x19, 0xbc, 0xc2,
    0x93, 0x4d, 0xb0, 0x1b, 0x7f, 0x5b, 0x41, 0xff, 0xaf, 0xba, 0x50, 0x51, 0xc3, 0xf1, 0x27, 0x09,
    0x25, 0xf5, 0x60, 0x90, 0x09, 0xb1, 0xe5, 0xc0, 0xc7, 0x42, 0x78, 0x54, 0x3b, 0x23, 0x19, 0x7d,
    0x8e, 0x72, 0x13, 0xb4, 0xd3, 0xcd, 0x63, 0xb6, 0xc4, 0x4a, 0x28, 0x3d, 0x45, 0x3e, 0x8b, 0xdb,
    0x84, 0x4f, 0x78, 0x64, 0x30, 0x69, 0xe2, 0x1b,
];

/// Встроенный фейк HTTP: запрос к `www.iana.org`.
pub const HTTP_BUILTIN: &[u8] = b"GET / HTTP/1.1\r\nHost: www.iana.org\r\n";

/// Домены верхнего уровня для случайного имени — как в zapret.
const TLD: [&str; 6] = ["com", "org", "net", "edu", "gov", "biz"];

/// `rndsni`: случайное имя той же длины в SNI заготовки — один раз, при загрузке.
/// Имя не короче семи знаков получает точку и известный TLD в конце.
pub fn random_sni(blob: &mut [u8], rng: &mut Rng) -> Option<()> {
    let layout = tls::client_hello_sni_layout(blob)?;
    let name = blob.get_mut(layout.host_at..layout.host_at + layout.host_len)?;
    name[0] = b'a' + (rng.next_u64() % u64::from(b'z' - b'a')) as u8;
    let letters = if name.len() >= 7 {
        name.len() - 5
    } else {
        name.len() - 1
    };
    for byte in &mut name[1..1 + letters] {
        let pick = rng.next_u64() % 36;
        *byte = if pick < 10 {
            b'0' + pick as u8
        } else {
            b'a' + (pick - 10) as u8
        };
    }
    if name.len() >= 7 {
        let at = name.len() - 3;
        name[at - 1] = b'.';
        let tld = TLD[(rng.next_u64() % TLD.len() as u64) as usize];
        name[at..].copy_from_slice(tld.as_bytes());
    }
    Some(())
}

/// Заменяет имя хоста в SNI заготовки, поправив пять полей длины — от
/// рукопожатия до самого имени. Длина записи в заголовке остаётся прежней:
/// так делает `tls_mod` zapret2 (в снимке оригинала при имени на два знака
/// короче запись так и значится длиной 769, а фейк выходит 677 байт).
/// `None` — это не ClientHello с именем или длина не влезла.
pub fn set_sni(blob: &mut Vec<u8>, sni: &[u8]) -> Option<()> {
    let layout = tls::client_hello_sni_layout(blob)?;
    let old_len = blob.len();
    let delta = isize::try_from(sni.len()).ok()? - isize::try_from(layout.host_len).ok()?;
    let tail_at = layout.host_at + layout.host_len;
    // Заготовка длиннее MAX_FAKE_LEN движок всё равно не отправит.
    let total = isize::try_from(old_len).ok()? + delta;
    if !(0..=crate::config::MAX_FAKE_LEN as isize).contains(&total) {
        return None;
    }
    // Хвост после имени переезжает на новое место.
    if delta > 0 {
        blob.resize(total as usize, 0);
        blob.copy_within(tail_at..old_len, tail_at + delta as usize);
    } else if delta < 0 {
        blob.copy_within(tail_at..old_len, (tail_at as isize + delta) as usize);
        blob.truncate(total as usize);
    }
    blob[layout.host_at..layout.host_at + sni.len()].copy_from_slice(sni);
    // Поле длины `width` байтов на `field` меняется на `delta`; не влезло — `None`.
    fn grow(blob: &mut [u8], field: usize, width: usize, delta: isize) -> Option<()> {
        let mut value = 0usize;
        for &byte in &blob[field..field + width] {
            value = (value << 8) | usize::from(byte);
        }
        let value = isize::try_from(value).ok()? + delta;
        if !(0..(1usize << (width * 8)) as isize).contains(&value) {
            return None;
        }
        for (index, byte) in blob[field..field + width].iter_mut().enumerate() {
            *byte = ((value >> (8 * (width - 1 - index))) & 0xFF) as u8;
        }
        Some(())
    }
    // Длина рукопожатия (3), расширений (2), расширения SNI (2), списка имён (2)
    // и самого имени (2). Длина записи не трогается.
    grow(blob, 6, 3, delta)?;
    grow(blob, layout.ext_len_at, 2, delta)?;
    grow(blob, layout.ext_at - 2, 2, delta)?;
    grow(blob, layout.ext_at, 2, delta)?;
    grow(blob, layout.host_at - 2, 2, delta)?;
    Some(())
}

/// Правки фейка на каждый запрос — как `runtime_tls_mod` в zapret:
/// `rnd` заполняет случайными байтами `random` и session id, `dupsid` копирует
/// session id из ClientHello запроса, если их длины совпадают.
///
/// Пишет в `out`, возвращает длину; `None` — фейк короче заголовка ClientHello.
pub fn runtime(
    fake: &[u8],
    request: &[u8],
    module: &TlsFakeMod,
    rng: &mut Rng,
    out: &mut [u8],
) -> Option<usize> {
    // random лежит на 11..43, за ним длина session id и сам идентификатор.
    let session_len = usize::from(*fake.get(43)?);
    fake.get(..44 + session_len)?;
    let out = out.get_mut(..fake.len())?;
    out.copy_from_slice(fake);
    if module.rnd {
        rng.fill(&mut out[11..43]);
        rng.fill(&mut out[44..44 + session_len]);
    }
    // Сессия запроса — той же длины, иначе фейк не создаёт вида одного рукопожатия.
    if module.dup_sid
        && request
            .get(..44 + session_len)
            .is_some_and(|req| req[43] as usize == session_len)
    {
        out[44..44 + session_len].copy_from_slice(&request[44..44 + session_len]);
    }
    Some(fake.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;

    /// Длины рукопожатия, расширений и SNI сходятся между собой и с размером.
    /// Длину записи проверяет отдельно тот, кто зовёт: после `sni=` она остаётся прежней.
    fn lengths_agree(fake: &[u8]) -> (usize, usize) {
        // Парсер идёт по длине записи — подставляем настоящую.
        let mut whole = fake.to_vec();
        whole[3..5].copy_from_slice(&((fake.len() - 5) as u16).to_be_bytes());
        let fake = &whole[..];
        let layout = tls::client_hello_sni_layout(fake).unwrap();
        let u16_at = |at: usize| usize::from(u16::from_be_bytes([fake[at], fake[at + 1]]));
        let handshake =
            (usize::from(fake[6]) << 16) | (usize::from(fake[7]) << 8) | usize::from(fake[8]);
        assert_eq!(9 + handshake, fake.len());
        let extensions = u16_at(layout.ext_len_at);
        assert_eq!(layout.ext_len_at + 2 + extensions, 9 + handshake);
        let sni_ext = u16_at(layout.ext_at - 2);
        assert_eq!(sni_ext, 5 + layout.host_len);
        assert_eq!(u16_at(layout.ext_at), 3 + layout.host_len);
        assert_eq!(u16_at(layout.host_at - 2), layout.host_len);
        (layout.ext_at + sni_ext, layout.host_at + layout.host_len)
    }

    fn record_len(fake: &[u8]) -> usize {
        usize::from(u16::from_be_bytes([fake[3], fake[4]]))
    }

    #[test]
    fn builtin_is_a_client_hello_with_a_session() {
        let (_, host) = tls::client_hello_sni_at(&BUILTIN).unwrap();
        assert_eq!(host, b"www.microsoft.com");
        assert_eq!(BUILTIN[43], 32, "сеанс — 32 байта");
        lengths_agree(&BUILTIN);
        assert_eq!(5 + record_len(&BUILTIN), BUILTIN.len());
    }

    #[test]
    fn sni_is_replaced_with_all_lengths_following() {
        let (old_tail, _) = lengths_agree(&BUILTIN);
        // Короче: пять полей длины уменьшаются, хвост после SNI тот же, а длина
        // записи в заголовке остаётся прежней — как в снимке оригинала (ALT).
        let mut fake = BUILTIN.to_vec();
        set_sni(&mut fake, b"www.google.com").unwrap();
        assert_eq!(tls::client_hello_sni(&fake).unwrap(), b"www.google.com");
        // «www.microsoft.com» → «www.google.com»: на три байта короче.
        assert_eq!(fake.len(), BUILTIN.len() - 3);
        assert_eq!(
            record_len(&fake),
            record_len(&BUILTIN),
            "поле длины записи не трогается"
        );
        let (tail, _) = lengths_agree(&fake);
        assert_eq!(&fake[tail..], &BUILTIN[old_tail..]);
        let mut shorter = BUILTIN.to_vec();
        set_sni(&mut shorter, b"ya.ru").unwrap();
        assert_eq!(tls::client_hello_sni(&shorter).unwrap(), b"ya.ru");
        assert_eq!(shorter.len(), BUILTIN.len() - 12);
        lengths_agree(&shorter);
        // Длиннее: хвост переезжает, ничего не теряется. Запись в заголовке так и
        // значится короче — парсер по ней не читает, имя смотрим в рукопожатии.
        let mut fake = BUILTIN.to_vec();
        set_sni(&mut fake, b"www.networksolutions.com").unwrap();
        assert_eq!(
            tls::handshake_sni(&fake[5..]),
            Some(b"www.networksolutions.com".as_slice())
        );
        assert_eq!(fake.len(), BUILTIN.len() + 7);
        let (tail, _) = lengths_agree(&fake);
        assert_eq!(&fake[tail..], &BUILTIN[old_tail..]);
        // Не ClientHello с именем — правка не применяется.
        let mut junk = vec![0u8; 4];
        assert!(set_sni(&mut junk, b"ya.ru").is_none());
    }

    #[test]
    fn runtime_mods_randomize_and_copy_the_session() {
        // Сеанс запроса — 32 байта 0x07, как у встроенного фейка по длине.
        let request = testutil::client_hello("www.youtube.com", 0);
        assert_eq!(request[43], 32);
        let mut out = [0u8; 1024];
        let mut rng = Rng::new(5);
        let len = runtime(
            &BUILTIN,
            &request,
            &TlsFakeMod {
                rnd: true,
                dup_sid: false,
            },
            &mut rng,
            &mut out,
        )
        .unwrap();
        assert_eq!(len, BUILTIN.len());
        assert_ne!(&out[11..43], &BUILTIN[11..43], "random заменён");
        assert_ne!(&out[44..76], &BUILTIN[44..76], "сеанс заменён");
        assert_eq!(&out[..11], &BUILTIN[..11]);
        assert_eq!(&out[76..len], &BUILTIN[76..]);
        // `dupsid`: сеанс из запроса, остальное как было.
        runtime(
            &BUILTIN,
            &request,
            &TlsFakeMod {
                rnd: false,
                dup_sid: true,
            },
            &mut rng,
            &mut out,
        )
        .unwrap();
        assert_eq!(&out[44..76], &request[44..76]);
        assert_eq!(&out[11..43], &BUILTIN[11..43]);
        // Другая длина сеанса у запроса или запрос короче — фейк не меняется.
        let dupsid = TlsFakeMod {
            rnd: false,
            dup_sid: true,
        };
        let mut short_session = request.clone();
        short_session[43] = 0;
        runtime(&BUILTIN, &short_session, &dupsid, &mut rng, &mut out).unwrap();
        assert_eq!(&out[44..76], &BUILTIN[44..76]);
        runtime(&BUILTIN, &request[..50], &dupsid, &mut rng, &mut out).unwrap();
        assert_eq!(&out[44..76], &BUILTIN[44..76]);
        // Фейк без заголовка или буфер короток — ничего.
        assert!(runtime(&[0u8; 10], &request, &dupsid, &mut rng, &mut out).is_none());
        assert!(runtime(&BUILTIN, &request, &dupsid, &mut rng, &mut [0u8; 10]).is_none());
    }

    #[test]
    fn rndsni_keeps_the_length_and_adds_a_tld_to_long_names() {
        let mut rng = Rng::new(9);
        let mut fake = BUILTIN.to_vec();
        random_sni(&mut fake, &mut rng).unwrap();
        let name = tls::client_hello_sni(&fake).unwrap();
        assert_eq!(name.len(), 17);
        assert_eq!(name.as_ptr() as usize, fake.as_ptr() as usize + 125);
        assert_eq!(&name[13..14], b".");
        assert!(TLD.iter().any(|tld| tld.as_bytes() == &name[14..]));
        assert!(name[..13].iter().all(|byte| byte.is_ascii_alphanumeric()));
        assert!(name[0].is_ascii_lowercase());
        assert_ne!(name, b"www.microsoft.com");
        lengths_agree(&fake);
        // Короткое имя — без TLD, той же длины.
        set_sni(&mut fake, b"ya.ru").unwrap();
        random_sni(&mut fake, &mut rng).unwrap();
        let name = tls::client_hello_sni(&fake).unwrap();
        assert_eq!(name.len(), 5);
        assert!(name.iter().all(|byte| byte.is_ascii_alphanumeric()));
        assert!(!name.contains(&b'.'));
        assert!(random_sni(&mut [0u8; 10], &mut rng).is_none());
    }
}
