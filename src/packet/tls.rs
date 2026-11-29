//! Имя хоста из TLS ClientHello — срезом по полезной нагрузке сегмента.
//!
//! Разбор рассчитан на ClientHello, лежащий в начале сегмента: так его
//! отправляет любой распространённый стек TLS. Сборка ClientHello из нескольких
//! сегментов — отдельная задача (этап «Пакеты и потоки» плана).

/// Тип записи TLS: рукопожатие.
const CONTENT_HANDSHAKE: u8 = 22;
/// Тип сообщения рукопожатия: ClientHello.
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
/// Расширение `server_name`.
const EXT_SERVER_NAME: u16 = 0;
/// Тип записи в списке имён: `host_name`.
const NAME_HOST_NAME: u8 = 0;

/// Возвращает имя хоста (SNI) из ClientHello в начале `payload`.
///
/// Срез ссылается на `payload`; аллокаций нет. `None` — если записи нет, она
/// усечена или имя в ней не найдено.
pub fn client_hello_sni(payload: &[u8]) -> Option<&[u8]> {
    client_hello_sni_at(payload).map(|(_, host)| host)
}

/// То же смещениями: начало данных расширения `server_name` и само имя — от
/// начала `payload`. Так считает позиции разреза zapret: маркер `sniext`
/// указывает на данные расширения, за двухбайтовыми полями вида и длины.
pub fn client_hello_sni_at(payload: &[u8]) -> Option<(usize, &[u8])> {
    // Заголовок записи: тип, версия (старший байт всегда 3), длина.
    let header = payload.get(..5)?;
    if header[0] != CONTENT_HANDSHAKE || header[1] != 3 {
        return None;
    }
    // Разбираем одну запись; сама она может быть урезана границей сегмента.
    let record_len = u16_at(header, 3)? as usize;
    let fragment = payload.get(5..)?;
    let fragment = &fragment[..fragment.len().min(record_len)];
    let (at, host) = handshake_sni_at(fragment)?;
    Some((5 + at, host))
}

/// Возвращает имя хоста (SNI) из сообщения рукопожатия в начале `message`.
///
/// Так ClientHello лежит в кадре CRYPTO пакета QUIC — без заголовка записи.
/// Усечённое сообщение разбирается до места усечения.
pub fn handshake_sni(message: &[u8]) -> Option<&[u8]> {
    handshake_sni_at(message).map(|(_, host)| host)
}

/// [`handshake_sni`] со смещением данных расширения от начала `message`.
fn handshake_sni_at(message: &[u8]) -> Option<(usize, &[u8])> {
    // Заголовок сообщения рукопожатия: тип, длина в трёх байтах.
    let handshake = message.get(..4)?;
    if handshake[0] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let handshake_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    let body = message.get(4..)?;
    let body = &body[..body.len().min(handshake_len)];

    let mut cur = Cursor { rest: body };
    cur.skip(2 + 32)?; // legacy_version, random
    cur.vec8()?; // legacy_session_id
    cur.vec16()?; // cipher_suites
    cur.vec8()?; // legacy_compression_methods
    let mut extensions = Cursor { rest: cur.vec16()? };
    while !extensions.is_empty() {
        let ext_type = extensions.u16()?;
        let data = extensions.vec16()?;
        if ext_type == EXT_SERVER_NAME {
            let host = host_name(data)?;
            let at = data.as_ptr() as usize - message.as_ptr() as usize;
            return Some((at, host));
        }
    }
    None
}

/// Длина записи рукопожатия, начинающейся с ClientHello, если запись не
/// поместилась в сегмент целиком: её придётся собрать из следующих сегментов.
///
/// Браузеры шлют ClientHello крупнее сегмента — с постквантовым обменом он
/// занимает около 1,8 КБ, и имя хоста лежит в конце.
pub fn record_need(payload: &[u8]) -> Option<usize> {
    if payload.len() < 6
        || payload[0] != CONTENT_HANDSHAKE
        || payload[1] != 3
        || payload[5] != HANDSHAKE_CLIENT_HELLO
    {
        return None;
    }
    let total = 5 + usize::from(u16_at(payload, 3)?);
    (total > payload.len()).then_some(total)
}

fn host_name(data: &[u8]) -> Option<&[u8]> {
    let mut list = Cursor { rest: data };
    let mut names = Cursor {
        rest: list.vec16()?,
    };
    while !names.is_empty() {
        let name_type = names.take(1)?[0];
        let name = names.vec16()?;
        if name_type == NAME_HOST_NAME && !name.is_empty() {
            return Some(name);
        }
    }
    None
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

/// Чтение полей переменной длины с проверкой границ.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(n)?;
        self.rest = tail;
        Some(head)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(drop)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// `opaque<0..255>`: длина в одном байте.
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let len = self.take(1)?[0] as usize;
        self.take(len)
    }

    /// `opaque<0..2^16-1>`: длина в двух байтах.
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()? as usize;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;

    const SNI: &[u8] = b"www.example.com";

    fn hello() -> Vec<u8> {
        testutil::client_hello("www.example.com", 0)
    }

    #[test]
    fn finds_sni() {
        let hello = hello();
        assert_eq!(client_hello_sni(&hello), Some(SNI));
        let padded = testutil::client_hello("www.example.com", 1200);
        assert_eq!(client_hello_sni(&padded), Some(SNI));
    }

    #[test]
    fn sni_is_a_slice_of_the_input() {
        let hello = hello();
        let sni = client_hello_sni(&hello).unwrap();
        let offset = sni.as_ptr() as usize - hello.as_ptr() as usize;
        assert_eq!(&hello[offset..offset + sni.len()], SNI);
    }

    #[test]
    fn skips_grease_and_other_extensions() {
        // Старший байт версии — всегда 3, тип рукопожатия — 22.
        let mut hello = hello();
        hello[0] = 20; // ChangeCipherSpec
        assert_eq!(client_hello_sni(&hello), None);
        hello[0] = 22;
        hello[1] = 2; // не TLS 3.x
        assert_eq!(client_hello_sni(&hello), None);
    }

    #[test]
    fn rejects_handshake_message_other_than_client_hello() {
        let mut hello = hello();
        hello[5] = 2; // ServerHello
        assert_eq!(client_hello_sni(&hello), None);
    }

    #[test]
    fn every_truncation_before_sni_yields_none() {
        let hello = hello();
        let sni_at = client_hello_sni(&hello).unwrap().as_ptr() as usize - hello.as_ptr() as usize;
        for cut in 0..sni_at + SNI.len() {
            assert_eq!(client_hello_sni(&hello[..cut]), None, "усечение до {cut}");
        }
        // А если отрезан хвост после имени — имя всё ещё извлекается.
        let full = client_hello_sni(&hello).unwrap();
        assert_eq!(full, SNI);
    }

    #[test]
    fn incomplete_record_asks_for_reassembly() {
        let hello = testutil::client_hello("www.example.com", 1800);
        let need = record_need(&hello[..100]).expect("запись не поместилась в сто байт");
        assert_eq!(need, hello.len());
        assert_eq!(record_need(&hello), None, "целая запись не требует сборки");
        // Не ClientHello или усечён заголовок.
        let mut other = hello.clone();
        other[5] = 0x02;
        assert_eq!(record_need(&other[..100]), None);
        assert_eq!(record_need(&hello[..5]), None);
    }

    #[test]
    fn handshake_form_is_read_without_record_header() {
        // Так ClientHello лежит в кадре CRYPTO пакета QUIC: сообщение без заголовка записи.
        let hello = testutil::client_hello("www.example.com", 0);
        assert_eq!(handshake_sni(&hello[5..]), Some(SNI));
        assert_eq!(
            handshake_sni(&hello),
            None,
            "с заголовком записи сообщение не начинается"
        );
        assert_eq!(handshake_sni(&hello[5..40]), None);
    }

    #[test]
    fn empty_or_short_payload_is_none() {
        assert_eq!(client_hello_sni(&[]), None);
        assert_eq!(client_hello_sni(&[0x16]), None);
        assert_eq!(client_hello_sni(&[0x16, 3, 1, 0, 100]), None);
    }
}
