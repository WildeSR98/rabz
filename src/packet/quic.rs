//! QUIC: распознавание пакета Initial и чтение имени хоста из его ClientHello.
//!
//! ClientHello внутри пакета Initial зашифрован ключами, которые выводятся из
//! идентификатора назначения соединения (RFC 9001, раздел 5.2), — поэтому пакет
//! расшифровывается, из кадров CRYPTO собирается рукопожатие, и оттуда берётся
//! SNI. Условия распознавания и порядок расшифровки — как в zapret
//! (`IsQUICInitial`, `QUICDecryptInitial`, `QUICDefragCrypto`).
//!
//! Поддержан AES-128-GCM: им защищают Initial все распространённые браузеры.
//! ChaCha20-Poly1305 и AES-256 не расшифровываются — пакет с ними пропускается.
//! ClientHello, разрезанный по нескольким датаграммам, тоже не собирается.

use crate::crypto::{Aes128, gcm_decrypt, hkdf_expand, hkdf_extract};
use crate::packet::tls;

/// Наибольшая длина идентификатора соединения.
const MAX_CID_LEN: u8 = 20;
/// Наименьшая датаграмма, которая может нести Initial с ClientHello.
const MIN_DATAGRAM: usize = 256;
/// Наименьшая длина защищённой части пакета Initial: ClientHello не меньше.
const MIN_LENGTH: u64 = 96;
/// Больше кадров CRYPTO в одном пакете не собираем.
const MAX_CRYPTO_PIECES: usize = 128;

/// Буфер под расшифрованный пакет и под собранное из нескольких пакетов рукопожатие:
/// ClientHello браузера занимает до 2 КБ и в одну датаграмму не влезает.
pub const BUFFER_LEN: usize = 4096;

/// Читает QUIC-варинт: значение и число занятых байт.
pub(crate) fn varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    let bytes = data.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for &byte in &bytes[1..] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, len))
}

/// Номер черновика по версии: им выбирается соль ключей; 0 — версия неизвестна.
///
/// Соответствует `QUICDraftVersion` из zapret; для второй версии — 100.
fn draft_version(version: u32) -> u8 {
    if version >> 8 == 0xff0000 {
        return version as u8;
    }
    match version {
        // Facebook mvfst, черновики 22 и 27.
        0xface_b001 => 22,
        0xface_b002 | 0xface_b00e => 27,
        // GQUIC Q050, T050, T051.
        0x5130_3530 | 0x5430_3530 | 0x5430_3531 => 27,
        0x0000_0001 => 34,
        0x709a_50c4 | 0x6b33_43cf => 100,
        // Версии вида 0x?a?a?a?a зарезервированы для согласования версий.
        v if v & 0x0f0f_0f0f == 0x0a0a_0a0a => 29,
        _ => 0,
    }
}

fn is_v2(version: u32) -> bool {
    matches!(version, 0x709a_50c4 | 0x6b33_43cf)
}

/// Соли для вывода ключей Initial, по черновикам и версиям (RFC 9001, раздел 5.2).
const SALT_DRAFT_22: [u8; 20] = [
    0x7f, 0xbc, 0xdb, 0x0e, 0x7c, 0x66, 0xbb, 0xe9, 0x19, 0x3a, 0x96, 0xcd, 0x21, 0x51, 0x9e, 0xbd,
    0x7a, 0x02, 0x64, 0x4a,
];
const SALT_DRAFT_23: [u8; 20] = [
    0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65,
    0xbe, 0xf9, 0xf5, 0x02,
];
const SALT_DRAFT_29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Соль для вывода ключей Initial по версии пакета.
fn initial_salt(version: u32) -> [u8; 20] {
    match version {
        0x5130_3530 => [
            0x50, 0x45, 0x74, 0xef, 0xd0, 0x66, 0xfe, 0x2f, 0x9d, 0x94, 0x5c, 0xfc, 0xdb, 0xd3,
            0xa7, 0xf0, 0xd3, 0xb5, 0x6b, 0x45,
        ],
        0x5430_3530 => [
            0x7f, 0xf5, 0x79, 0xe5, 0xac, 0xd0, 0x72, 0x91, 0x55, 0x80, 0x30, 0x4c, 0x43, 0xa2,
            0x36, 0x7c, 0x60, 0x48, 0x83, 0x10,
        ],
        0x5430_3531 => [
            0x7a, 0x4e, 0xde, 0xf4, 0xe7, 0xcc, 0xee, 0x5f, 0xa4, 0x50, 0x6c, 0x19, 0x12, 0x4f,
            0xc8, 0xcc, 0xda, 0x6e, 0x03, 0x3d,
        ],
        _ => match draft_version(version) {
            1..=22 => SALT_DRAFT_22,
            23..=28 => SALT_DRAFT_23,
            29..=32 => SALT_DRAFT_29,
            33..=34 => SALT_V1,
            _ => SALT_V2,
        },
    }
}

/// HKDF-Expand-Label из RFC 8446: развёртка `secret` с меткой «tls13 …» и пустым контекстом.
fn expand_label(secret: &[u8; 32], label: &str, out: &mut [u8]) {
    const PREFIX: &[u8] = b"tls13 ";
    let mut info = [0u8; 2 + 1 + 6 + 255 + 1];
    let name = PREFIX.len() + label.len();
    info[..2].copy_from_slice(&(out.len() as u16).to_be_bytes());
    info[2] = name as u8;
    info[3..3 + PREFIX.len()].copy_from_slice(PREFIX);
    info[3 + PREFIX.len()..3 + name].copy_from_slice(label.as_bytes());
    hkdf_expand(secret, &info[..3 + name + 1], out);
}

/// Ключи защиты пакетов Initial клиента.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

impl InitialKeys {
    /// Выводит ключи из идентификатора назначения и версии пакета.
    pub fn derive(dcid: &[u8], version: u32) -> Self {
        let mut secret = [0u8; 32];
        expand_label(
            &hkdf_extract(&initial_salt(version), dcid),
            "client in",
            &mut secret,
        );
        // У второй версии QUIC другие метки.
        let suffix = if is_v2(version) { "v2" } else { "" };
        let (mut key, mut iv, mut hp) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        expand_label(&secret, &format!("quic{suffix} key"), &mut key);
        expand_label(&secret, &format!("quic{suffix} iv"), &mut iv);
        expand_label(&secret, &format!("quic{suffix} hp"), &mut hp);
        Self { key, iv, hp }
    }
}

/// Датаграмма — пакет Initial, способный нести ClientHello.
///
/// Проверяется только заголовок, без расшифровки: длинный заголовок, тип
/// Initial, известная версия не старше черновика 11, идентификаторы и длины на
/// месте, защищённая часть не короче [`MIN_LENGTH`].
pub fn is_initial(datagram: &[u8]) -> bool {
    initial_header(datagram).is_some()
}

/// Проверка заголовка Initial; `None` — какое-то из условий не выполнено.
fn initial_header(datagram: &[u8]) -> Option<()> {
    let first = *datagram.first()?;
    if datagram.len() < MIN_DATAGRAM || first & 0xC0 != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes(
        datagram[1..5]
            .try_into()
            .expect("после первого байта есть ещё четыре"),
    );
    if draft_version(version) < 11 {
        return None;
    }
    // У первой версии QUIC тип Initial — 00, у второй — 01.
    if first & 0x30 != if is_v2(version) { 0x10 } else { 0 } {
        return None;
    }
    // Идентификатор назначения обязателен, источника может не быть.
    let dcid_len = usize::from(datagram[5]);
    if dcid_len == 0 || dcid_len > MAX_CID_LEN as usize {
        return None;
    }
    let scid_len = datagram.get(6 + dcid_len).copied()?;
    if scid_len > MAX_CID_LEN {
        return None;
    }
    let mut at = 7 + dcid_len + usize::from(scid_len);
    let rest = datagram.get(at..)?;
    let (token_len, size) = varint(rest)?;
    at += size + token_len as usize;
    let (length, size) = varint(datagram.get(at..)?)?;
    if at + size + length as usize > datagram.len() {
        return None;
    }
    (length >= MIN_LENGTH).then_some(())
}

/// Расшифровывает пакет Initial в начало `clean` и возвращает длину открытого текста.
///
/// `None` — пакет не Initial, не помещается в буфер или не прошёл проверку
/// подлинности: например, клиент защитил его ChaCha20.
pub fn decrypt_initial(datagram: &[u8], clean: &mut [u8]) -> Option<usize> {
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    let dcid_len = usize::from(*datagram.get(5)?);
    if datagram[0] & 0xC0 != 0xC0 || dcid_len == 0 || dcid_len > MAX_CID_LEN as usize {
        return None;
    }
    let keys = InitialKeys::derive(datagram.get(6..6 + dcid_len)?, version);

    // Длина идентификатора источника стоит сразу за самим идентификатором
    // назначения; за ней — маркер доступа, а уже затем номер пакета.
    let mut pn_at = 6 + dcid_len;
    pn_at += 1 + usize::from(*datagram.get(pn_at)?);
    let (token_len, size) = varint(datagram.get(pn_at..)?)?;
    pn_at += size + token_len as usize;
    let (length, size) = varint(datagram.get(pn_at..)?)?;
    pn_at += size;
    if length < 20 || pn_at + length as usize > datagram.len() {
        return None;
    }

    // Снятие защиты заголовка: образец — 16 байт защищённой части после номера.
    let mut mask = [0u8; 16];
    mask.copy_from_slice(datagram.get(pn_at + 4..pn_at + 20)?);
    Aes128::new(&keys.hp).encrypt_block(&mut mask);
    let first = datagram[0] ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first & 0x03) + 1;
    let mut pn = 0u64;
    for (index, &byte) in datagram[pn_at..pn_at + pn_len].iter().enumerate() {
        pn |= u64::from(byte ^ mask[1 + index]) << (8 * (pn_len - 1 - index));
    }

    // Заголовок с восстановленными полями — дополнительные проверочные данные.
    let header_len = pn_at + pn_len;
    let mut storage = [0u8; 64];
    let header = storage.get_mut(..header_len)?;
    header.copy_from_slice(&datagram[..header_len]);
    header[0] = first;
    header[header_len - pn_len..].copy_from_slice(&pn.to_be_bytes()[8 - pn_len..]);

    let crypt_len = (length as usize).checked_sub(pn_len + 16)?;
    let body = datagram.get(pn_at + pn_len..pn_at + pn_len + crypt_len + 16)?;
    let (text, tag) = body.split_at(crypt_len);
    let out = clean.get_mut(..crypt_len)?;
    out.copy_from_slice(text);
    // Нонса — IV, сложенный по XOR с номером пакета в младших восьми байтах.
    let mut nonce = keys.iv;
    let low = u64::from_be_bytes(
        nonce[4..]
            .try_into()
            .expect("в IV после первых четырёх байтов ещё восемь"),
    );
    nonce[4..].copy_from_slice(&(low ^ pn).to_be_bytes());
    gcm_decrypt(
        &Aes128::new(&keys.key),
        &nonce,
        header,
        out,
        tag.try_into().ok()?,
    )
    .then_some(crypt_len)
}

/// Кадры CRYPTO одного пакета: где в рукопожатии лежат их данные.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoPieces {
    /// Диапазоны «смещение, длина» в байтах рукопожатия.
    pub ranges: [(u32, u32); MAX_CRYPTO_PIECES],
    pub count: usize,
    /// Смещение, до которого данные доходят.
    pub high: usize,
}

/// Раскладывает данные кадров CRYPTO из открытого текста `clean` в `out` по
/// их смещениям и возвращает, где что лежит.
///
/// `None` — кадра CRYPTO нет, либо встретился кадр, кроме заполнения, эха и
/// CRYPTO: его длину без знания формата не определить.
pub fn crypto_pieces(clean: &[u8], out: &mut [u8]) -> Option<CryptoPieces> {
    let (mut pos, mut found) = (0usize, false);
    let mut pieces = CryptoPieces {
        ranges: [(0, 0); MAX_CRYPTO_PIECES],
        count: 0,
        high: 0,
    };
    while pos < clean.len() {
        let frame = clean[pos];
        pos += 1;
        // Заполнение (0) и эхо (1) тела не имеют.
        if frame <= 1 {
            continue;
        }
        if frame != 6 || pieces.count == MAX_CRYPTO_PIECES {
            return None;
        }
        let (offset, size) = varint(clean.get(pos..)?)?;
        pos += size;
        let (len, size) = varint(clean.get(pos..)?)?;
        pos += size;
        let data = clean.get(pos..pos + len as usize)?;
        let (start, end) = (offset as usize, offset as usize + len as usize);
        out.get(start..end)?;
        out[start..end].copy_from_slice(data);
        pieces.ranges[pieces.count] = (offset as u32, len as u32);
        pieces.count += 1;
        pieces.high = pieces.high.max(end);
        found = true;
        pos += len as usize;
    }
    found.then_some(pieces)
}

/// Сколько байт подряд от нуля покрыто диапазонами.
pub fn coverage(ranges: &[(u32, u32)]) -> usize {
    let mut sorted = [0u64; MAX_CRYPTO_PIECES];
    let count = ranges.len().min(MAX_CRYPTO_PIECES);
    for (slot, &(offset, len)) in sorted.iter_mut().zip(&ranges[..count]) {
        *slot = (u64::from(offset) << 32) | u64::from(len);
    }
    sorted[..count].sort_unstable();
    let mut covered = 0u64;
    for packed in &sorted[..count] {
        let (offset, len) = (packed >> 32, packed & 0xffff_ffff);
        if offset > covered {
            break;
        }
        covered = covered.max(offset + len);
    }
    covered as usize
}

/// Данные кадров CRYPTO одного пакета в начале `out`: длина, до которой они
/// доходят, и признак того, что они идут подряд от нуля.
pub fn crypto_reassemble(clean: &[u8], out: &mut [u8]) -> Option<(usize, bool)> {
    out.fill(0);
    let pieces = crypto_pieces(clean, out)?;
    let full = coverage(&pieces.ranges[..pieces.count]) >= pieces.high;
    Some((pieces.high, full))
}

/// Имя хоста (SNI) из ClientHello пакета Initial.
///
/// `clean` и `crypto` — рабочие буферы длиной не меньше [`BUFFER_LEN`]; результат —
/// срез `crypto`. `None` — пакет не расшифрован или рукопожатие не читается.
pub fn initial_sni<'a>(
    datagram: &[u8],
    clean: &mut [u8],
    crypto: &'a mut [u8],
) -> Option<&'a [u8]> {
    if !is_initial(datagram) {
        return None;
    }
    let len = decrypt_initial(datagram, clean)?;
    let (len, _) = crypto_reassemble(&clean[..len], crypto)?;
    tls::handshake_sni(&crypto[..len])
}

#[cfg(test)]
mod tests;
