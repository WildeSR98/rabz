//! Воздействия: фейки и разрез TCP (`multisplit`) с перекрытием номера последовательности.
//!
//! Всё сводится к одному копированию — [`rewrite`]: заголовки, приставка и новая
//! нагрузка пишутся в готовый буфер, длины и контрольные суммы пересчитываются.
//!
//! Поведение повторяет классический zapret (`winws`) так, как оно видно в
//! захвате с машины, где он работает:
//!
//! * фейки — содержимое файлов; уходят с исходным номером последовательности и
//!   исходным TTL, а сервер отбрасывает их по таймштампу (TSval сдвинут назад);
//! * запрос режется на части; первой части предшествует перекрытие с номером
//!   последовательности, сдвинутым назад, заполненное шаблоном;
//! * у сгенерированных пакетов `ip_id` назначается по выбранному режиму, а сам
//!   запрос затем уходит без изменений.

use crate::config::DesyncConfig;
use crate::packet::checksum;
use crate::packet::{L4, Packet, TCP_PSH};

/// Больше частей разреза не заводим: по одной на позицию плюс остаток.
pub const MAX_SPLIT_PARTS: usize = 9;

/// Как назначать `ip_id` сгенерированным пакетам.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpIdMode {
    /// Исходный `ip_id` плюс единица за каждый сгенерированный пакет.
    #[default]
    Seq,
    /// Всем сгенерированным пакетам — ноль.
    Zero,
}

/// `ip_id` для `index`-ного (с нуля) сгенерированного пакета серии.
///
/// Для IPv6 поля `ip_id` нет — `None`.
pub fn generated_ip_id(mode: IpIdMode, pkt: &Packet<'_>, index: u32) -> Option<u16> {
    if pkt.is_ipv6() {
        return None;
    }
    let original = u16::from_be_bytes([pkt.buf[4], pkt.buf[5]]);
    match mode {
        IpIdMode::Seq => Some(original.wrapping_add(index as u16).wrapping_add(1)),
        IpIdMode::Zero => Some(0),
    }
}

/// Смещение значения TSval внутри TCP-заголовка.
fn timestamp_offset(header: &[u8]) -> Option<usize> {
    let end = ((*header.get(12)? >> 4) as usize) * 4;
    if !(20..=header.len()).contains(&end) {
        return None;
    }
    let mut at = 20;
    while at < end {
        match header[at] {
            0 => return None, // конец опций
            1 => at += 1,     // NOP
            kind => {
                let len = (*header.get(at + 1)? as usize).max(2);
                if at + len > end {
                    return None;
                }
                // Опция Timestamps: вид 8, длина 10; за ними идёт TSval.
                if kind == 8 && len == 10 {
                    return Some(at + 2);
                }
                at += len;
            }
        }
    }
    None
}

/// Значение TSval TCP-таймштампа пакета, если опция есть.
pub fn tcp_tsval(pkt: &Packet<'_>) -> Option<u32> {
    if !matches!(pkt.l4, L4::Tcp(_)) {
        return None;
    }
    let at = timestamp_offset(&pkt.buf[pkt.transport..])? + pkt.transport;
    let value = pkt.buf.get(at..at + 4)?;
    Some(u32::from_be_bytes(value.try_into().ok()?))
}

/// Какие контрольные суммы в копии пересчитаны.
///
/// `None` — сумма не менялась; ей остаётся флаг исходного пакета, и ядро само
/// досчитает её, если флаг был снят.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checksums {
    pub ip: Option<bool>,
    pub tcp: Option<bool>,
    pub udp: Option<bool>,
}

/// Что изменить в копии пакета.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rewrite<'a> {
    /// Новая нагрузка сегмента; `None` — оставить исходную.
    pub payload: Option<&'a [u8]>,
    /// Байты перед нагрузкой — перекрытие разреза.
    pub prefix: &'a [u8],
    /// Новый TTL (IPv4) или Hop Limit (IPv6).
    pub ttl: Option<u8>,
    /// Новый номер последовательности TCP.
    pub seq: Option<u32>,
    /// Новый признак PSH.
    pub psh: Option<bool>,
    /// Новое значение TSval TCP-таймштампа; без опции в пакете игнорируется.
    pub tsval: Option<u32>,
    /// Новый идентификатор IPv4; для IPv6 игнорируется.
    pub ip_id: Option<u16>,
}

/// Результат копирования.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rewritten {
    /// Сколько байт записано в буфер.
    pub len: usize,
    /// Какие контрольные суммы пересчитаны.
    pub checksums: Checksums,
}

/// Пишет изменённую копию пакета в начало `out`.
///
/// `None` — буфера не хватило.
pub fn rewrite(pkt: &Packet<'_>, out: &mut [u8], rw: Rewrite<'_>) -> Option<Rewritten> {
    let payload = rw.payload.unwrap_or_else(|| pkt.payload());
    let header_len = pkt.payload;
    let len = header_len
        .checked_add(rw.prefix.len())?
        .checked_add(payload.len())?;
    let out = out.get_mut(..len)?;
    out[..header_len].copy_from_slice(&pkt.buf[..header_len]);
    out[header_len..header_len + rw.prefix.len()].copy_from_slice(rw.prefix);
    out[header_len + rw.prefix.len()..].copy_from_slice(payload);

    let mut checksums = Checksums::default();
    rewrite_ip(pkt, out, len, rw, &mut checksums);
    match pkt.l4 {
        L4::Tcp(_) => rewrite_tcp(pkt, out, rw, &mut checksums),
        L4::Udp => rewrite_udp(pkt, out, rw, &mut checksums),
        L4::Other => {}
    }
    Some(Rewritten { len, checksums })
}

fn rewrite_ip(
    pkt: &Packet<'_>,
    out: &mut [u8],
    len: usize,
    rw: Rewrite<'_>,
    checksums: &mut Checksums,
) {
    if let Some(ttl) = rw.ttl {
        // У IPv4 TTL лежит в байте 8, у IPv6 Hop Limit — в байте 7.
        out[if pkt.is_ipv6() { 7 } else { 8 }] = ttl;
    }
    if pkt.is_ipv6() {
        let payload_len = (len - 40) as u16;
        out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        return;
    }
    if let Some(id) = rw.ip_id {
        out[4..6].copy_from_slice(&id.to_be_bytes());
    }
    // Длина лежит в заголовке, поэтому его сумма пересчитывается всегда.
    out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    out[10..12].fill(0);
    let header_len = (out[0] & 0x0F) as usize * 4;
    if let Some(sum) = checksum::ipv4_header(&out[..header_len]) {
        out[10..12].copy_from_slice(&sum.to_be_bytes());
        checksums.ip = Some(true);
    }
}

fn rewrite_tcp(pkt: &Packet<'_>, out: &mut [u8], rw: Rewrite<'_>, checksums: &mut Checksums) {
    let Some(tcp) = pkt.tcp() else {
        return;
    };
    let at = pkt.transport;
    if let Some(seq) = rw.seq {
        out[at + 4..at + 8].copy_from_slice(&seq.to_be_bytes());
    }
    if let Some(psh) = rw.psh {
        let flags = if psh {
            tcp.flags | TCP_PSH
        } else {
            tcp.flags & !TCP_PSH
        };
        out[at + 13] = flags;
    }
    let mut tsval_written = false;
    if let Some(tsval) = rw.tsval {
        if let Some(offset) = timestamp_offset(&out[at..]).map(|offset| at + offset) {
            out[offset..offset + 4].copy_from_slice(&tsval.to_be_bytes());
            tsval_written = true;
        }
    }
    // Сегмент не менялся — сумма и её флаг остаются исходными.
    if rw.seq.is_none()
        && rw.psh.is_none()
        && !tsval_written
        && rw.prefix.is_empty()
        && rw.payload.is_none()
    {
        return;
    }
    out[at + 16..at + 18].fill(0);
    if let Some(sum) = checksum::tcp(pkt.src, pkt.dst, &out[at..]) {
        out[at + 16..at + 18].copy_from_slice(&sum.to_be_bytes());
        checksums.tcp = Some(true);
    }
}

fn rewrite_udp(pkt: &Packet<'_>, out: &mut [u8], rw: Rewrite<'_>, checksums: &mut Checksums) {
    let at = pkt.transport;
    let datagram_len = (out.len() - at) as u16;
    out[at + 4..at + 6].copy_from_slice(&datagram_len.to_be_bytes());
    // Датаграмма не менялась — сумма и её флаг остаются исходными.
    if rw.prefix.is_empty() && rw.payload.is_none() {
        return;
    }
    out[at + 6..at + 8].fill(0);
    if let Some(sum) = checksum::udp(pkt.src, pkt.dst, &out[at..]) {
        out[at + 6..at + 8].copy_from_slice(&sum.to_be_bytes());
        checksums.udp = Some(true);
    }
}

/// Изменения для одного фейка по TCP-сегменту или датаграмме UDP.
///
/// `blob` — содержимое фейка; `None` — копия самого запроса, укороченная до
/// `fake_len` из настроек. `ip_id` — что записать в идентификатор IPv4.
pub fn fake<'a>(
    pkt: &Packet<'a>,
    cfg: &'a DesyncConfig,
    blob: Option<&'a [u8]>,
    ip_id: Option<u16>,
) -> Rewrite<'a> {
    let payload = match blob {
        Some(blob) => Some(blob),
        None if cfg.fake_len == 0 => None,
        None => Some(pkt.payload().get(..cfg.fake_len).unwrap_or(pkt.payload())),
    };
    let seq = (cfg.fake_seq_offset != 0).then(|| {
        pkt.tcp()
            .map_or(0, |tcp| tcp.seq.wrapping_add(cfg.fake_seq_offset))
    });
    // Дурение по таймштампу: сервер отбрасывает пакет со старым TSval.
    let tsval = cfg
        .fooling_ts
        .then(|| tcp_tsval(pkt).map(|value| value.wrapping_add(cfg.ts_increment as u32)))
        .flatten();
    Rewrite {
        payload,
        prefix: &[],
        ttl: cfg.fake_ttl,
        seq,
        psh: None,
        tsval,
        ip_id,
    }
}

/// Содержимое фейков для запроса: файлы из настроек либо одна копия запроса.
/// Без аллокаций: перебирает либо файлы, либо единственный `None`.
pub fn fake_sources(cfg: &DesyncConfig) -> impl Iterator<Item = Option<&[u8]>> {
    let original = std::iter::once(None).filter(|_| cfg.fake_blobs.is_empty());
    let files = cfg.fake_blobs.iter().map(|blob| Some(blob.as_slice()));
    original.chain(files)
}

/// Можно ли отправить фейки по этому пакету.
///
/// Дурение по таймштампу работает, только если в сегменте есть опция
/// Timestamps; без неё фейк дошёл бы до сервера и сломал бы соединение.
pub fn fakes_possible(cfg: &DesyncConfig, pkt: &Packet<'_>) -> bool {
    !cfg.fooling_ts || tcp_tsval(pkt).is_some()
}

/// Разрезает нагрузку TCP-сегмента на части и складывает их в `out`.
///
/// Первая часть получает перекрытие: перед ней пишутся байты шаблона, а номер
/// последовательности сдвигается назад на длину перекрытия. Если первая часть
/// вместе с перекрытием не влезает в MTU, перекрытие отменяется — иначе
/// соединение сломается.
///
/// Возвращает число частей; `None` — разрезать нечего.
pub fn multisplit<'a>(
    pkt: &Packet<'a>,
    cfg: &'a DesyncConfig,
    out: &mut [Rewrite<'a>; MAX_SPLIT_PARTS],
) -> Option<usize> {
    let tcp = pkt.tcp()?;
    let payload = pkt.payload();
    // Позиции сортируются; повторы и позиции за пределами нагрузки отбрасываются.
    let mut positions: [usize; MAX_SPLIT_PARTS - 1] = [0; MAX_SPLIT_PARTS - 1];
    let mut count = 0;
    for &pos in &cfg.split_positions {
        if pos == 0 || pos >= payload.len() || positions[..count].contains(&pos) {
            continue;
        }
        positions[count] = pos;
        count += 1;
    }
    positions[..count].sort_unstable();
    if count == 0 {
        return None;
    }
    let positions = &positions[..count];

    // MTU: заголовки + перекрытие + первая часть.
    let overlap = if pkt.payload + cfg.split_overlap.len() + positions[0] <= cfg.mtu {
        cfg.split_overlap.len()
    } else {
        0
    };

    let mut start = 0usize;
    for (index, part) in out.iter_mut().enumerate().take(count + 1) {
        let end = positions.get(index).copied().unwrap_or(payload.len());
        let first = index == 0;
        *part = Rewrite {
            payload: Some(&payload[start..end]),
            prefix: &cfg.split_overlap[..if first { overlap } else { 0 }],
            seq: Some(if first {
                tcp.seq.wrapping_sub(overlap as u32)
            } else {
                tcp.seq.wrapping_add(start as u32)
            }),
            ..Rewrite::default()
        };
        start = end;
    }
    Some(count + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;

    fn packet(payload: &[u8]) -> Vec<u8> {
        testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, payload)
    }

    #[test]
    fn generated_ip_id_follows_the_mode() {
        let bytes = packet(&[0x17, 0x03, 0x03, 0x00, 0x10, 0xAA]);
        let pkt = Packet::parse(&bytes).unwrap();
        let original = u16::from_be_bytes([bytes[4], bytes[5]]);
        assert_eq!(generated_ip_id(IpIdMode::Seq, &pkt, 0), Some(original + 1));
        assert_eq!(generated_ip_id(IpIdMode::Seq, &pkt, 3), Some(original + 4));
        assert_eq!(generated_ip_id(IpIdMode::Zero, &pkt, 5), Some(0));
        assert_eq!(tcp_tsval(&pkt), None);
    }

    #[test]
    fn timestamp_is_found_and_absent_without_the_option() {
        let payload = [0x17, 0x03, 0x03, 0x00, 0x10, 0xAA];
        assert_eq!(tcp_tsval(&Packet::parse(&packet(&payload)).unwrap()), None);
        let bytes = testutil::tcp_ipv4_with_timestamp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            51_000,
            443,
            7,
            0x0102_0304,
            0,
            true,
            &payload,
        );
        let pkt = Packet::parse(&bytes).unwrap();
        assert_eq!(tcp_tsval(&pkt), Some(0x0102_0304));
        assert_eq!(pkt.payload(), &payload[..]);
    }

    #[test]
    fn timestamp_is_not_confused_with_other_options() {
        // Опции: MSS (2,4), NOP, SACK-permitted (4,2), NOP, NOP, Timestamps (8,10).
        let mut bytes = testutil::tcp_ipv4_with_timestamp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            51_000,
            443,
            7,
            0x0A0B_0C0D,
            0,
            true,
            &[0x16, 0x03],
        );
        assert_eq!(
            tcp_tsval(&Packet::parse(&bytes).unwrap()),
            Some(0x0A0B_0C0D)
        );
        // Заголовок 32 байта: данные начинаются после опций.
        assert_eq!(Packet::parse(&bytes).unwrap().payload, 32 + 20);
        bytes[32] = 0; // конец опций раньше Timestamps
        assert_eq!(tcp_tsval(&Packet::parse(&bytes).unwrap()), None);
    }
}
