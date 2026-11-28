//! Воздействия: фейк с низким TTL и разрез TCP.
//!
//! Всё сводится к одному копированию — [`rewrite`]: заголовки и новая нагрузка
//! пишутся в готовый буфер, длины и контрольные суммы пересчитываются.

use crate::config::FakeConfig;
use crate::packet::checksum;
use crate::packet::{L4, Packet, TCP_PSH};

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
    /// Новый TTL (IPv4) или Hop Limit (IPv6).
    pub ttl: Option<u8>,
    /// Новый номер последовательности TCP.
    pub seq: Option<u32>,
    /// Новый признак PSH.
    pub psh: Option<bool>,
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
    let len = header_len.checked_add(payload.len())?;
    let out = out.get_mut(..len)?;
    out[..header_len].copy_from_slice(&pkt.buf[..header_len]);
    out[header_len..].copy_from_slice(payload);

    let mut checksums = Checksums::default();
    rewrite_ip(pkt, out, len, rw.ttl, &mut checksums);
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
    ttl: Option<u8>,
    checksums: &mut Checksums,
) {
    if let Some(ttl) = ttl {
        // У IPv4 TTL лежит в байте 8, у IPv6 Hop Limit — в байте 7.
        out[if pkt.is_ipv6() { 7 } else { 8 }] = ttl;
    }
    if pkt.is_ipv6() {
        let payload_len = (len - 40) as u16;
        out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        return;
    }
    // Длина и TTL лежат в заголовке IPv4, поэтому его сумма пересчитывается всегда.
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
    // Сегмент не менялся — сумма и её флаг остаются исходными.
    if rw.seq.is_none() && rw.psh.is_none() && rw.payload.is_none() {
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
    if rw.payload.is_none() {
        return;
    }
    out[at + 6..at + 8].fill(0);
    if let Some(sum) = checksum::udp(pkt.src, pkt.dst, &out[at..]) {
        out[at + 6..at + 8].copy_from_slice(&sum.to_be_bytes());
        checksums.udp = Some(true);
    }
}

/// Изменения для фейка по TCP-сегменту.
///
/// Фейк — та же нагрузка (или её начало) с низким TTL и, при настройке,
/// сдвинутым номером последовательности.
pub fn fake_tcp<'a>(pkt: &Packet<'a>, opts: &FakeConfig) -> Option<Rewrite<'a>> {
    let tcp = pkt.tcp()?;
    let cut = cut_payload(pkt.payload(), opts.payload_len)?;
    Some(Rewrite {
        // Не укорочен — нагрузку не трогаем, чтобы не пересчитывать сумму.
        payload: if cut.len() < pkt.payload().len() {
            Some(cut)
        } else {
            None
        },
        ttl: Some(fake_ttl(pkt, opts)),
        seq: (opts.tcp_seq_offset != 0).then(|| tcp.seq.wrapping_add(opts.tcp_seq_offset)),
        psh: None,
    })
}

/// Изменения для фейка по датаграмме UDP.
pub fn fake_udp<'a>(pkt: &Packet<'a>, opts: &FakeConfig) -> Option<Rewrite<'a>> {
    if pkt.l4 != L4::Udp {
        return None;
    }
    let cut = cut_payload(pkt.payload(), opts.payload_len)?;
    Some(Rewrite {
        payload: if cut.len() < pkt.payload().len() {
            Some(cut)
        } else {
            None
        },
        ttl: Some(fake_ttl(pkt, opts)),
        seq: None,
        psh: None,
    })
}

fn fake_ttl(pkt: &Packet<'_>, opts: &FakeConfig) -> u8 {
    if pkt.is_ipv6() {
        opts.ttl_v6
    } else {
        opts.ttl_v4
    }
}

fn cut_payload(payload: &[u8], len: usize) -> Option<&[u8]> {
    if len == 0 {
        Some(payload)
    } else {
        payload.get(..len)
    }
}

/// Первая часть разреза: начало нагрузки; PSH снят — данные ещё не кончились.
pub fn split_first<'a>(pkt: &Packet<'a>, pos: usize) -> Option<Rewrite<'a>> {
    pkt.tcp()?;
    Some(Rewrite {
        payload: Some(pkt.payload().get(..pos)?),
        ttl: None,
        seq: None,
        psh: Some(false),
    })
}

/// Вторая часть разреза: остаток нагрузки; номер последовательности сдвинут на `pos`.
///
/// `None`, если остаток пуст — разрезать нечего.
pub fn split_second<'a>(pkt: &Packet<'a>, pos: usize) -> Option<Rewrite<'a>> {
    let tcp = pkt.tcp()?;
    let rest = pkt.payload().get(pos..).filter(|rest| !rest.is_empty())?;
    Some(Rewrite {
        payload: Some(rest),
        ttl: None,
        seq: Some(tcp.seq.wrapping_add(pos as u32)),
        psh: None,
    })
}
